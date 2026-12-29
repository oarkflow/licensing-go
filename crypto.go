package licensing

import (
	"crypto"
	"crypto/aes"
	"crypto/cipher"
	"crypto/ed25519"
	"crypto/rand"
	"crypto/rsa"
	"crypto/sha256"
	"crypto/x509"
	"encoding/base64"
	"encoding/hex"
	"encoding/pem"
	"fmt"
	"os"
	"strings"

	licensingcrypto "github.com/oarkflow/licensing/pkg/crypto"
)

// DecryptStoredLicense is deprecated and fails closed in 0.2.0.
//
// The v2 license payload is sealed to the enrolled device key; a bare
// fingerprint cannot (and must not) decrypt it — the legacy
// fingerprint+nonce-derived key was computable from public data, which is
// why that format is rejected. Use Client.Verify, which opens the envelope
// with the device key provider. This helper only verifies the signature
// (against caller-provisioned trusted keys) before refusing, so callers
// migrating off it still get forged/legacy licenses rejected, never
// silently accepted.
func DecryptStoredLicense(stored *StoredLicense, currentFingerprint string, trustedSigningPublicKeysPEM []string) (*LicenseData, []byte, error) {
	if stored == nil {
		return nil, nil, fmt.Errorf("stored license is nil")
	}
	storedFingerprint, err := validateProofFingerprint(stored.DeviceFingerprint)
	if err != nil {
		return nil, nil, fmt.Errorf("stored license has invalid device fingerprint: %w", err)
	}
	currentFingerprint, err = validateProofFingerprint(currentFingerprint)
	if err != nil {
		return nil, nil, fmt.Errorf("current device fingerprint invalid: %w", err)
	}
	if currentFingerprint != storedFingerprint {
		return nil, nil, fmt.Errorf("device fingerprint mismatch - license is tied to different device")
	}
	if err := VerifyStoredLicenseSignature(stored, trustedSigningPublicKeysPEM); err != nil {
		return nil, nil, fmt.Errorf("signature verification failed: %w", err)
	}
	return nil, nil, fmt.Errorf("unsupported: v2 device-sealed licenses can only be opened by the enrolled device key; use Client.Verify (legacy fingerprint-derived decryption was removed in 0.2.0)")
}

// VerifyStoredLicenseSignature verifies the RSA-PSS signature on a v2
// stored license against caller-provisioned trusted keys. The signed digest
// is licensingcrypto.LicenseEnvelopeDigest over the exact envelope bytes.
// Legacy v1 stored licenses are rejected (no migration flag on this
// helper); a license signed by a key outside trustedSigningPublicKeysPEM
// is rejected even if self-consistent with the key embedded in the file.
func VerifyStoredLicenseSignature(stored *StoredLicense, trustedSigningPublicKeysPEM []string) error {
	if stored == nil {
		return fmt.Errorf("stored license is nil")
	}
	trusted, err := parseTrustedSigningKeys(trustedSigningPublicKeysPEM)
	if err != nil {
		return err
	}
	matched := false
	for _, der := range trusted {
		if string(der) == string(stored.PublicKey) {
			matched = true
		}
	}
	if !matched {
		return fmt.Errorf("license signing key is not in the trusted key set")
	}
	pub, err := x509.ParsePKIXPublicKey(stored.PublicKey)
	if err != nil {
		return fmt.Errorf("failed to parse public key: %w", err)
	}
	rsaPub, ok := pub.(*rsa.PublicKey)
	if !ok {
		return fmt.Errorf("public key is not RSA")
	}
	if len(stored.Envelope) == 0 {
		return fmt.Errorf("legacy license format rejected; re-activate against a 0.2.0 server")
	}
	envelope, err := licensingcrypto.ParseDeviceEnvelope(stored.Envelope)
	if err != nil {
		return fmt.Errorf("stored license envelope invalid: %w", err)
	}
	if envelope.Fingerprint != strings.TrimSpace(stored.DeviceFingerprint) {
		return fmt.Errorf("stored license fingerprint mismatch - license may be tampered")
	}
	if envelope.SigningKeyID != stored.SigningKeyID || envelope.Serial != stored.Serial {
		return fmt.Errorf("stored license metadata mismatch - license may be tampered")
	}
	if envelope.SigningKeyID != licensingcrypto.SigningKeyIDFromDER(stored.PublicKey) {
		return fmt.Errorf("stored license signing key mismatch")
	}
	digest := licensingcrypto.LicenseEnvelopeDigest(stored.Envelope, stored.DeviceFingerprint)
	if err := rsa.VerifyPSS(rsaPub, crypto.SHA256, digest, stored.Signature, nil); err != nil {
		return fmt.Errorf("signature verification failed: %w", err)
	}
	return nil
}

// BuildStoredLicenseFromResponse constructs a v2 StoredLicense from an
// activation response only after verifying its signature against
// caller-provisioned trusted keys. Legacy v1 responses and unverified
// responses are never returned for persistence.
func BuildStoredLicenseFromResponse(resp *ActivationResponse, fingerprint string, trustedSigningPublicKeysPEM []string) (*StoredLicense, error) {
	if resp == nil {
		return nil, fmt.Errorf("activation response is nil")
	}
	fingerprint, err := validateProofFingerprint(fingerprint)
	if err != nil {
		return nil, err
	}
	envelopeRaw, err := hex.DecodeString(strings.TrimSpace(resp.EncryptedLicense))
	if err != nil {
		return nil, fmt.Errorf("failed to decode encrypted license: %w", err)
	}
	signature, err := hex.DecodeString(strings.TrimSpace(resp.Signature))
	if err != nil {
		return nil, fmt.Errorf("failed to decode signature: %w", err)
	}
	block, _ := pem.Decode([]byte(resp.PublicKey))
	if block == nil {
		return nil, fmt.Errorf("failed to decode PEM public key")
	}
	envelope, err := licensingcrypto.ParseDeviceEnvelope(envelopeRaw)
	if err != nil {
		return nil, fmt.Errorf("legacy license format rejected; re-activate against a 0.2.0 server (%v)", err)
	}
	if envelope.Fingerprint != fingerprint {
		return nil, fmt.Errorf("license envelope fingerprint mismatch")
	}
	stored := &StoredLicense{
		Version:           2,
		Envelope:          envelopeRaw,
		SigningKeyID:      envelope.SigningKeyID,
		Serial:            envelope.Serial,
		Signature:         signature,
		PublicKey:         block.Bytes,
		DeviceFingerprint: fingerprint,
		ExpiresAt:         resp.ExpiresAt,
	}
	if err := VerifyStoredLicenseSignature(stored, trustedSigningPublicKeysPEM); err != nil {
		return nil, err
	}
	return stored, nil
}

// parseTrustedSigningKeys parses PEM RSA public keys, failing closed on empty.
func parseTrustedSigningKeys(pems []string) ([][]byte, error) {
	var keys [][]byte
	for _, value := range pems {
		if strings.TrimSpace(value) == "" {
			continue
		}
		block, rest := pem.Decode([]byte(value))
		if block == nil || block.Type != "PUBLIC KEY" || strings.TrimSpace(string(rest)) != "" {
			return nil, fmt.Errorf("trusted signing key must be one PEM PUBLIC KEY")
		}
		key, err := x509.ParsePKIXPublicKey(block.Bytes)
		if err != nil {
			return nil, fmt.Errorf("invalid trusted signing key: %w", err)
		}
		if _, ok := key.(*rsa.PublicKey); !ok {
			return nil, fmt.Errorf("trusted signing key must be RSA")
		}
		keys = append(keys, append([]byte(nil), block.Bytes...))
	}
	if len(keys) == 0 {
		return nil, fmt.Errorf("trusted server signing public key is required")
	}
	return keys, nil
}

func validateProofFingerprint(fingerprint string) (string, error) {
	fingerprint = normalizeProofFingerprint(fingerprint)
	parts := strings.Split(fingerprint, ":")
	if len(parts) != 4 || parts[0] != "fp" || parts[1] != "v2" {
		return "", fmt.Errorf("invalid device fingerprint format")
	}
	switch parts[2] {
	case "ed25519", "rsa-pss-sha256":
	default:
		return "", fmt.Errorf("unsupported device fingerprint algorithm")
	}
	if len(parts[3]) != 64 {
		return "", fmt.Errorf("invalid device fingerprint hash length")
	}
	if _, err := hex.DecodeString(parts[3]); err != nil {
		return "", fmt.Errorf("invalid device fingerprint hash: %w", err)
	}
	return fingerprint, nil
}

func normalizeProofFingerprint(fingerprint string) string {
	parts := strings.Split(strings.TrimSpace(fingerprint), ":")
	if len(parts) != 4 {
		return strings.TrimSpace(fingerprint)
	}
	return strings.ToLower(parts[0]) + ":" + strings.ToLower(parts[1]) + ":" + strings.ToLower(parts[2]) + ":" + strings.ToLower(parts[3])
}

// GenerateEd25519KeyPair generates an Ed25519 key pair for SSH authentication.
// Returns private key PEM, public key PEM, and any error.
func GenerateEd25519KeyPair() (privateKeyPEM, publicKeyPEM []byte, err error) {
	// Generate Ed25519 key pair
	publicKey, privateKey, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		return nil, nil, fmt.Errorf("failed to generate key: %w", err)
	}

	// Marshal private key to PKCS8 format
	privateKeyBytes, err := x509.MarshalPKCS8PrivateKey(privateKey)
	if err != nil {
		return nil, nil, fmt.Errorf("failed to marshal private key: %w", err)
	}

	// Create PEM block for private key
	privateKeyPEMBlock := &pem.Block{
		Type:  "PRIVATE KEY",
		Bytes: privateKeyBytes,
	}
	privateKeyPEM = pem.EncodeToMemory(privateKeyPEMBlock)

	// Marshal public key
	publicKeyBytes, err := x509.MarshalPKIXPublicKey(publicKey)
	if err != nil {
		return nil, nil, fmt.Errorf("failed to marshal public key: %w", err)
	}

	// Create PEM block for public key
	publicKeyPEMBlock := &pem.Block{
		Type:  "PUBLIC KEY",
		Bytes: publicKeyBytes,
	}
	publicKeyPEM = pem.EncodeToMemory(publicKeyPEMBlock)

	return privateKeyPEM, publicKeyPEM, nil
}

// SaveKeyPairToFiles saves Ed25519 key pair to files with secure permissions.
func SaveKeyPairToFiles(privateKeyPath, publicKeyPath string, privateKeyPEM, publicKeyPEM []byte) error {
	// Write private key with 600 permissions (owner read/write only)
	if err := os.WriteFile(privateKeyPath, privateKeyPEM, 0600); err != nil {
		return fmt.Errorf("failed to write private key: %w", err)
	}

	// Write public key with 644 permissions
	if err := os.WriteFile(publicKeyPath, publicKeyPEM, 0644); err != nil {
		return fmt.Errorf("failed to write public key: %w", err)
	}

	return nil
}

// LoadEd25519PrivateKey loads an Ed25519 private key from a PEM file.
func LoadEd25519PrivateKey(path string) (ed25519.PrivateKey, error) {
	keyData, err := os.ReadFile(path)
	if err != nil {
		return nil, fmt.Errorf("failed to read key file: %w", err)
	}

	block, _ := pem.Decode(keyData)
	if block == nil {
		return nil, fmt.Errorf("failed to decode PEM block")
	}

	key, err := x509.ParsePKCS8PrivateKey(block.Bytes)
	if err != nil {
		return nil, fmt.Errorf("failed to parse private key: %w", err)
	}

	privateKey, ok := key.(ed25519.PrivateKey)
	if !ok {
		return nil, fmt.Errorf("key is not Ed25519 private key")
	}

	return privateKey, nil
}

// SignRequest signs request data using Ed25519 private key.
// Returns base64-encoded signature.
func SignRequest(privateKey ed25519.PrivateKey, data []byte) string {
	signature := ed25519.Sign(privateKey, data)
	return base64.StdEncoding.EncodeToString(signature)
}

// VerifyEd25519Signature verifies an Ed25519 signature.
func VerifyEd25519Signature(publicKey ed25519.PublicKey, data []byte, signatureB64 string) error {
	signature, err := base64.StdEncoding.DecodeString(signatureB64)
	if err != nil {
		return fmt.Errorf("invalid signature encoding: %w", err)
	}

	if !ed25519.Verify(publicKey, data, signature) {
		return fmt.Errorf("signature verification failed")
	}

	return nil
}

// ComputeSHA256 computes SHA256 hash of data and returns hex string.
func ComputeSHA256(data []byte) string {
	hash := sha256.Sum256(data)
	return hex.EncodeToString(hash[:])
}

// ComputeFileSHA256 computes SHA256 hash of a file.
func ComputeFileSHA256(path string) (string, error) {
	data, err := os.ReadFile(path)
	if err != nil {
		return "", fmt.Errorf("failed to read file: %w", err)
	}
	return ComputeSHA256(data), nil
}

// SecureRandomBytes generates cryptographically secure random bytes.
func SecureRandomBytes(n int) ([]byte, error) {
	b := make([]byte, n)
	if _, err := rand.Read(b); err != nil {
		return nil, fmt.Errorf("failed to generate random bytes: %w", err)
	}
	return b, nil
}

// EncryptAESGCM encrypts data using AES-256-GCM.
func EncryptAESGCM(key, plaintext []byte) (ciphertext, nonce []byte, err error) {
	block, err := aes.NewCipher(key)
	if err != nil {
		return nil, nil, fmt.Errorf("failed to create cipher: %w", err)
	}

	gcm, err := cipher.NewGCM(block)
	if err != nil {
		return nil, nil, fmt.Errorf("failed to create GCM: %w", err)
	}

	nonce = make([]byte, gcm.NonceSize())
	if _, err := rand.Read(nonce); err != nil {
		return nil, nil, fmt.Errorf("failed to generate nonce: %w", err)
	}

	ciphertext = gcm.Seal(nil, nonce, plaintext, nil)
	return ciphertext, nonce, nil
}

// DecryptAESGCM decrypts data using AES-256-GCM.
func DecryptAESGCM(key, nonce, ciphertext []byte) ([]byte, error) {
	block, err := aes.NewCipher(key)
	if err != nil {
		return nil, fmt.Errorf("failed to create cipher: %w", err)
	}

	gcm, err := cipher.NewGCM(block)
	if err != nil {
		return nil, fmt.Errorf("failed to create GCM: %w", err)
	}

	plaintext, err := gcm.Open(nil, nonce, ciphertext, nil)
	if err != nil {
		return nil, fmt.Errorf("decryption failed: %w", err)
	}

	return plaintext, nil
}

// SecureDelete overwrites a file with random data before deletion.
func SecureDelete(path string) error {
	// Get file info
	info, err := os.Stat(path)
	if err != nil {
		return err
	}

	// Open file for writing
	file, err := os.OpenFile(path, os.O_WRONLY, 0)
	if err != nil {
		return err
	}
	defer file.Close()

	// Overwrite with random data 3 times
	size := info.Size()
	for i := 0; i < 3; i++ {
		random := make([]byte, size)
		rand.Read(random)
		file.WriteAt(random, 0)
		file.Sync()
	}

	// Finally delete the file
	return os.Remove(path)
}

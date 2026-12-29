package licensing

import (
	"crypto"
	"crypto/ed25519"
	"crypto/rand"
	"crypto/rsa"
	"crypto/sha256"
	"crypto/x509"
	"encoding/hex"
	"encoding/pem"
	"math/big"
	"net/http"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"
)

func TestNewClientFailsClosedWithoutTrustedKeys(t *testing.T) {
	if _, err := NewClient(Config{ConfigDir: t.TempDir(), ServerURL: "https://example.com"}); err == nil {
		t.Fatal("expected error without TrustedSigningPublicKeysPEM")
	}
	if _, err := NewClient(Config{ConfigDir: t.TempDir(), TrustedSigningPublicKeysPEM: []string{"not a pem"}}); err == nil {
		t.Fatal("expected error with malformed trusted key")
	}
}

// A self-signed license (attacker key embedded in the file) must be rejected.
func TestForgedSelfSignedLicenseRejected(t *testing.T) {
	attacker, err := rsa.GenerateKey(rand.Reader, 2048)
	if err != nil {
		t.Fatal(err)
	}
	fp := "fp:v2:ed25519:" + strings.Repeat("ab", 32)
	ct := []byte("forged-ciphertext")
	h := sha256.Sum256(append(append([]byte(nil), ct...), []byte(fp)...))
	sig, err := rsa.SignPSS(rand.Reader, attacker, crypto.SHA256, h[:], nil)
	if err != nil {
		t.Fatal(err)
	}
	der, _ := x509.MarshalPKIXPublicKey(&attacker.PublicKey)
	stored := &StoredLicense{EncryptedData: ct, Signature: sig, PublicKey: der, DeviceFingerprint: fp}
	if err := VerifyStoredLicenseSignature(stored, testTrustedKeysPEM(t)); err == nil {
		t.Fatal("self-signed forged license must not verify against trusted keys")
	}
	if err := VerifyStoredLicenseSignature(stored, nil); err == nil {
		t.Fatal("verification without trusted keys must fail closed")
	}
}

func TestSPKIPinVerifier(t *testing.T) {
	pub, priv, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	template := &x509.Certificate{SerialNumber: big.NewInt(1)}
	certDER, err := x509.CreateCertificate(rand.Reader, template, template, pub, priv)
	if err != nil {
		t.Fatal(err)
	}
	cert, err := x509.ParseCertificate(certDER)
	if err != nil {
		t.Fatal(err)
	}
	pin := SPKIPinForCertificate(cert)
	if err := spkiPinVerifier([]string{strings.ToUpper(pin)})([][]byte{certDER}, nil); err != nil {
		t.Fatalf("matching SPKI pin rejected: %v", err)
	}
	if err := spkiPinVerifier([]string{strings.Repeat("00", 32)})([][]byte{certDER}, nil); err == nil {
		t.Fatal("wrong SPKI pin accepted")
	}
	if err := spkiPinVerifier([]string{pin})(nil, nil); err == nil {
		t.Fatal("empty certs accepted")
	}
}

func TestClockWatermarkRollbackFailsClosed(t *testing.T) {
	cfg := Config{ConfigDir: t.TempDir(), ServerURL: "https://example.com", TrustedSigningPublicKeysPEM: testTrustedKeysPEM(t)}
	c, err := NewClient(cfg)
	if err != nil {
		t.Fatal(err)
	}
	now := time.Now()
	c.advanceClockWatermark(now.Add(24 * time.Hour)) // simulate last-seen tomorrow
	if err := c.checkClockWatermark(now); err == nil {
		t.Fatal("clock before watermark must fail closed")
	}
	if err := c.checkClockWatermark(now.Add(25 * time.Hour)); err != nil {
		t.Fatalf("clock after watermark rejected: %v", err)
	}
	info, err := os.Stat(c.watermarkPath())
	if err != nil {
		t.Fatal(err)
	}
	if info.Mode().Perm() != 0o600 {
		t.Fatalf("watermark perms = %o, want 600", info.Mode().Perm())
	}
}

func TestAllowInsecureHTTPDoesNotSkipTLSVerify(t *testing.T) {
	cfg := Config{ConfigDir: t.TempDir(), ServerURL: "http://127.0.0.1:1", AllowInsecureHTTP: true, TrustedSigningPublicKeysPEM: testTrustedKeysPEM(t)}
	c, err := NewClient(cfg)
	if err != nil {
		t.Fatal(err)
	}
	hc := c.httpClient()
	tr, ok := hc.Transport.(*http.Transport)
	if !ok || tr.TLSClientConfig == nil {
		t.Fatal("expected TLS config on coupon transport")
	}
	if tr.TLSClientConfig.InsecureSkipVerify {
		t.Fatal("AllowInsecureHTTP must not set InsecureSkipVerify")
	}
	if hc.CheckRedirect == nil {
		t.Fatal("redirects must not be followed with license headers")
	}
}

func TestSSHKeyAuth(t *testing.T) {
	pubKey, privKey, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	privBytes, err := x509.MarshalPKCS8PrivateKey(privKey)
	if err != nil {
		t.Fatal(err)
	}
	keyFile := filepath.Join(t.TempDir(), "test_key.pem")
	if err := os.WriteFile(keyFile, pem.EncodeToMemory(&pem.Block{Type: "PRIVATE KEY", Bytes: privBytes}), 0o600); err != nil {
		t.Fatal(err)
	}
	c, err := NewClient(Config{ConfigDir: t.TempDir(), ServerURL: "https://example.com", SSHKeyPath: keyFile, ClientID: "test-client", TrustedSigningPublicKeysPEM: testTrustedKeysPEM(t)})
	if err != nil {
		t.Fatal(err)
	}
	req, _ := http.NewRequest("GET", "https://example.com", nil)
	c.addSSHKeyAuth(req)
	sig, err := hex.DecodeString(req.Header.Get("X-Signature"))
	if err != nil || !ed25519.Verify(pubKey, []byte("test-client:"+req.Header.Get("X-Timestamp")), sig) {
		t.Fatal("SSH auth signature invalid")
	}
}

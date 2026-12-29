package licensing

import (
	"bytes"
	"crypto"
	"crypto/ed25519"
	"crypto/rand"
	"crypto/tls"
	"crypto/x509"
	"encoding/hex"
	"encoding/json"
	"encoding/pem"
	"fmt"
	"io"
	"net/http"
	"os"
	"path/filepath"
	"strconv"
	"strings"
	"time"

	licensingcore "github.com/oarkflow/licensing/pkg/licensing"
)

type CouponRedemption struct {
	ID         string            `json:"id"`
	CouponID   string            `json:"coupon_id"`
	CouponCode string            `json:"coupon_code"`
	LicenseID  string            `json:"license_id"`
	ClientID   string            `json:"client_id"`
	RedeemedBy string            `json:"redeemed_by,omitempty"`
	RedeemedAt time.Time         `json:"redeemed_at"`
	Metadata   map[string]string `json:"metadata,omitempty"`
}

type redeemCouponRequest struct {
	Code       string            `json:"code"`
	RedeemedBy string            `json:"redeemed_by,omitempty"`
	Metadata   map[string]string `json:"metadata,omitempty"`
	// Authentication material: the server checks these against the
	// license and its activated device, and requires a consumed-challenge
	// device proof (purpose "coupon") signed by the pinned device key.
	LicenseKey        string                     `json:"license_key"`
	ClientID          string                     `json:"client_id"`
	Email             string                     `json:"email"`
	DeviceFingerprint string                     `json:"device_fingerprint"`
	DeviceProof       *licensingcore.DeviceProof `json:"device_proof"`
}

type redeemCouponResponse struct {
	License    *LicenseData      `json:"license"`
	Redemption *CouponRedemption `json:"redemption"`
}

// ApplyCoupon redeems a coupon for the active license and refreshes the stored
// local license file so the updated entitlements are available immediately.
func (c *Client) ApplyCoupon(code string) (*LicenseData, *CouponRedemption, error) {
	code = strings.TrimSpace(code)
	if code == "" {
		return nil, nil, fmt.Errorf("coupon code is required")
	}

	license, err := c.Verify()
	if err != nil {
		return nil, nil, fmt.Errorf("failed to load active license: %w", err)
	}

	fingerprint, err := c.GetDeviceFingerprint()
	if err != nil {
		return nil, nil, fmt.Errorf("failed to get device fingerprint: %w", err)
	}
	proof, err := c.couponDeviceProof(license, fingerprint)
	if err != nil {
		return nil, nil, err
	}
	reqBody, err := json.Marshal(redeemCouponRequest{
		Code:              code,
		RedeemedBy:        strings.TrimSpace(license.Email),
		LicenseKey:        strings.TrimSpace(license.LicenseKey),
		ClientID:          strings.TrimSpace(license.ClientID),
		Email:             strings.TrimSpace(license.Email),
		DeviceFingerprint: fingerprint,
		DeviceProof:       proof,
	})
	if err != nil {
		return nil, nil, fmt.Errorf("failed to marshal coupon request: %w", err)
	}

	req, err := http.NewRequest(http.MethodPost, c.ServerURL()+"/api/licenses/"+license.ID+"/coupons", bytes.NewReader(reqBody))
	if err != nil {
		return nil, nil, fmt.Errorf("failed to build coupon request: %w", err)
	}
	req.Header.Set("Content-Type", "application/json")
	req.Header.Set("User-Agent", c.userAgent())
	req.Header.Set("X-License-Key", strings.TrimSpace(license.LicenseKey))
	req.Header.Set("X-Client-ID", strings.TrimSpace(license.ClientID))
	req.Header.Set("X-Device-Fingerprint", fingerprint)
	c.addSSHKeyAuth(req)

	resp, err := c.httpClient().Do(req)
	if err != nil {
		return nil, nil, fmt.Errorf("failed to redeem coupon: %w", err)
	}
	defer resp.Body.Close()

	var redeemResp redeemCouponResponse
	if err := decodeAPIResponse(resp, &redeemResp); err != nil {
		return nil, nil, err
	}

	refreshed, err := c.refreshLicense(license)
	if err != nil {
		return redeemResp.License, redeemResp.Redemption, fmt.Errorf("coupon redeemed but failed to refresh local license file: %w", err)
	}
	return refreshed, redeemResp.Redemption, nil
}

// couponDeviceProof fetches a fresh single-use challenge (purpose
// "coupon") and signs the canonical device-proof payload with the
// enrolled software device key. The server consumes the challenge and
// verifies against the device's pinned key; product_id is bound to the
// license's product, matching the server-side reconstruction.
//
// pkg/client does not export a proof builder, so this uses the exported
// canonical payload from pkg/licensing plus the software key file. For
// TPM/OS-keyring device keys there is no accessible signing key here:
// fail closed with a clear error instead of sending an unsigned request
// the server would 401.
func (c *Client) couponDeviceProof(license *LicenseData, fingerprint string) (*licensingcore.DeviceProof, error) {
	priv, pub, err := c.loadSoftwareDeviceKey(fingerprint)
	if err != nil {
		return nil, err
	}
	challenge, err := c.requestDeviceChallenge("coupon")
	if err != nil {
		return nil, err
	}
	payload := licensingcore.DeviceProofPayload{
		Purpose:     "coupon",
		ChallengeID: challenge.ChallengeID,
		Nonce:       challenge.Nonce,
		LicenseKey:  strings.TrimSpace(license.LicenseKey),
		ClientID:    strings.TrimSpace(license.ClientID),
		Email:       strings.TrimSpace(license.Email),
		ProductID:   strings.TrimSpace(license.ProductID),
		Fingerprint: fingerprint,
		PublicKey:   pub,
	}
	sig := ed25519.Sign(priv, licensingcore.CanonicalDeviceProofPayload(payload))
	return &licensingcore.DeviceProof{
		Version:            licensingcore.DeviceProofVersionV2,
		Purpose:            "coupon",
		ChallengeID:        challenge.ChallengeID,
		Nonce:              challenge.Nonce,
		Fingerprint:        fingerprint,
		KeyID:              licensingcore.DeviceProofPublicKeyID(pub),
		KeyProvider:        "software-file",
		PublicKeyAlgorithm: licensingcore.DeviceProofAlgorithmEd25519,
		PublicKey:          licensingcore.EncodeDeviceProofBytes(pub),
		Signature:          licensingcore.EncodeDeviceProofBytes(sig),
		Attestation:        map[string]string{"type": "software", "status": "file"},
	}, nil
}

type deviceChallengeResponse struct {
	ChallengeID string    `json:"challenge_id"`
	Nonce       string    `json:"nonce"`
	Purpose     string    `json:"purpose"`
	ExpiresAt   time.Time `json:"expires_at"`
}

func (c *Client) requestDeviceChallenge(purpose string) (*deviceChallengeResponse, error) {
	body, err := json.Marshal(map[string]string{"purpose": purpose})
	if err != nil {
		return nil, err
	}
	req, err := http.NewRequest(http.MethodPost, c.ServerURL()+"/api/device/challenge", bytes.NewReader(body))
	if err != nil {
		return nil, fmt.Errorf("failed to build device challenge request: %w", err)
	}
	req.Header.Set("Content-Type", "application/json")
	req.Header.Set("User-Agent", c.userAgent())
	resp, err := c.httpClient().Do(req)
	if err != nil {
		return nil, fmt.Errorf("failed to request device challenge: %w", err)
	}
	defer resp.Body.Close()
	var challenge deviceChallengeResponse
	if err := decodeAPIResponse(resp, &challenge); err != nil {
		return nil, fmt.Errorf("device challenge failed: %w", err)
	}
	if challenge.ChallengeID == "" || challenge.Nonce == "" {
		return nil, fmt.Errorf("device challenge response missing challenge_id/nonce")
	}
	return &challenge, nil
}

// loadSoftwareDeviceKey reads the enrolled Ed25519 software device key
// and verifies it matches the activated fingerprint.
func (c *Client) loadSoftwareDeviceKey(fingerprint string) (ed25519.PrivateKey, ed25519.PublicKey, error) {
	path := strings.TrimSpace(c.config.DeviceKeyFile)
	if path == "" {
		path = filepath.Join(c.config.ConfigDir, "device_ed25519.pem")
	} else if !filepath.IsAbs(path) {
		path = filepath.Join(c.config.ConfigDir, path)
	}
	data, err := os.ReadFile(path)
	if err != nil {
		return nil, nil, fmt.Errorf("coupon redemption requires a device proof, but the software device key is not readable at %s (TPM/OS-keyring device keys cannot sign coupon proofs in this SDK yet): %w", path, err)
	}
	block, _ := pem.Decode(data)
	if block == nil {
		return nil, nil, fmt.Errorf("device key at %s is not PEM", path)
	}
	parsed, err := x509.ParsePKCS8PrivateKey(block.Bytes)
	if err != nil {
		return nil, nil, fmt.Errorf("parse device key: %w", err)
	}
	priv, ok := parsed.(ed25519.PrivateKey)
	if !ok {
		return nil, nil, fmt.Errorf("device key is not Ed25519; coupon proof unsupported for this key type")
	}
	pub := priv.Public().(ed25519.PublicKey)
	if got := licensingcore.DeviceProofFingerprint(licensingcore.DeviceProofAlgorithmEd25519, pub); got != strings.TrimSpace(fingerprint) {
		return nil, nil, fmt.Errorf("software device key does not match activated device fingerprint (TPM/OS-keyring device keys cannot sign coupon proofs in this SDK yet)")
	}
	return priv, pub, nil
}

// refreshLicense re-activates through the core client, which performs the
// device-proof challenge and verifies the new license's signature against
// the trusted keys BEFORE overwriting the stored license. A fake/MITM
// response therefore cannot destroy the existing valid license.
func (c *Client) refreshLicense(current *LicenseData) (*LicenseData, error) {
	if err := c.Activate(strings.TrimSpace(current.Email), strings.TrimSpace(current.ClientID), strings.TrimSpace(current.LicenseKey)); err != nil {
		return nil, fmt.Errorf("failed to refresh license: %w", err)
	}
	return c.Verify()
}

func (c *Client) httpClient() *http.Client {
	transport := http.DefaultTransport.(*http.Transport).Clone()
	// AllowInsecureHTTP only permits http:// URLs; it never disables TLS
	// verification for https:// URLs.
	tlsConfig := &tls.Config{MinVersion: tls.VersionTLS12}
	if strings.TrimSpace(c.config.CACertPath) != "" {
		caBytes, err := os.ReadFile(c.config.CACertPath)
		if err == nil {
			pool := x509.NewCertPool()
			if pool.AppendCertsFromPEM(caBytes) {
				tlsConfig.RootCAs = pool
			}
		}
	}
	if len(c.config.PinnedSPKIHashes) > 0 {
		verifier := spkiPinVerifier(c.config.PinnedSPKIHashes)
		tlsConfig.VerifyConnection = func(cs tls.ConnectionState) error {
			raw := make([][]byte, len(cs.PeerCertificates))
			for i, cert := range cs.PeerCertificates {
				raw[i] = cert.Raw
			}
			return verifier(raw, cs.VerifiedChains)
		}
	}
	transport.TLSClientConfig = tlsConfig
	return &http.Client{
		Timeout:   c.config.HTTPTimeout,
		Transport: transport,
		// Never follow redirects with license-key headers attached.
		CheckRedirect: func(req *http.Request, via []*http.Request) error {
			return http.ErrUseLastResponse
		},
	}
}

func (c *Client) addSSHKeyAuth(r *http.Request) {
	if c.config.SSHKeyPath == "" || c.config.ClientID == "" {
		return
	}
	data, err := os.ReadFile(c.config.SSHKeyPath)
	if err != nil {
		return
	}
	block, _ := pem.Decode(data)
	if block == nil {
		return
	}
	privKey, err := x509.ParsePKCS8PrivateKey(block.Bytes)
	if err != nil {
		return
	}
	edKey, ok := privKey.(ed25519.PrivateKey)
	if !ok {
		return
	}
	ts := strconv.FormatInt(time.Now().UnixMilli(), 10)
	msg := c.config.ClientID + ":" + ts
	sig, err := edKey.Sign(rand.Reader, []byte(msg), crypto.Hash(0))
	if err != nil {
		return
	}
	r.Header.Set("X-Client-ID", c.config.ClientID)
	r.Header.Set("X-Timestamp", ts)
	r.Header.Set("X-Signature", hex.EncodeToString(sig))
}

func (c *Client) userAgent() string {
	appName := strings.TrimSpace(c.config.AppName)
	if appName == "" {
		appName = "licensing-go"
	}
	appVersion := strings.TrimSpace(c.config.AppVersion)
	if appVersion == "" {
		appVersion = "dev"
	}
	return appName + "/" + appVersion
}

func decodeAPIResponse(resp *http.Response, out interface{}) error {
	body, err := io.ReadAll(io.LimitReader(resp.Body, 1<<20))
	if err != nil {
		return fmt.Errorf("failed to read response: %w", err)
	}
	if resp.StatusCode < 200 || resp.StatusCode >= 300 {
		msg := strings.TrimSpace(extractResponseMessage(body))
		if msg == "" {
			msg = resp.Status
		}
		return fmt.Errorf("%s", msg)
	}
	if out == nil || len(body) == 0 {
		return nil
	}
	if err := json.Unmarshal(body, out); err != nil {
		return fmt.Errorf("failed to decode response: %w", err)
	}
	return nil
}

func extractResponseMessage(body []byte) string {
	var payload struct {
		Error   string `json:"error"`
		Message string `json:"message"`
	}
	if err := json.Unmarshal(body, &payload); err == nil {
		if strings.TrimSpace(payload.Error) != "" {
			return payload.Error
		}
		if strings.TrimSpace(payload.Message) != "" {
			return payload.Message
		}
	}
	return string(bytes.TrimSpace(body))
}

package licensing

import (
	"crypto"
	"crypto/ed25519"
	"crypto/rand"
	"crypto/rsa"
	"crypto/x509"
	"encoding/hex"
	"encoding/json"
	"encoding/pem"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	licensingcrypto "github.com/oarkflow/licensing/pkg/crypto"
	licensingcore "github.com/oarkflow/licensing/pkg/licensing"
)

func TestApplyCouponRefreshesStoredLicenseEntitlements(t *testing.T) {
	var couponCalls atomic.Int32
	var verifyCalls atomic.Int32

	initial := &LicenseData{
		ID:          "lic-123",
		ClientID:    "client-123",
		Email:       "user@example.com",
		ProductID:   "prod-1",
		PlanSlug:    "starter",
		LicenseKey:  "ABCD-EFGH-IJKL-MNOP-QRST-UVWX-YZ12-3456",
		ExpiresAt:   time.Now().Add(24 * time.Hour),
		CheckMode:   "custom",
		LastCheckAt: time.Now(),
		NextCheckAt: time.Now().Add(12 * time.Hour),
		Entitlements: &LicenseEntitlements{
			ProductID: "prod-1",
			PlanSlug:  "starter",
			Features: map[string]FeatureGrant{
				"files": {
					FeatureSlug: "files",
					Enabled:     true,
					Scopes: map[string]ScopeGrant{
						"export": {ScopeSlug: "export", Permission: ScopePermissionDeny},
					},
				},
			},
		},
	}

	updated := &LicenseData{
		ID:          initial.ID,
		ClientID:    initial.ClientID,
		Email:       initial.Email,
		ProductID:   initial.ProductID,
		PlanSlug:    initial.PlanSlug,
		LicenseKey:  initial.LicenseKey,
		ExpiresAt:   initial.ExpiresAt,
		CheckMode:   initial.CheckMode,
		LastCheckAt: initial.LastCheckAt,
		NextCheckAt: initial.NextCheckAt,
		Entitlements: &LicenseEntitlements{
			ProductID: "prod-1",
			PlanSlug:  "starter",
			Features: map[string]FeatureGrant{
				"files": {
					FeatureSlug: "files",
					Enabled:     true,
					Scopes: map[string]ScopeGrant{
						"export": {ScopeSlug: "export", Permission: ScopePermissionAllow},
					},
				},
			},
		},
	}

	var fingerprint, configDir string
	var redeemed atomic.Bool
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		switch {
		case r.Method == http.MethodPost && r.URL.Path == "/api/licenses/lic-123/coupons":
			couponCalls.Add(1)
			redeemed.Store(true)
			var req redeemCouponRequest
			if err := json.NewDecoder(r.Body).Decode(&req); err != nil {
				t.Fatalf("failed to decode coupon request: %v", err)
			}
			if req.Code != "BONUS_EXPORT" {
				t.Fatalf("unexpected coupon code %q", req.Code)
			}
			if req.LicenseKey == "" || req.ClientID == "" || req.DeviceFingerprint == "" || r.Header.Get("X-License-Key") == "" {
				t.Fatal("coupon request must be authenticated with license credentials + fingerprint")
			}
			if req.DeviceProof == nil || req.DeviceProof.Purpose != "coupon" || req.DeviceProof.ChallengeID == "" || req.DeviceProof.Signature == "" {
				t.Fatalf("coupon request must carry a consumed-challenge device proof (purpose coupon): %+v", req.DeviceProof)
			}
			// Verify exactly as the server does (pinned-key signature over
			// the canonical payload, product bound to the license).
			if _, err := licensingcore.VerifyDeviceProofSignature(req.DeviceProof, licensingcore.DeviceProofPayload{
				Purpose: "coupon", ChallengeID: req.DeviceProof.ChallengeID, Nonce: req.DeviceProof.Nonce,
				LicenseKey: req.LicenseKey, ClientID: req.ClientID, Email: req.Email,
				ProductID: "prod-1", Fingerprint: req.DeviceFingerprint,
			}); err != nil {
				t.Fatalf("coupon device proof does not verify: %v", err)
			}
			_ = json.NewEncoder(w).Encode(redeemCouponResponse{
				License: updated,
				Redemption: &CouponRedemption{
					ID:         "red-1",
					CouponID:   "coupon-1",
					CouponCode: req.Code,
					LicenseID:  initial.ID,
					ClientID:   initial.ClientID,
					RedeemedBy: initial.Email,
					RedeemedAt: time.Now().UTC(),
				},
			})
		case r.Method == http.MethodPost && r.URL.Path == "/api/device/challenge":
			_ = json.NewEncoder(w).Encode(map[string]any{"challenge_id": "ch-1", "nonce": "bm9uY2U=", "expires_at": time.Now().Add(time.Minute)})
		case r.Method == http.MethodPost && r.URL.Path == "/api/activate":
			verifyCalls.Add(1)
			// Activation body is a secure-transport envelope containing the
			// device proof; assert the envelope + fingerprint headers.
			if r.Header.Get("X-Secure-Transport") == "" && r.Header.Get("X-License-Fingerprint") == "" && r.Header.Get("X-Device-Fingerprint") == "" {
				t.Errorf("refresh activation missing secure/fingerprint headers: %v", r.Header)
			}
			lic := initial
			if redeemed.Load() {
				lic = updated
			}
			resp := mustActivationResponse(t, configDir, fingerprint, lic)
			_ = json.NewEncoder(w).Encode(resp)
		default:
			http.NotFound(w, r)
		}
	}))
	defer server.Close()

	cfg := Config{
		ServerURL:                   server.URL,
		ConfigDir:                   t.TempDir(),
		LicenseFile:                 "license.dat",
		AppName:                     "coupon-test",
		AppVersion:                  "1.0.0",
		AllowInsecureHTTP:           true,
		TrustedSigningPublicKeysPEM: testTrustedKeysPEM(t),
		DeviceKeyProvider:           "software",
		DeviceKeyFile:               "device_ed25519.pem",
	}
	configDir = cfg.ConfigDir
	client, err := NewClient(cfg)
	if err != nil {
		t.Fatalf("failed to create client: %v", err)
	}

	fingerprint, err = client.GetDeviceFingerprint()
	if err != nil {
		t.Fatalf("failed to get fingerprint: %v", err)
	}

	// Seed through real activation so the core client writes the v2
	// envelope + authenticated license state.
	if err := client.Activate(initial.Email, initial.ClientID, initial.LicenseKey); err != nil {
		t.Fatalf("failed to seed license via activation: %v", err)
	}
	verifyCalls.Store(0)

	before, err := client.Verify()
	if err != nil {
		t.Fatalf("failed to verify initial license: %v", err)
	}
	if before.HasScope("files", "export") {
		t.Fatal("expected export scope to be unavailable before coupon redemption")
	}

	refreshed, redemption, err := client.ApplyCoupon("BONUS_EXPORT")
	if err != nil {
		t.Fatalf("apply coupon failed: %v", err)
	}
	if redemption == nil || redemption.CouponCode != "BONUS_EXPORT" {
		t.Fatalf("unexpected redemption response: %#v", redemption)
	}
	if !refreshed.HasScope("files", "export") {
		t.Fatal("expected refreshed license to include export scope")
	}

	after, err := client.Verify()
	if err != nil {
		t.Fatalf("failed to verify refreshed license: %v", err)
	}
	if !after.HasScope("files", "export") {
		t.Fatal("expected stored license file to contain refreshed entitlements")
	}
	if couponCalls.Load() != 1 {
		t.Fatalf("expected one coupon request, got %d", couponCalls.Load())
	}
	if verifyCalls.Load() != 1 {
		t.Fatalf("expected one device-proof refresh activation, got %d", verifyCalls.Load())
	}
	if _, err := os.Stat(filepath.Join(cfg.ConfigDir, cfg.LicenseFile+".chk")); err != nil {
		t.Fatalf("expected checksum file to be updated: %v", err)
	}
}

func TestApplyCouponRequiresCode(t *testing.T) {
	cfg := Config{
		ConfigDir:                   t.TempDir(),
		ServerURL:                   "http://127.0.0.1:1",
		AllowInsecureHTTP:           true,
		TrustedSigningPublicKeysPEM: testTrustedKeysPEM(t),
		DeviceKeyProvider:           "software",
		DeviceKeyFile:               "device_ed25519.pem",
	}
	client, err := NewClient(cfg)
	if err != nil {
		t.Fatalf("failed to create client: %v", err)
	}

	_, _, err = client.ApplyCoupon("   ")
	if err == nil {
		t.Fatal("expected error for empty coupon code")
	}
	if !strings.Contains(err.Error(), "coupon code is required") {
		t.Fatalf("unexpected error: %v", err)
	}
}

func TestApplyCouponReturnsRedeemFailureWithoutRewritingLicense(t *testing.T) {
	var fingerprint, configDir string
	var initial *LicenseData
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		switch {
		case r.Method == http.MethodPost && r.URL.Path == "/api/licenses/lic-123/coupons":
			w.WriteHeader(http.StatusBadRequest)
			_ = json.NewEncoder(w).Encode(map[string]any{"error": "coupon has expired"})
		case r.Method == http.MethodPost && r.URL.Path == "/api/device/challenge":
			_ = json.NewEncoder(w).Encode(map[string]any{"challenge_id": "ch-1", "nonce": "bm9uY2U=", "expires_at": time.Now().Add(time.Minute)})
		case r.Method == http.MethodPost && r.URL.Path == "/api/activate":
			_ = json.NewEncoder(w).Encode(mustActivationResponse(t, configDir, fingerprint, initial))
		default:
			http.NotFound(w, r)
		}
	}))
	defer server.Close()

	initial = &LicenseData{
		ID:          "lic-123",
		ClientID:    "client-123",
		Email:       "user@example.com",
		ProductID:   "prod-1",
		PlanSlug:    "starter",
		LicenseKey:  "ABCD-EFGH-IJKL-MNOP-QRST-UVWX-YZ12-3456",
		ExpiresAt:   time.Now().Add(24 * time.Hour),
		CheckMode:   "custom",
		LastCheckAt: time.Now(),
		NextCheckAt: time.Now().Add(12 * time.Hour),
		Entitlements: &LicenseEntitlements{
			ProductID: "prod-1",
			PlanSlug:  "starter",
			Features: map[string]FeatureGrant{
				"files": {
					FeatureSlug: "files",
					Enabled:     true,
					Scopes: map[string]ScopeGrant{
						"export": {ScopeSlug: "export", Permission: ScopePermissionDeny},
					},
				},
			},
		},
	}

	cfg := Config{
		ServerURL:                   server.URL,
		ConfigDir:                   t.TempDir(),
		LicenseFile:                 "license.dat",
		AppName:                     "coupon-test",
		AppVersion:                  "1.0.0",
		AllowInsecureHTTP:           true,
		TrustedSigningPublicKeysPEM: testTrustedKeysPEM(t),
		DeviceKeyProvider:           "software",
		DeviceKeyFile:               "device_ed25519.pem",
	}
	configDir = cfg.ConfigDir
	client, err := NewClient(cfg)
	if err != nil {
		t.Fatalf("failed to create client: %v", err)
	}

	fingerprint, err = client.GetDeviceFingerprint()
	if err != nil {
		t.Fatalf("failed to get fingerprint: %v", err)
	}
	// Seed through real activation so the core client writes the v2
	// envelope + authenticated license state.
	if err := client.Activate(initial.Email, initial.ClientID, initial.LicenseKey); err != nil {
		t.Fatalf("failed to seed license via activation: %v", err)
	}

	before, err := client.Verify()
	if err != nil {
		t.Fatalf("failed to verify initial license: %v", err)
	}
	if before.HasScope("files", "export") {
		t.Fatal("expected export scope to be unavailable before coupon redemption")
	}

	_, _, err = client.ApplyCoupon("EXPIRED")
	if err == nil {
		t.Fatal("expected coupon redemption error")
	}
	if !strings.Contains(err.Error(), "coupon has expired") {
		t.Fatalf("unexpected error: %v", err)
	}

	after, err := client.Verify()
	if err != nil {
		t.Fatalf("failed to verify license after failed redemption: %v", err)
	}
	if after.HasScope("files", "export") {
		t.Fatal("license entitlements should remain unchanged after failed redemption")
	}
}

var testSigningKey *rsa.PrivateKey

func testTrustedKeysPEM(t *testing.T) []string {
	t.Helper()
	if testSigningKey == nil {
		k, err := rsa.GenerateKey(rand.Reader, 2048)
		if err != nil {
			t.Fatalf("generate test signing key: %v", err)
		}
		testSigningKey = k
	}
	der, err := x509.MarshalPKIXPublicKey(&testSigningKey.PublicKey)
	if err != nil {
		t.Fatalf("marshal test public key: %v", err)
	}
	return []string{string(pem.EncodeToMemory(&pem.Block{Type: "PUBLIC KEY", Bytes: der}))}
}

var testEnvelopeSerial atomic.Uint64

// mustActivationResponse builds a genuine v2 device-sealed activation
// response: the payload (session key || license JSON) is sealed to the
// client's enrolled Ed25519 device key and RSA-PSS signed over
// LicenseEnvelopeDigest, exactly as a 0.2.0 server does.
func mustActivationResponse(t *testing.T, configDir, fingerprint string, license *LicenseData) *ActivationResponse {
	t.Helper()
	_ = testTrustedKeysPEM(t)
	privateKey := testSigningKey
	licenseJSON, err := json.Marshal(license)
	if err != nil {
		t.Fatalf("failed to marshal license: %v", err)
	}
	sessionKey := make([]byte, 32)
	if _, err := rand.Read(sessionKey); err != nil {
		t.Fatalf("failed to generate session key: %v", err)
	}
	// The software device key the client enrolled (forced in test config).
	keyPEM, err := os.ReadFile(filepath.Join(configDir, "device_ed25519.pem"))
	if err != nil {
		t.Fatalf("read device key: %v", err)
	}
	block, _ := pem.Decode(keyPEM)
	if block == nil {
		t.Fatal("device key is not PEM")
	}
	parsed, err := x509.ParsePKCS8PrivateKey(block.Bytes)
	if err != nil {
		t.Fatalf("parse device key: %v", err)
	}
	devicePriv, ok := parsed.(ed25519.PrivateKey)
	if !ok {
		t.Fatalf("device key is %T, want ed25519", parsed)
	}
	pubDER, err := x509.MarshalPKIXPublicKey(&privateKey.PublicKey)
	if err != nil {
		t.Fatalf("marshal public key: %v", err)
	}
	_, envelopeRaw, err := licensingcrypto.SealToDevice(
		licensingcrypto.DeviceKeyAlgEd25519,
		[]byte(devicePriv.Public().(ed25519.PublicKey)),
		licensingcrypto.SigningKeyIDFromDER(pubDER),
		fingerprint,
		testEnvelopeSerial.Add(1),
		append(sessionKey, licenseJSON...),
	)
	if err != nil {
		t.Fatalf("seal license to device: %v", err)
	}
	digest := licensingcrypto.LicenseEnvelopeDigest(envelopeRaw, fingerprint)
	signature, err := rsa.SignPSS(rand.Reader, privateKey, crypto.SHA256, digest, nil)
	if err != nil {
		t.Fatalf("sign license: %v", err)
	}
	pubPEM := pem.EncodeToMemory(&pem.Block{Type: "PUBLIC KEY", Bytes: pubDER})
	return &ActivationResponse{
		Success:          true,
		Message:          "ok",
		EncryptedLicense: hex.EncodeToString(envelopeRaw),
		Signature:        hex.EncodeToString(signature),
		PublicKey:        string(pubPEM),
		ExpiresAt:        license.ExpiresAt,
	}
}

package licensing

import (
	"crypto/sha256"
	"crypto/subtle"
	"crypto/x509"
	"encoding/hex"
	"fmt"
	"strings"
)

// spkiPinVerifier enforces hex SHA-256 SPKI pins as an ADDITIONAL check.
// It is installed via VerifyConnection after normal verification, so chain,
// hostname and expiry checks are never skipped.
func spkiPinVerifier(pins []string) func([][]byte, [][]*x509.Certificate) error {
	normalized := make([]string, 0, len(pins))
	for _, p := range pins {
		normalized = append(normalized, strings.ToLower(strings.TrimSpace(p)))
	}
	return func(rawCerts [][]byte, _ [][]*x509.Certificate) error {
		if len(rawCerts) == 0 {
			return fmt.Errorf("no server certificates presented")
		}
		cert, err := x509.ParseCertificate(rawCerts[0])
		if err != nil {
			return fmt.Errorf("failed to parse server certificate: %w", err)
		}
		h := sha256.Sum256(cert.RawSubjectPublicKeyInfo)
		got := hex.EncodeToString(h[:])
		for _, pin := range normalized {
			if subtle.ConstantTimeCompare([]byte(got), []byte(pin)) == 1 {
				return nil
			}
		}
		return fmt.Errorf("certificate SPKI pin mismatch")
	}
}

// SPKIPinForCertificate returns the pin value for a leaf certificate (ops helper).
func SPKIPinForCertificate(cert *x509.Certificate) string {
	h := sha256.Sum256(cert.RawSubjectPublicKeyInfo)
	return hex.EncodeToString(h[:])
}

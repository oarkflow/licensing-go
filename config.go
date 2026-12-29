package licensing

import (
	"fmt"
	"os"
	"path/filepath"
	"strings"
	"time"

	"github.com/oarkflow/licensing/pkg/client"
)

// Config controls how the licensing client persists data and contacts the server.
type Config struct {
	ConfigDir   string // Directory for license storage (default: ~/.licensing)
	DefaultDir  string // Default config directory name (default: .licensing)
	LicenseFile string // Stored-license filename inside ConfigDir (default: .license.dat)
	ServerURL   string // License server URL (HTTPS required unless AllowInsecureHTTP)
	AppName     string
	AppVersion  string
	ProductID   string // Product ID or slug to validate license against
	HTTPTimeout time.Duration
	CACertPath  string // Custom CA bundle; replaces system roots for coupon requests

	// TrustedSigningPublicKeysPEM is REQUIRED: the server's RSA signing public
	// key(s) as PEM "PUBLIC KEY", provisioned with the application (embedded or
	// delivered out-of-band), never taken from a license file or server response.
	// Supply current + next key during rotation overlap. NewClient fails closed
	// when empty or unparseable.
	TrustedSigningPublicKeysPEM []string

	// AllowInsecureHTTP permits http:// server URLs for local development only.
	// It never disables TLS certificate verification for https:// URLs.
	AllowInsecureHTTP bool

	// MaxOfflineGrace caps how long a cached license may be used after the last
	// successful server check (default 7 days). Wired to the core client.
	MaxOfflineGrace time.Duration
	// Deprecated: use MaxOfflineGrace. If set and MaxOfflineGrace is zero, the
	// smaller of OfflineGracePeriod and MaxOfflineDays (when >0) is used.
	OfflineGracePeriod time.Duration
	MaxOfflineDays     int

	// PinnedSPKIHashes optionally pins the coupon-request TLS connection to
	// hex SHA-256 hashes of the leaf certificate's SubjectPublicKeyInfo.
	// Normal chain/hostname/expiry verification still applies; pinning is an
	// additional check, and at least two pins (current + backup) are advised.
	// NOTE: activation/verify use the core client, which has no pinning hook yet.
	PinnedSPKIHashes []string

	DeviceKeyFile     string
	DeviceKeyProvider string // "auto", "tpm", "os", or "software"
	DeviceKeyName     string
	TPMDevice         string

	SSHKeyPath string // optional Ed25519 key for signed coupon requests
	ClientID   string // client identifier paired with SSHKeyPath

	// CredentialsFilePath, when set explicitly by the application, is the only
	// credentials file EnsureActivated/Run will load. There is no implicit
	// ./licensing.json lookup in the working directory.
	CredentialsFilePath string
	// AllowStdinCredentials permits reading one bounded JSON credentials object
	// from stdin when it is not a terminal. Off by default so the SDK never
	// consumes the host application's stdin uninvited.
	AllowStdinCredentials bool
	// BackgroundCheckInterval bounds RunBackgroundVerification polling
	// (default 1h, minimum 1s).
	BackgroundCheckInterval time.Duration
}

func (cfg Config) toClientConfig() client.Config {
	return client.Config{
		ConfigDir:                   cfg.ConfigDir,
		DefaultDir:                  cfg.DefaultDir,
		LicenseFile:                 cfg.LicenseFile,
		ServerURL:                   cfg.ServerURL,
		AppName:                     cfg.AppName,
		AppVersion:                  cfg.AppVersion,
		ProductID:                   cfg.ProductID,
		HTTPTimeout:                 cfg.HTTPTimeout,
		MaxOfflineGrace:             cfg.MaxOfflineGrace,
		CACertPath:                  cfg.CACertPath,
		TrustedSigningPublicKeysPEM: append([]string(nil), cfg.TrustedSigningPublicKeysPEM...),
		AllowInsecureHTTP:           cfg.AllowInsecureHTTP,
		DeviceKeyFile:               cfg.DeviceKeyFile,
		DeviceKeyProvider:           cfg.DeviceKeyProvider,
		DeviceKeyName:               cfg.DeviceKeyName,
		TPMDevice:                   cfg.TPMDevice,
	}
}

// Validate fails closed on missing trust anchor or malformed pins.
func (cfg Config) Validate() error {
	keys := 0
	for _, k := range cfg.TrustedSigningPublicKeysPEM {
		if strings.TrimSpace(k) != "" {
			keys++
		}
	}
	if keys == 0 {
		return fmt.Errorf("TrustedSigningPublicKeysPEM is required: provision the server RSA signing public key with the application")
	}
	if _, err := parseTrustedSigningKeys(cfg.TrustedSigningPublicKeysPEM); err != nil {
		return err
	}
	for _, pin := range cfg.PinnedSPKIHashes {
		if len(strings.TrimSpace(pin)) != 64 {
			return fmt.Errorf("PinnedSPKIHashes entries must be 64-char hex SHA-256")
		}
	}
	return nil
}

// ResolveClientConfig builds a Config with SDK defaults without reading environment variables.
func ResolveClientConfig(cfg Config) Config {
	home, _ := os.UserHomeDir()
	if cfg.DefaultDir == "" && home != "" {
		cfg.DefaultDir = DefaultConfigDir
	}
	if cfg.ConfigDir == "" && home != "" {
		cfg.ConfigDir = filepath.Join(home, cfg.DefaultDir)
	}
	if cfg.LicenseFile == "" {
		cfg.LicenseFile = DefaultLicenseFile
	}
	if cfg.HTTPTimeout <= 0 {
		cfg.HTTPTimeout = 15 * time.Second
	}
	if cfg.ServerURL == "" {
		cfg.ServerURL = DefaultServerURL
	}
	if cfg.MaxOfflineGrace <= 0 {
		cfg.MaxOfflineGrace = cfg.OfflineGracePeriod
		if cfg.MaxOfflineDays > 0 {
			days := time.Duration(cfg.MaxOfflineDays) * 24 * time.Hour
			if cfg.MaxOfflineGrace <= 0 || days < cfg.MaxOfflineGrace {
				cfg.MaxOfflineGrace = days
			}
		}
	}
	if cfg.MaxOfflineGrace <= 0 {
		cfg.MaxOfflineGrace = 7 * 24 * time.Hour
	}
	if cfg.BackgroundCheckInterval < time.Second {
		cfg.BackgroundCheckInterval = time.Hour
	}
	return cfg
}

// ResolveCredentials returns nil: credentials come from an explicit
// CredentialsFilePath, opt-in stdin, a custom prompter, or interactive prompt.
func ResolveCredentials() (*Credentials, error) { return nil, nil }

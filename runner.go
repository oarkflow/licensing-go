package licensing

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"os"
	"os/exec"
	"strings"

	"github.com/charmbracelet/huh"
	"github.com/mattn/go-isatty"
	"github.com/oarkflow/zlog"
)

// Credentials holds license activation credentials
type Credentials struct {
	Email      string `json:"email"`
	ClientID   string `json:"client_id"`
	LicenseKey string `json:"license_key"`
	IsTrial    bool   `json:"is_trial,omitempty"`
	// Source indicates where these credentials were obtained (e.g. "stdin", "file", "param").
	// It is not serialized to JSON when sent to the activation server.
	Source string `json:"-"`
}

// LicensedAppFunc is the function signature for the licensed application handler
type LicensedAppFunc func(ctx context.Context, license *LicenseData) error

// CredentialPrompter collects license credentials using a custom UI.
type CredentialPrompter func(client *Client) (*Credentials, error)

var (
	credentialPrompter  CredentialPrompter
	originalArgs        []string
	activatedDuringRun  bool
	restartOnActivation bool // When true, restart after activation (GUI mode)
)

// SetCredentialPrompter overrides the interactive credential prompt handler.
func SetCredentialPrompter(p CredentialPrompter) {
	credentialPrompter = p
}

// SetRestartOnActivation controls whether the app restarts after license activation.
// Should be set to true for GUI apps that need a full restart, false for CLI apps.
func SetRestartOnActivation(restart bool) {
	restartOnActivation = restart
}

// Run handles license validation and runs the application handler
func Run(cfg Config, handler LicensedAppFunc) {
	originalArgs = append([]string(nil), os.Args...)
	// The SDK never parses, strips, or rewrites the host application's flags.

	clientCfg := ResolveClientConfig(cfg)
	ctx := context.Background()
	var licenseData *LicenseData

	// Use centralized activation logic which handles precedence (stdin -> file -> interactive)
	licenseData, err := EnsureActivated(clientCfg)
	if err != nil {
		if errors.Is(err, ErrServerUnavailable) {
			zlog.Warn("license server unavailable, cannot verify license", zlog.ErrorChain(err))
			zlog.Default().Fatal("please check your network connection and try again")
		}
		zlog.Default().Fatal("license activation failed", zlog.ErrorChain(err))
	}
	// Check trial status and warn if expiring soon
	if licenseData.IsTrial {
		trialInfo := licenseData.GetTrialInfo()
		if trialInfo.IsExpired {
			fmt.Println()
			fmt.Println("═══════════════════════════════════════════════════════════════")
			fmt.Println("⚠️  Your trial has expired!")
			fmt.Println()
			fmt.Println("Please subscribe to continue using the application.")
			fmt.Println("Or enter your license credentials to activate.")
			fmt.Println("═══════════════════════════════════════════════════════════════")
			zlog.Default().Fatal("trial license expired")
		} else if trialInfo.DaysRemaining <= 3 {
			fmt.Println()
			fmt.Printf("⚠️  Your trial expires in %d day(s)!\n", trialInfo.DaysRemaining)
			fmt.Println()
		}
	}

	// Run the application handler
	if activatedDuringRun && restartOnActivation {
		restartAfterActivation()
		return
	}
	if err := handler(ctx, licenseData); err != nil {
		zlog.Default().Fatal("application error", zlog.ErrorChain(err))
	}
}

// attemptActivation tries to activate the license using available credentials
func attemptActivation(client *Client, credentials ...*Credentials) (*LicenseData, error) {
	// Show device fingerprint first
	fingerprint, err := client.GetDeviceFingerprint()
	if err != nil {
		return nil, fmt.Errorf("failed to get device fingerprint: %w", err)
	}
	fmt.Println()
	var creds *Credentials
	var credSource string
	fmt.Println("🔐 License Activation Required")
	fmt.Printf("📱 Device Fingerprint: %s\n", fingerprint)
	fmt.Println()

	if len(credentials) > 0 {
		creds = credentials[0]
		if creds.Source != "" {
			credSource = creds.Source
		} else {
			credSource = "parameter"
		}
	} else {
		// 1) Piped JSON from stdin only when the application opted in
		// (Config.AllowStdinCredentials); the SDK must not consume the host
		// app's stdin by default.
		if client.config.AllowStdinCredentials && !isatty.IsTerminal(os.Stdin.Fd()) {
			if c, err := readCredentialsFromStdin(); err != nil {
				return nil, fmt.Errorf("failed to read credentials from stdin: %w", err)
			} else if c != nil {
				creds = c
				credSource = "stdin"
			}
		}

		// 2) Explicit credentials file configured by the application only.
		// There is deliberately NO implicit ./licensing.json lookup: a planted
		// file in the working directory must never bind this device.
		if creds == nil && client.config.CredentialsFilePath != "" {
			credsFile, err := LoadCredentialsFile(client.config.CredentialsFilePath)
			if err != nil {
				return nil, fmt.Errorf("failed to load credentials file %s: %w", client.config.CredentialsFilePath, err)
			}
			creds = &Credentials{Email: credsFile.Email, ClientID: credsFile.ClientID, LicenseKey: credsFile.LicenseKey}
			credSource = "file:" + client.config.CredentialsFilePath
		}

		// 3) Finally, try the ResolveCredentials hook (default returns nil).
		if creds == nil {
			creds, err = ResolveCredentials()
			if err != nil {
				return nil, fmt.Errorf("failed to resolve credentials: %w", err)
			}
			if creds != nil {
				credSource = "resolver"
			}
		}
	}

	// If no credentials found, prompt the user with interactive form
	if creds == nil && credentialPrompter != nil {
		creds, err = credentialPrompter(client)
		if err != nil {
			return nil, fmt.Errorf("failed to get credentials: %w", err)
		}
	}

	if creds == nil {
		creds, err = promptForCredentialsInteractive(client)
		if err != nil {
			return nil, fmt.Errorf("failed to get credentials: %w", err)
		}
	}

	// Handle trial activation
	if creds.IsTrial {
		return activateTrial(client, creds.Email)
	}

	// Activate the license
	fmt.Println("🔑 Activating license...")
	if err := client.Activate(creds.Email, creds.ClientID, creds.LicenseKey); err != nil {
		// Print error explicitly for debugging and include credential source when available
		if credSource != "" {
			fmt.Fprintf(os.Stderr, "❌ Activation error (source: %s): %v\n", credSource, err)
		} else {
			fmt.Fprintf(os.Stderr, "❌ Activation error: %v\n", err)
		}
		// Check for server unavailable error
		if errors.Is(err, ErrServerUnavailable) {
			return nil, fmt.Errorf("cannot reach license server - please check your network connection: %w", err)
		}
		return nil, fmt.Errorf("activation failed (source: %s): %w", credSource, err)
	}

	fmt.Println("✅ License activated successfully!")
	activatedDuringRun = true

	// Verify after activation
	fmt.Println("🔍 Verifying license...")
	license, err := client.Verify()
	if err != nil {
		fmt.Fprintf(os.Stderr, "❌ Verification error: %v\n", err)
		return nil, fmt.Errorf("verification after activation failed: %w", err)
	}

	fmt.Println("✅ License verified!")
	return license, nil
}

func restartAfterActivation() {
	if os.Getenv("LICENSING_RESTARTED_AFTER_ACTIVATION") == "1" {
		zlog.Default().Fatal("activation restart loop detected; not restarting again")
	}
	_ = os.Setenv("LICENSING_RESTARTED_AFTER_ACTIVATION", "1")
	fmt.Println("🔁 Restarting application to finish activation...")
	exe, err := os.Executable()
	if err != nil {
		zlog.Default().Fatal("failed to locate executable for restart", zlog.ErrorChain(err))
	}
	if len(originalArgs) == 0 {
		originalArgs = []string{exe}
	}
	cmd := exec.Command(exe, originalArgs[1:]...)
	cmd.Stdout = os.Stdout
	cmd.Stderr = os.Stderr
	cmd.Stdin = os.Stdin
	if err := cmd.Start(); err != nil {
		zlog.Default().Fatal("failed to restart after activation", zlog.ErrorChain(err))
	}
	os.Exit(0)
}

// EnsureActivated ensures the client is activated. Credential sources, in
// order: explicit Config.CredentialsFilePath, opt-in stdin JSON
// (Config.AllowStdinCredentials), custom prompter, interactive prompt.
// It never reads ./licensing.json from the working directory, and
// Config.LicenseFile is only the stored-license filename.
func EnsureActivated(cfg Config) (*LicenseData, error) {
	clientCfg := ResolveClientConfig(cfg)
	client, err := NewClient(clientCfg)
	if err != nil {
		return nil, fmt.Errorf("failed to create licensing client: %w", err)
	}

	// If already activated, verify and return
	if client.IsActivated() {
		license, err := client.Verify()
		if err != nil {
			if errors.Is(err, ErrServerUnavailable) {
				return nil, fmt.Errorf("license server unavailable: %w", err)
			}
			// Verification failed (revoked/expired/tampered/clock rollback):
			// do not silently fall into re-activation prompting; surface it.
			// Callers that want renewal use PromptForLicenseRenewal explicitly.
			return nil, fmt.Errorf("license verification failed: %w", err)
		}
		return license, nil
	}

	// attemptActivation uses only explicit/opt-in sources, then prompts.
	license, err := attemptActivation(client)
	if err != nil {
		return nil, fmt.Errorf("license activation failed: %w", err)
	}
	return license, nil
}

// activateTrial attempts to activate a trial license
func activateTrial(client *Client, email string) (*LicenseData, error) {
	fmt.Println("🎁 Checking trial eligibility...")

	// Check trial eligibility first
	eligibility, err := client.CheckTrialEligibility(client.config.ProductID)
	if err != nil {
		if errors.Is(err, ErrServerUnavailable) {
			return nil, fmt.Errorf("cannot reach license server - please check your network connection: %w", err)
		}
		return nil, fmt.Errorf("failed to check trial eligibility: %w", err)
	}

	if !eligibility.Eligible {
		fmt.Println()
		fmt.Println("═══════════════════════════════════════════════════════════════")
		fmt.Printf("❌ Trial not available: %s\n", eligibility.Message)
		if eligibility.HasUsedTrial {
			fmt.Println()
			fmt.Println("⚠️  This device has already used a trial.")
			fmt.Println()
			fmt.Println("Please enter your license credentials to activate:")
		}
		fmt.Println("═══════════════════════════════════════════════════════════════")
		return nil, fmt.Errorf("trial not available: %s", eligibility.Message)
	}

	// Request trial license (duration is server policy, not client-chosen)
	license, err := client.RequestTrial(email, client.config.ProductID, "", 0) // server decides trial length
	if err != nil {
		if errors.Is(err, ErrServerUnavailable) {
			return nil, fmt.Errorf("cannot reach license server - please check your network connection: %w", err)
		}
		return nil, fmt.Errorf("trial activation failed: %w", err)
	}

	fmt.Println("✅ Trial license activated successfully!")
	fmt.Printf("📅 Trial expires: %s\n", license.TrialExpiresAt.Format("2006-01-02"))
	return license, nil
}

// PromptForCredentialsInteractiveExported is an exported wrapper for the interactive credential prompt.
// This is used by GUI when it needs to prompt for credentials without creating a separate Fyne app.
func PromptForCredentialsInteractiveExported(client *Client) (*Credentials, error) {
	return promptForCredentialsInteractive(client)
}

// promptForCredentialsInteractive prompts for license credentials using huh forms
func promptForCredentialsInteractive(client *Client) (*Credentials, error) {
	if !hasTerminal() {
		return nil, fmt.Errorf("no terminal available: set Config.CredentialsFilePath, enable Config.AllowStdinCredentials, or run interactively")
	}
	var inputMethod string

	// Check trial eligibility before showing options
	trialAvailable := false
	eligibility, err := client.CheckTrialEligibility(client.config.ProductID)
	if err == nil && eligibility.Eligible {
		trialAvailable = true
	}

	// Build options based on trial availability
	options := []huh.Option[string]{
		huh.NewOption("Enter license credentials individually", "individual"),
		huh.NewOption("Paste a JSON object with credentials", "json"),
	}
	if trialAvailable {
		// Prepend trial option if available
		options = append([]huh.Option[string]{huh.NewOption("Start a free trial", "trial")}, options...)
	}

	noteDescription := "No license found. Please provide your license credentials."
	if trialAvailable {
		noteDescription = "No license found. Please provide your license credentials or start a trial."
	}

	// First, ask how to input credentials
	methodForm := huh.NewForm(
		huh.NewGroup(
			huh.NewNote().
				Title("🔑 License Activation Required").
				Description(noteDescription),

			huh.NewSelect[string]().
				Title("How would you like to proceed?").
				Options(options...).
				Value(&inputMethod),
		),
	)

	if err := methodForm.Run(); err != nil {
		return nil, fmt.Errorf("method selection cancelled: %w", err)
	}

	if inputMethod == "trial" {
		return promptForTrialInteractive()
	}

	if inputMethod == "json" {
		return promptForJSONInteractive()
	}

	return promptForIndividualFieldsInteractive()
}

// promptForTrialInteractive prompts for email to start a trial
func promptForTrialInteractive() (*Credentials, error) {
	if !hasTerminal() {
		return nil, fmt.Errorf("no terminal available: set Config.CredentialsFilePath, enable Config.AllowStdinCredentials, or run interactively")
	}
	var email string

	form := huh.NewForm(
		huh.NewGroup(
			huh.NewNote().
				Title("🎁 Start Free Trial").
				Description("Enter your email to start a 7-day free trial."),

			huh.NewInput().
				Title("📧 Email").
				Description("Your email address for the trial").
				Placeholder("your@email.com").
				Value(&email).
				Validate(func(s string) error {
					if strings.TrimSpace(s) == "" {
						return fmt.Errorf("email is required")
					}
					if !strings.Contains(s, "@") {
						return fmt.Errorf("please enter a valid email address")
					}
					return nil
				}),
		),
	)

	if err := form.Run(); err != nil {
		return nil, fmt.Errorf("trial email input cancelled: %w", err)
	}

	return &Credentials{
		Email:   strings.TrimSpace(email),
		IsTrial: true,
	}, nil
}

// promptForJSONInteractive prompts for JSON credentials using huh
func promptForJSONInteractive() (*Credentials, error) {
	if !hasTerminal() {
		return nil, fmt.Errorf("no terminal available: set Config.CredentialsFilePath, enable Config.AllowStdinCredentials, or run interactively")
	}
	var jsonInput string

	form := huh.NewForm(
		huh.NewGroup(
			huh.NewNote().
				Title("📋 JSON Credentials").
				Description(`Paste your JSON credentials in this format:
{"email":"your@email.com","client_id":"xxx","license_key":"xxx"}`),

			huh.NewText().
				Title("JSON Credentials").
				Placeholder(`{"email":"...","client_id":"...","license_key":"..."}`).
				Value(&jsonInput).
				Validate(func(s string) error {
					s = strings.TrimSpace(s)
					if s == "" {
						return fmt.Errorf("JSON is required")
					}
					var creds Credentials
					if err := json.Unmarshal([]byte(s), &creds); err != nil {
						return fmt.Errorf("invalid JSON format: %w", err)
					}
					if creds.Email == "" {
						return fmt.Errorf("email is required in JSON")
					}
					if creds.ClientID == "" {
						return fmt.Errorf("client_id is required in JSON")
					}
					if creds.LicenseKey == "" {
						return fmt.Errorf("license_key is required in JSON")
					}
					return nil
				}),
		),
	)

	if err := form.Run(); err != nil {
		return nil, fmt.Errorf("JSON input cancelled: %w", err)
	}

	// Parse and return
	jsonInput = strings.TrimSpace(jsonInput)
	jsonInput = strings.Trim(jsonInput, "'\"")

	var creds Credentials
	if err := json.Unmarshal([]byte(jsonInput), &creds); err != nil {
		return nil, fmt.Errorf("invalid JSON format: %w", err)
	}

	fmt.Println()
	fmt.Printf("📧 Email: %s\n", creds.Email)
	fmt.Printf("🆔 Client ID: %s\n", creds.ClientID)
	fmt.Printf("🔑 License Key: %s...\n", truncateKey(creds.LicenseKey))
	fmt.Println()

	return &creds, nil
}

// promptForIndividualFieldsInteractive prompts for each credential field using huh
func promptForIndividualFieldsInteractive() (*Credentials, error) {
	if !hasTerminal() {
		return nil, fmt.Errorf("no terminal available: set Config.CredentialsFilePath, enable Config.AllowStdinCredentials, or run interactively")
	}
	var email, clientID, licenseKey string

	form := huh.NewForm(
		huh.NewGroup(
			huh.NewNote().
				Title("🔑 Enter License Credentials").
				Description("Please provide your license information"),

			huh.NewInput().
				Title("📧 Email").
				Description("Your registered email address").
				Placeholder("your@email.com").
				Value(&email).
				Validate(func(s string) error {
					if strings.TrimSpace(s) == "" {
						return fmt.Errorf("email is required")
					}
					if !strings.Contains(s, "@") {
						return fmt.Errorf("please enter a valid email address")
					}
					return nil
				}),

			huh.NewInput().
				Title("🆔 Client ID").
				Description("Your unique client identifier").
				Placeholder("client-id-xxx").
				Value(&clientID).
				Validate(func(s string) error {
					if strings.TrimSpace(s) == "" {
						return fmt.Errorf("client ID is required")
					}
					return nil
				}),

			huh.NewInput().
				Title("🔑 License Key").
				Description("Your license key").
				Placeholder("XXXX-XXXX-XXXX-XXXX").
				EchoMode(huh.EchoModePassword).
				Value(&licenseKey).
				Validate(func(s string) error {
					if strings.TrimSpace(s) == "" {
						return fmt.Errorf("license key is required")
					}
					return nil
				}),
		),
	)

	if err := form.Run(); err != nil {
		return nil, fmt.Errorf("credential input cancelled: %w", err)
	}

	return &Credentials{
		Email:      strings.TrimSpace(email),
		ClientID:   strings.TrimSpace(clientID),
		LicenseKey: strings.TrimSpace(licenseKey),
	}, nil
}

// truncateKey truncates a license key for display
func truncateKey(key string) string {
	if len(key) <= 8 {
		return key
	}
	return key[:8]
}

// hasTerminal returns true when stdin is a TTY.
func hasTerminal() bool {
	return isatty.IsTerminal(os.Stdin.Fd())
}

// readCredentialsFromStdin reads credentials JSON from stdin (non-tty servers).
func readCredentialsFromStdin() (*Credentials, error) {
	data, err := io.ReadAll(io.LimitReader(os.Stdin, 64<<10))
	if err != nil {
		return nil, err
	}
	s := strings.TrimSpace(string(data))
	if s == "" {
		return nil, nil
	}
	// Accept single-quoted or double-quoted JSON as well
	s = strings.Trim(s, "'\"")
	var creds Credentials
	if err := json.Unmarshal([]byte(s), &creds); err != nil {
		return nil, err
	}
	creds.Source = "stdin"
	return &creds, nil
}

// PromptForLicenseRenewal prompts for new license credentials when the current license has expired.
// This function does NOT offer trial option since one device can only have one trial.
// Returns the new license data if successful, or an error.
func PromptForLicenseRenewal(cfg Config) (*LicenseData, error) {
	clientCfg := ResolveClientConfig(cfg)
	client, err := NewClient(clientCfg)
	if err != nil {
		return nil, fmt.Errorf("failed to create licensing client: %w", err)
	}

	fingerprint, err := client.GetDeviceFingerprint()
	if err != nil {
		return nil, fmt.Errorf("failed to get device fingerprint: %w", err)
	}

	fmt.Println()
	fmt.Println("═══════════════════════════════════════════════════════════════")
	fmt.Println("                    🔄 LICENSE RENEWAL                          ")
	fmt.Println("═══════════════════════════════════════════════════════════════")
	fmt.Println()
	fmt.Println("Your license has expired. Please enter your new license credentials.")
	fmt.Println()
	fmt.Printf("📱 Device Fingerprint: %s\n", fingerprint)
	fmt.Println()
	fmt.Println()

	// Prompt for credentials (no trial option)
	creds, err := promptForRenewalCredentials()
	if err != nil {
		return nil, err
	}

	// Activate the new license
	fmt.Println()
	fmt.Println("🔑 Activating new license...")
	if err := client.Activate(creds.Email, creds.ClientID, creds.LicenseKey); err != nil {
		if errors.Is(err, ErrServerUnavailable) {
			return nil, fmt.Errorf("cannot reach license server - please check your network connection: %w", err)
		}
		return nil, fmt.Errorf("license activation failed: %w", err)
	}

	fmt.Println("✅ License activated successfully!")

	// Verify the new license
	fmt.Println("🔍 Verifying license...")
	license, err := client.Verify()
	if err != nil {
		return nil, fmt.Errorf("license verification failed: %w", err)
	}

	fmt.Println("✅ License verified!")
	fmt.Println()
	fmt.Printf("📋 Plan: %s\n", license.PlanSlug)
	if !license.ExpiresAt.IsZero() {
		fmt.Printf("📅 Expires: %s\n", license.ExpiresAt.Format("2006-01-02"))
	}
	fmt.Println()

	return license, nil
}

// promptForRenewalCredentials prompts for license credentials without trial option
func promptForRenewalCredentials() (*Credentials, error) {
	if !hasTerminal() {
		return nil, fmt.Errorf("no terminal available: set Config.CredentialsFilePath, enable Config.AllowStdinCredentials, or run interactively")
	}
	var inputMethod string

	// Build options - NO trial option for renewal
	options := []huh.Option[string]{
		huh.NewOption("Enter license credentials individually", "individual"),
		huh.NewOption("Paste a JSON object with credentials", "json"),
	}

	methodForm := huh.NewForm(
		huh.NewGroup(
			huh.NewNote().
				Title("🔑 Enter New License").
				Description("Please provide your new license credentials.\n\nNote: Trial licenses cannot be reused on this device."),

			huh.NewSelect[string]().
				Title("How would you like to enter your credentials?").
				Options(options...).
				Value(&inputMethod),
		),
	)

	if err := methodForm.Run(); err != nil {
		return nil, fmt.Errorf("cancelled: %w", err)
	}

	if inputMethod == "json" {
		return promptForJSONInteractive()
	}

	return promptForIndividualFieldsInteractive()
}

// RenewLicenseWithCredentials activates a new license with the provided credentials.
// This is used by GUI which has its own credential input UI.
func RenewLicenseWithCredentials(cfg Config, email, clientID, licenseKey string) (*LicenseData, error) {
	clientCfg := ResolveClientConfig(cfg)
	client, err := NewClient(clientCfg)
	if err != nil {
		return nil, fmt.Errorf("failed to create licensing client: %w", err)
	}

	// Activate the new license
	if err := client.Activate(email, clientID, licenseKey); err != nil {
		if errors.Is(err, ErrServerUnavailable) {
			return nil, fmt.Errorf("cannot reach license server - please check your network connection")
		}
		return nil, fmt.Errorf("license activation failed: %w", err)
	}

	// Verify the new license
	license, err := client.Verify()
	if err != nil {
		return nil, fmt.Errorf("license verification failed: %w", err)
	}

	return license, nil
}

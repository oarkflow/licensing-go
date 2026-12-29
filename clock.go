package licensing

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"time"
)

// Clock-rollback watermark: the highest wall-clock time this client has
// observed on a successful verification, persisted 0600 next to the license.
// If the clock later reads materially before the watermark, verification
// fails closed instead of reviving expired/revoked state. This is
// tamper-evidence, not proof: an attacker who can delete the whole config
// directory can reset it (see SECURITY.md limits).
const clockSkewTolerance = 5 * time.Minute

type clockWatermark struct {
	LastSeenUTC time.Time `json:"last_seen_utc"`
}

func (c *Client) watermarkPath() string {
	return filepath.Join(c.config.ConfigDir, ".clock-watermark.json")
}

func (c *Client) checkClockWatermark(now time.Time) error {
	raw, err := os.ReadFile(c.watermarkPath())
	if errors.Is(err, os.ErrNotExist) {
		return nil
	}
	if err != nil {
		return fmt.Errorf("read clock watermark: %w", err)
	}
	var wm clockWatermark
	if err := json.Unmarshal(raw, &wm); err != nil {
		return fmt.Errorf("clock watermark is corrupt; refusing to verify: %w", err)
	}
	if now.Add(clockSkewTolerance).Before(wm.LastSeenUTC) {
		return fmt.Errorf("system clock (%s) is before last verified time (%s); refusing to verify (possible clock rollback)",
			now.UTC().Format(time.RFC3339), wm.LastSeenUTC.Format(time.RFC3339))
	}
	return nil
}

func (c *Client) advanceClockWatermark(now time.Time) {
	raw, err := os.ReadFile(c.watermarkPath())
	if err == nil {
		var wm clockWatermark
		if json.Unmarshal(raw, &wm) == nil && !now.After(wm.LastSeenUTC) {
			return
		}
	}
	if err := os.MkdirAll(c.config.ConfigDir, 0o700); err != nil {
		return
	}
	data, err := json.Marshal(clockWatermark{LastSeenUTC: now.UTC()})
	if err != nil {
		return
	}
	tmp := c.watermarkPath() + ".tmp"
	if err := os.WriteFile(tmp, data, 0o600); err != nil {
		return
	}
	_ = os.Rename(tmp, c.watermarkPath())
}

// Verify checks the clock watermark, then the core client (signature against
// trusted keys, expiry, product, revocation, remote-check schedule and
// MaxOfflineGrace), then advances the watermark on success.
func (c *Client) Verify() (*LicenseData, error) {
	now := time.Now()
	if err := c.checkClockWatermark(now); err != nil {
		return nil, err
	}
	data, err := c.Client.Verify()
	if err != nil {
		return nil, err
	}
	c.advanceClockWatermark(now)
	return data, nil
}

// Activate activates via the core client (device proof + trusted-key
// signature verification before anything is persisted).
func (c *Client) Activate(email, clientID, licenseKey string) error {
	if err := c.checkClockWatermark(time.Now()); err != nil {
		return err
	}
	if err := c.Client.Activate(email, clientID, licenseKey); err != nil {
		return err
	}
	c.advanceClockWatermark(time.Now())
	return nil
}

// RunBackgroundVerification re-verifies on BackgroundCheckInterval. Server
// unavailability is retried with bounded backoff only until MaxOfflineGrace
// after the last successful verification; after that it returns an error
// (fail closed) instead of keeping the app licensed forever. Any other
// verification error (revoked/expired/tampered/clock rollback) returns
// immediately. onUpdate is called only with freshly verified licenses.
func (c *Client) RunBackgroundVerification(ctx context.Context, initial *LicenseData, logf func(string, ...interface{}), onUpdate func(*LicenseData)) error {
	if initial == nil {
		return fmt.Errorf("initial license data required")
	}
	if ctx == nil {
		ctx = context.Background()
	}
	lastSuccess := time.Now()
	backoff := time.Minute
	for {
		wait := c.config.BackgroundCheckInterval
		if wait < time.Second {
			wait = time.Hour
		}
		timer := time.NewTimer(wait)
		select {
		case <-ctx.Done():
			timer.Stop()
			return ctx.Err()
		case <-timer.C:
		}
		data, err := c.Verify()
		if err == nil {
			lastSuccess = time.Now()
			backoff = time.Minute
			if onUpdate != nil {
				onUpdate(data)
			}
			continue
		}
		if !errors.Is(err, ErrServerUnavailable) {
			return err
		}
		if time.Since(lastSuccess) > c.config.MaxOfflineGrace {
			return fmt.Errorf("license server unreachable beyond offline grace (%s); failing closed: %w", c.config.MaxOfflineGrace, err)
		}
		if logf != nil {
			logf("license server unavailable; retrying in %s (offline grace ends %s)", backoff, lastSuccess.Add(c.config.MaxOfflineGrace).Format(time.RFC3339))
		}
		retry := time.NewTimer(backoff)
		select {
		case <-ctx.Done():
			retry.Stop()
			return ctx.Err()
		case <-retry.C:
		}
		if backoff < 15*time.Minute {
			backoff *= 2
		}
		// Loop re-verifies immediately after the backoff via a zero-ish wait:
		// emulate by verifying inline once before the next interval sleep.
		data, err = c.Verify()
		if err == nil {
			lastSuccess = time.Now()
			backoff = time.Minute
			if onUpdate != nil {
				onUpdate(data)
			}
			continue
		}
		if !errors.Is(err, ErrServerUnavailable) {
			return err
		}
		if time.Since(lastSuccess) > c.config.MaxOfflineGrace {
			return fmt.Errorf("license server unreachable beyond offline grace (%s); failing closed: %w", c.config.MaxOfflineGrace, err)
		}
	}
}

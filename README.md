# licensing-go (0.2.0)

Go SDK for the oarkflow licensing server: device-proof activation,
trusted-key signature verification, bounded offline grace, clock-rollback
watermark, coupon redemption with device-proof refresh.

Requires **Go 1.27.2**. It depends on `github.com/oarkflow/licensing` v0.2.0
plus `huh`/`lipgloss`/`zlog` for the interactive runner — it is **not**
zero-dependency. There is **no automatic retry with backoff** in
Activate/Verify; background verification retries server-unavailability with
bounded backoff and fails closed after `MaxOfflineGrace`.

## Quick start

The server RSA signing **public** key must be provisioned with your
application (embedded or delivered via your signed-release channel). It is
never fetched from the server or read from a license file; without it,
`NewClient` fails closed.

```go
package main

import (
    "log"
    "time"

    licensing "github.com/oarkflow/licensing-go"
)

const serverSigningPublicKeyPEM = "-----BEGIN PUBLIC KEY-----\n...\n-----END PUBLIC KEY-----\n"

func main() {
    cfg := licensing.Config{
        ServerURL:  "https://licensing.example.com",
        ProductID:  "my-product",
        TrustedSigningPublicKeysPEM: []string{serverSigningPublicKeyPEM}, // required; add next key during rotation
        MaxOfflineGrace: 7 * 24 * time.Hour,
        DeviceKeyProvider: "auto", // tpm | os | software
    }
    client, err := licensing.NewClient(cfg)
    if err != nil {
        log.Fatal(err)
    }
    if err := client.Activate("user@example.com", "client-123", "XXXX-XXXX-..."); err != nil {
        log.Fatal(err)
    }
    license, err := client.Verify()
    if err != nil {
        log.Fatal(err)
    }
    log.Printf("licensed plan: %s", license.PlanSlug)
}
```

Examples (both require `--trusted-signing-key <pem-file>`):

```sh
go run ./examples/device-proof --server http://localhost:6601 --allow-insecure-http \
  --trusted-signing-key /path/to/server_signing_public_key.pem \
  --action activate --email user@example.com --client-id <ID> --license-key <KEY>
go run ./examples/basic --server http://localhost:6601 -insecure \
  --trusted-signing-key /path/to/server_signing_public_key.pem \
  --credentials-file /path/outside/repo/credentials.json
```

`--allow-insecure-http`/`-insecure` permits `http://` for localhost dev only;
it never disables TLS verification for `https://` URLs.

## Security notes

- Credentials are loaded only from an explicit `Config.CredentialsFilePath`,
  opt-in stdin (`AllowStdinCredentials`, bounded), a custom prompter, or an
  interactive prompt. There is no implicit `./licensing.json` lookup.
- Exported helpers (`VerifyStoredLicenseSignature`,
  `BuildStoredLicenseFromResponse`) require caller-supplied trusted keys
  and verify the v2 device envelope; self-signed and legacy v1 licenses
  are rejected. `DecryptStoredLicense` is deprecated and fails closed:
  v2 payloads are sealed to the enrolled device key, so only
  `Client.Verify()` can open them (a fingerprint alone cannot).
- Activation and server verification both send `client_id` (from
  `Activate(email, clientID, licenseKey)` / the stored license).
  `MaxDevices` semantics: a value of 0 (or negative) is normalized to 1
  by the server — it never means unlimited.
- Coupon redemption sends license credentials + device fingerprint (and an
  optional Ed25519 SSH-key signature), then refreshes by re-activating with
  full device proof; the stored license is overwritten only after the new
  one verifies. `PinnedSPKIHashes` optionally pins coupon-request TLS
  (SPKI SHA-256, in addition to normal verification; use current+backup).
- Errors are wrapped `fmt.Errorf` values; only `ErrServerUnavailable` is a
  sentinel. Check modes (`none`/monthly/yearly/custom) follow the server's
  `next_check_at` schedule — "monthly" is not "start of each month".
- Client-side enforcement limits, offline revocation delay, and key-custody
  requirements: see [SECURITY.md](SECURITY.md). No compliance certification
  is claimed.

## Development

`go.mod` contains a `replace` to `../licensing` for local development;
remove it (after publishing licensing v0.2.0) before releasing this module.

```sh
GOTOOLCHAIN=go1.27.2 go vet ./... && GOTOOLCHAIN=go1.27.2 go test ./...
```

MIT licensed; see [LICENSE](LICENSE). Breaking changes: [CHANGELOG.md](CHANGELOG.md).

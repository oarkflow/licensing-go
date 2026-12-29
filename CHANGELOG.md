# Changelog (licensing-go)

## 0.2.0 — trust hardening (breaking)

### Breaking
- SDKs require provisioned trusted signing keys and fail closed without
  them; unverified licenses are never persisted (Go/TS/PHP).
- Exported Go helpers require caller-supplied trusted keys; self-signed
  licenses are rejected. Placebo tamper/integrity/key-rotation helpers removed.
- licensing-go: no implicit `./licensing.json` CWD credential loading
  (explicit `CredentialsFilePath` / opt-in stdin only); `AllowInsecureHTTP`
  no longer disables TLS verification; SPKI pinning replaces leaf-hash
  pinning; coupon refresh re-activates with device proof and
  verify-before-overwrite.
- Sample client status endpoint: loopback-only, bearer-token, redacted.
- Admin UI: sandboxed email preview (stored-XSS fix), role-gated admin
  routes/nav, query-cache/storage cleared on logout, no 100 ms serial
  request queue, single pnpm lockfile, no external fonts, CSP added.
- Docs: fabricated compliance claims removed; FEATURES roadmap labelled
  not-implemented; QUICK_START rewritten with exact commands.

- License payloads are v2 device-sealed envelopes
  (x25519-hkdf-sha256-aes256gcm / RSA-OAEP wrap), RSA-PSS signed over the
  exact envelope bytes; legacy fingerprint-derived decryption is rejected
  by Go/TypeScript/PHP SDKs. PHP verifies envelope signatures but cannot
  yet decrypt envelopes — it fails closed (use Go/TypeScript online).
- Offline bundles/revocation manifests are v2: signatures cover a domain
  prefix + exact raw payload bytes, hashed token/license identifiers only,
  manifest serial anti-rollback; `?since=` manifest filtering is rejected.
  Offline-validate requires admin auth or a device proof and returns a
  minimal response. Coupon redemption requires a consumed-challenge
  device proof (purpose `coupon`); AppVault key release requires purpose
  `appvault`. `max_devices: 0` is normalized to 1, never unlimited.
- Dockerfile builds the admin UI with pnpm via corepack
  (`pnpm install --frozen-lockfile`); backup/restore/audit-verify are
  built-in CLI subcommands (legacy sqlite3 scripts deprecated).

### Migration / rotation
- **Reissue licenses** issued under old/untrusted keys and ship the current
  server signing public key with every client (current+next during overlap).
- **Revoke the previously committed example license key** and purge it from
  git history; rotate any key that was ever in a repo, ticket, or log.
- Clients must be updated to pass trusted keys or activation will fail
  closed by design. Old stored licenses signed by untrusted keys are rejected.

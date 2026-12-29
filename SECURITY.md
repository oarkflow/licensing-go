# Security policy & threat model (0.2.0)

## What this system does

- Server issues device-bound licenses signed with an RSA key (online) and
  Ed25519-signed offline bundles + revocation manifests.
- Clients (Go/TypeScript/PHP) verify signatures only against **trusted public
  keys provisioned with the application**. A key inside a license file or
  returned by a server is checked against that set, never trusted on its own.
  Activation/verification fail closed without trusted keys, and nothing is
  persisted before signature + expiry + revocation + product checks pass.
- Device proof: activation/verify carry a challenge signature from the
  device key (TPM / OS keyring / software file, depending on provider).
- Clock-rollback watermark + bounded offline grace (default 7 days) in all
  SDKs; background verification retries are bounded and fail closed after
  grace. Revocation manifests are signed, freshness-bounded, anti-rollback.

## Limits — read before trusting this for business/government use

- **Client-side enforcement is not tamper-proof.** Anyone controlling the
  device/binary can patch checks, extract keys from memory, or copy the
  license + device key together. Gate valuable operations on a server you
  control; licensing here raises the bar, it does not create proof.
- **Offline revocation is delayed** until a fresh manifest (or online check)
  reaches the device, bounded by manifest age + offline grace settings.
  `check_mode=none`/long check intervals extend that window by design.
- **Clock watermark is tamper-evidence**: deleting the whole config
  directory resets it. Local `max_uses` counting has the same limit.
- **Database/backup leak impact depends on server key custody.** If signing
  private keys, license keys, or device transport/session material are
  stored in or beside the database, a leak can enable license forgery or
  impersonation. Keep signing keys in an HSM/KMS or at minimum a
  separately-protected file with 0600, encrypt backups, and rotate on
  suspicion. (See server-side audit items; do not assume envelope
  encryption exists unless your deployment adds it.)
- **Key custody & rotation:** provision trust keys through your signed
  release channel; ship current+next during overlap; a compromised signing
  key requires reissuing licenses and shipping new trust keys — deployed
  clients cannot be remotely re-anchored.
- **No compliance certification is claimed** (not SOC 2, GDPR, HIPAA, PCI,
  ISO 27001). MFA/WebAuthn/OIDC are not implemented. TLS is ≥1.2 in SDKs;
  certificate pinning is available only as an extra SPKI check on
  licensing-go coupon requests, not as a general guarantee.
- Activation sends email, client ID, license key, device fingerprint, and
  app version to the server. There is no telemetry beyond that; define your
  own retention/privacy policy for activation records (IP/user-agent).

## Reporting

Report vulnerabilities privately to the maintainers with reproduction steps.
Do not publish license keys, signing keys, or customer data in issues.
**A real-looking license key was previously committed in
`examples/basic/licensing.json`; treat it as compromised —
revoke/rotate it and purge it from git history.**

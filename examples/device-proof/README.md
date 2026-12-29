# Device Proof Example

This example shows the v2 device identity used by the Go SDK. The displayed
`fingerprint` is derived from the device proof public key, not from mutable host
metadata, so it stays the same across restarts and time as long as the device key
is preserved.

Provider order for `--device-key-provider=auto`:

1. TPM 2.0 hardware key when available.
2. OS keyring/keychain when available.
3. Software Ed25519 key file with `0600` permissions.

`--trusted-signing-key` is REQUIRED in all modes (provisioned with the app).

Print the current device identity:

```bash
go run ./examples/device-proof --server http://localhost:6601 --allow-insecure-http --trusted-signing-key /path/to/server_signing_public_key.pem
```

Activate:

```bash
go run ./examples/device-proof \
  --server http://localhost:6601 \
  --allow-insecure-http \
  --trusted-signing-key /path/to/server_signing_public_key.pem \
  --action activate \
  --email user@example.com \
  --client-id client_123 \
  --license-key XXXX-XXXX-XXXX-XXXX
```

Verify an existing local license:

```bash
go run ./examples/device-proof --server http://localhost:6601 --allow-insecure-http --trusted-signing-key /path/to/server_signing_public_key.pem --action verify
```

Force a provider:

```bash
go run ./examples/device-proof --trusted-signing-key /path/to/server_signing_public_key.pem --device-key-provider tpm
go run ./examples/device-proof --trusted-signing-key /path/to/server_signing_public_key.pem --device-key-provider os
go run ./examples/device-proof --trusted-signing-key /path/to/server_signing_public_key.pem --device-key-provider software
```

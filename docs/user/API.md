# API Guide

NEXUS-Q exposes three practical API layers in the current delivery boundary:

1. Rust library.
2. CLI.
3. Authenticated HTTP server.

## Rust

The core API is centered on `Vault` and `Session`:

```rust
let vault = Vault::create(path, password, Some("example".into()))?;
let session = vault.unlock(password)?;
let key_id = session.generate_key(Algorithm::Ed25519, Purpose::Sign)?;
let signature = session.identity_sign(&identity_id, message)?;
let vault = session.lock()?;
```

Use the crate source and [Public API](../API.md) for exact types and signatures.

## HTTP server

The server exposes:

```text
GET  /health
GET  /v1/health
GET  /readyz
GET  /v1/ready
GET  /v1/version
GET  /metrics

POST /v1/vault/unlock
POST /v1/vault/lock
GET  /v1/vault/status
GET  /v1/keys
POST /v1/keys
POST /v1/keys/{key_id}/rotate
POST /v1/keys/{key_id}/revoke
POST /v1/keys/{key_id}/destroy
POST /v1/encrypt
POST /v1/decrypt
POST /v1/sign
POST /v1/verify
GET  /v1/audit
POST /v1/audit/verify
```

Protected endpoints require the configured bearer token:

```text
Authorization: Bearer <server-token>
```

The token is configured through exactly one of `NEXUSQ_SERVER_TOKEN` or
`NEXUSQ_SERVER_TOKEN_FILE` and must be at least 32 bytes.

The health, readiness, version, and metrics endpoints are intentionally public.
The vault, key, cryptographic, and audit endpoints are protected. Although
`/metrics` does not require authentication, keep it inside the intended
monitoring trust boundary and do not expose it to untrusted networks.

### Safe `curl` examples

The examples below assume the server is running locally with its default bind
address, `127.0.0.1:8443`, and native TLS is not configured. That default is
plain HTTP on loopback only. If you configured a different bind address,
native TLS, or a trusted TLS-terminating proxy, adjust the scheme, host, and
port accordingly and verify the certificate. Never send the bearer token over
plaintext HTTP outside loopback.

```bash
export NEXUSQ_BASE_URL="http://127.0.0.1:8443"
```

The public liveness and readiness probes do not need a token:

```bash
curl -fsS "$NEXUSQ_BASE_URL/health"
curl -fsS "$NEXUSQ_BASE_URL/readyz"
```

`/health` reports `status: "ok"` together with backend and TLS details.
`/readyz` returns HTTP 200 with `status: "ready"` when the configured vault
path is available, and HTTP 503 with `status: "not_ready"` otherwise.

For a protected endpoint, first load the same token the server was configured
with into your shell through your usual secret mechanism. Do not paste a real
token into documentation, issues, pull requests, or shared shell history.
Then reference it through the environment variable:

```bash
curl -fsS \
  -H "Authorization: Bearer ${NEXUSQ_SERVER_TOKEN}" \
  "$NEXUSQ_BASE_URL/v1/vault/status"
```

This returns whether the vault session is `locked` or `unlocked`, together
with the configured vault path, to the authenticated caller. Treat that output
accordingly, and unset the variable when you are done:

```bash
unset NEXUSQ_SERVER_TOKEN
```

Omitting the header demonstrates the authentication failure safely, without
using a real or guessed token:

```bash
curl -sS --include "$NEXUSQ_BASE_URL/v1/vault/status"
```

Expect HTTP 401 and the response body `authentication required`. A missing or
incorrect bearer token is rejected the same way.

If native TLS is configured with `NEXUSQ_TLS_CERT_FILE` and
`NEXUSQ_TLS_KEY_FILE`, use an `https://` base URL instead. For a locally
generated self-signed certificate, verify it explicitly, for example with
`curl --cacert /path/to/cert.pem`, rather than disabling certificate
verification. If TLS is terminated by a trusted proxy, use that proxy's HTTPS
endpoint.

## Transport boundary

The safe default bind is loopback. The server can terminate hybrid TLS 1.3
natively when `NEXUSQ_TLS_CERT_FILE` and `NEXUSQ_TLS_KEY_FILE` are set together:
`X25519MLKEM768` is preferred, classical TLS 1.3 fallback remains available,
and the leaf certificate is classical. There is no server hybrid-only mode.

Alternatively, place a trusted TLS termination layer in front and set
`NEXUSQ_TRUSTED_TLS_TERMINATION=1` only when that boundary is actually present,
together with the required trusted-proxy configuration for non-loopback binds.

See [Server](../SERVER.md), [Deployment](DEPLOYMENT.md), and the
[Migration Guide](MIGRATION.md).

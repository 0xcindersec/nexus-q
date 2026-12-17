# NEXUS-Q Server

nexusq-server is the network service wrapper around nexusq-core. It does not
implement cryptography itself. See the [Migration Guide](user/MIGRATION.md) for the native-TLS migration route, its classical-certificate boundary, verification, and rollback.

## Current service boundary

The server provides:

- /health and /v1/health without authentication.
- /v1/version without authentication.
- Bearer-token authentication for protected endpoints.
- Constant-time bearer-token comparison.
- A minimum 32-byte bearer secret at startup.
- Per-client request rate limiting.
- Vault lock/unlock/status.
- Key listing, creation, rotation, revocation and destruction.
- Identity signing and signature verification.
- Envelope encryption and decryption.
- Audit inspection and full audit-chain verification.
- Core policy enforcement through nexusq-core.
- Graceful shutdown on SIGTERM/SIGINT (Unix) or SIGINT (non-Unix).
- Loopback-only TCP by default.

Protected operations are serialized through the in-process vault session so
secret state is not concurrently mutated by multiple requests.

## Configuration

Required:

- NEXUSQ_VAULT_PATH — path to an existing NEXUS-Q vault.
- NEXUSQ_SERVER_TOKEN / NEXUSQ_SERVER_TOKEN_FILE — bearer credential, minimum
  32 bytes. Set exactly one; the file form is preferred for container and
  systemd secrets and must be mode 0400/0600 on Unix.

Optional:

- NEXUSQ_SERVER_ADDR — TCP bind address, default 127.0.0.1:8443.
- NEXUSQ_SERVER_RATE_LIMIT — maximum requests per client per 60-second window, default 60. Must be greater than zero.
- NEXUSQ_SERVER_MAX_BODY_BYTES — maximum HTTP request body size, default 1048576 (1 MiB). Must be greater than zero.
- NEXUSQ_TLS_CERT_FILE / NEXUSQ_TLS_KEY_FILE — PEM certificate chain and
  private key for native hybrid TLS 1.3 termination (issue #236). Both
  must be set together. TLS is off by default.
- NEXUSQ_TRUSTED_TLS_TERMINATION=1 — required before binding a non-loopback
  address, unless native TLS is configured. This explicitly declares that TLS/mTLS termination is performed by
  a trusted deployment boundary.
- RUST_LOG — tracing filter.

The server refuses to expose plaintext TCP remotely by accident. Invalid numeric deployment settings are rejected at startup rather than silently falling back.

## Transport security

The server terminates hybrid TLS 1.3 natively when `NEXUSQ_TLS_CERT_FILE`
and `NEXUSQ_TLS_KEY_FILE` are set (issue #236). The handshake offers
`X25519MLKEM768` first, then `X25519`, `SECP256R1`, `SECP384R1`, so
classical clients still connect. Only TLS 1.3 is accepted; TLS 1.2-only
clients are refused when TLS is on. The leaf certificate's public-key
algorithm must be classical (Ed25519, EC P-256/P-384, or RSA-2048+). An
ML-DSA certificate is accepted only as the post-quantum half of an
RFC 9763 dual pair (`NEXUSQ_TLS_PQ_CERT_FILE`/`NEXUSQ_TLS_PQ_KEY_FILE`,
optional `NEXUSQ_TLS_CERT_MODE=classical|dual-prefer-pq|dual-pq-only`;
see `docs/CERTIFICATES.md`); a lone ML-DSA or RFC 10073 composite
certificate is rejected. EC certificates on any other curve
(P-521, secp256k1, ...) are rejected as well. The private key file
must be readable only by the server owner. On Unix the server checks the
file mode (0600/0400) and refuses to start otherwise; on Windows the
server cannot verify file ACLs, so the operator must restrict the key
file with ACLs (for example with `icacls`) to the service identity and
administrators. The startup refusal for loose key permissions applies
on Unix only. The server never logs key material.

For local development, generate a self-signed Ed25519 certificate with:

```sh
openssl req -x509 -newkey ed25519 \
  -keyout key.pem -out cert.pem -days 365 -nodes \
  -subj "/CN=localhost" \
  -addext "subjectAltName=DNS:localhost,IP:127.0.0.1"
chmod 600 key.pem
```

A non-loopback bind requires either native TLS or
`NEXUSQ_TRUSTED_TLS_TERMINATION=1` (a trusted external TLS-terminating
proxy); without either, startup is refused. TLS stays off by default:
loopback deployments are unchanged (plain HTTP on loopback).

The server reports its TLS state in `/health` / `/v1/health` (the `tls`
object: `enabled`, `version`, `kx_groups`, the leaf certificate
SHA-256 fingerprint `cert_sha256`, and in dual mode `cert_mode` plus
`pq_cert_sha256`).

The direct server currently implements bearer authentication. Native mTLS,
signed-challenge authentication and Unix-domain-socket transport remain future
transport/authentication work. The current HTTP surface includes the audit
inspection and audit-chain verification endpoints.

## Error handling

External responses deliberately avoid returning core error details. Internal
failures are logged server-side without logging passwords, bearer tokens,
plaintext payloads or key material.

## Architecture rule

All cryptographic and policy decisions remain in nexusq-core. The server is
an authenticated transport/orchestration layer only.

## Shutdown

The server uses graceful shutdown through Tokio. On Unix deployments, both SIGTERM and SIGINT initiate the same shutdown path; on non-Unix targets, SIGINT is used.

The process does not log or expose the bearer token during startup or shutdown. Once the HTTP server exits, the application state is dropped, releasing the vault/session resources owned by the process.

## Operational interface

For deployment and process supervision, use:

- `/health` and `/v1/health` for liveness;
- `/readyz` and `/v1/ready` for readiness;
- `/metrics` for aggregate Prometheus-style metrics;
- `X-Request-Id` on HTTP responses for request correlation.

Health/readiness and metrics responses do not require bearer authentication,
but the endpoints should remain within the intended deployment/monitoring
trust boundary. Do not expose `/metrics` to untrusted networks.

## Logs and secrets

`RUST_LOG` controls tracing filters. The server may log operation names,
request IDs, status and latency, but must not log bearer tokens, passwords,
plaintext payloads, vault contents, private keys, or other secret material.

Do not pass `NEXUSQ_SERVER_TOKEN` as a process argument. Load it through the
platform's environment/secret mechanism.

## Deployment lifecycle

Build a release with:

    cargo build --workspace --release

Then use `deploy/package-release.sh` to assemble a package-neutral deployment
artifact. Keep binaries, configuration/secrets, mutable vault state, and logs
in separate filesystem areas.

A deployment should verify liveness/readiness after startup, keep metrics
inside the monitoring boundary, and use SIGTERM/SIGINT for graceful Unix
shutdown. For recovery, restore a trusted vault backup with restrictive
permissions and verify the probes before returning the service to traffic.


### Trusted proxy configuration

When remote trusted TLS termination is enabled, also set `NEXUSQ_TRUSTED_PROXY_IPS` to the comma-separated IP addresses of the reverse proxies that may connect directly to NEXUS-Q. X-Forwarded-For is ignored for security decisions unless the peer socket is loopback or matches this allowlist; the address is selected by walking the chain from the right and skipping trusted proxy hops. This prevents direct clients from spoofing X-Forwarded-For to evade the rate limiter.

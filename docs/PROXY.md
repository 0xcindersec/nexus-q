# nexusq-proxy — hybrid PQC TLS in front of nginx

`nexusq-proxy` puts post-quantum hybrid TLS 1.3 in front of an existing
HTTP service (typically nginx) without changing that service. It is the
reverse-proxy route of issue #238; an OpenSSL 3 provider (C/FFI) is
deferred. See the [Migration Guide](user/MIGRATION.md) for the staged operator route, verification, hybrid-only hardening, and rollback.

```
client ──TLS 1.3 (X25519MLKEM768 preferred)──▶ nexusq-proxy ──HTTP/1.1 plain──▶ nginx/app
                                                  ▲ terminates TLS here        loopback/private only
```

**`nexusq-proxy` terminates TLS.** The upstream receives plain HTTP/1.1
and must only listen on loopback or a controlled private network —
never expose the upstream port publicly, or clients could bypass the
proxy (and its TLS) entirely.

## Quick start

```sh
cargo build --release -p nexusq-proxy
./target/release/nexusq-proxy \
  --listen 0.0.0.0:8443 \
  --upstream 127.0.0.1:8080 \
  --cert /etc/nexusq/cert.pem \
  --key  /etc/nexusq/key.pem
```

nginx behind it needs no TLS configuration at all:

```nginx
server {
    listen 127.0.0.1:8080;          # loopback only: proxy is the TLS edge
    server_name example.com;
    location / {
        proxy_pass http://127.0.0.1:3000;   # your app, unchanged
        proxy_set_header Host $host;
        proxy_set_header X-Forwarded-For $proxy_add_x_forwarded_for;
        proxy_set_header X-Forwarded-Proto $http_x_forwarded_proto;
    }
    # Optional: trust the proxy's X-Forwarded-* (it rebuilds them, see below)
    # set_real_ip_from 127.0.0.1; real_ip_header X-Forwarded-For;
}
```

Preserve `X-Forwarded-Proto` from `nexusq-proxy` instead of using nginx's
`$scheme`: the proxy discards client-supplied forwarding headers and rebuilds
this header as `https`, while nginx receives plain HTTP from the proxy, so
`$scheme` would overwrite it with `http`. Trust the incoming header only
because this private nginx upstream is intended to receive connections solely
from the trusted `nexusq-proxy`; do not reuse this pattern on a listener that
untrusted clients can reach directly.

## Configuration

| Flag | Env | Default | Meaning |
|---|---|---|---|
| `--listen` | `NEXUSQ_PROXY_LISTEN` | `0.0.0.0:8443` | TLS listen address |
| `--upstream` | `NEXUSQ_PROXY_UPSTREAM` | `127.0.0.1:8080` | Fixed plain-HTTP upstream `host:port` |
| `--cert` | `NEXUSQ_PROXY_CERT` | — (required) | Certificate chain PEM, operator-supplied |
| `--key` | `NEXUSQ_PROXY_KEY` | — (required) | Private key PEM; Unix mode must be `0400`/`0600` |
| `--hybrid-only` | `NEXUSQ_PROXY_HYBRID_ONLY` | off | Fail-closed hybrid-only mode (below) |
| `--pq-cert` / `--pq-key` | `NEXUSQ_PROXY_PQ_CERT` / `NEXUSQ_PROXY_PQ_KEY` | — | RFC 9763 related ML-DSA pair for dual mode |
| `--cert-mode` | `NEXUSQ_PROXY_CERT_MODE` | `dual-prefer-pq` with PQ pair | `classical`, `dual-prefer-pq` or `dual-pq-only` |
| `--log-peer-ip` | `NEXUSQ_PROXY_LOG_PEER_IP` | off | Log full client IP (personal data; see Log privacy) |
| `--allow-upstream <cidr>` | `NEXUSQ_PROXY_ALLOW_UPSTREAM` | — | Restrict upstream to these CIDRs, repeatable (see SSRF) |

Certificates are operator-supplied PEM (e.g. from your existing ACME
client writing files); built-in ACME is out of scope for v1. Key
material is never logged. On Windows there is no ACL check — restrict
the key file with ACLs so only the service identity can read it.
Leaf-certificate validation matches `nexusq-server`: Ed25519, ECDSA
P-256/P-384 only (other curves such as P-521/secp256k1 rejected), or
RSA ≥ 2048 bits. An ML-DSA certificate is accepted only as the
post-quantum half of a verified RFC 9763 dual pair (see
`docs/CERTIFICATES.md`); `dual-pq-only` aborts handshakes from clients
that do not offer the ML-DSA signature scheme instead of downgrading.

## TLS behaviour

- TLS 1.3 only, ALPN `http/1.1`. HTTP/2 and WebSockets are deferred.
- Key-exchange groups pinned in code, hybrid first:
  `X25519MLKEM768`, `X25519`, `SECP256R1`, `SECP384R1`. A client with
  hybrid support negotiates `X25519MLKEM768` (group `0x11ec`); a
  classical client still connects in normal mode.
- `--hybrid-only` offers **only** `X25519MLKEM768`. A client that
  cannot negotiate it fails the handshake. There is no silent
  classical fallback in this mode.
- Every connection is logged with a connection ID, its negotiated
  group and class: `class=hybrid-pqc` or `class=classical`.
  Classical connections do **not** have post-quantum protection and
  are never described as having it.
- **Log privacy:** by default logs contain no client IP address —
  only connection ID, TLS group and classification (the same applies
  to handshake-failure and connection-limit log lines). The opt-in
  `--log-peer-ip` flag (`NEXUSQ_PROXY_LOG_PEER_IP`) adds the full
  client IP:port to those lines. Client IPs are personal data:
  enable it only if you need it for operations/abuse handling and
  your log retention, access control and privacy notice cover it.
  Note `X-Forwarded-For` still carries the client IP to your
  (loopback/private) upstream, which needs it to log/rate-limit;
  that is separate from the proxy's own logs.

## Trust model / SSRF protection

- The upstream is fixed by configuration. Clients cannot choose or
  influence the destination; absolute-form and `CONNECT` targets are
  rejected, so this is not a forward/open proxy.
- The upstream host is resolved and **every** resolved address must be
  loopback or private (RFC 1918 / unique-local). Public, link-local
  (including cloud metadata `169.254.169.254` and `fd00:ec2::254`),
  multicast, broadcast and unspecified addresses are **always**
  refused — at startup and on every connection — and
  `--allow-upstream` cannot re-enable them, even with a CIDR that
  expressly covers them. IPv4-mapped IPv6 addresses are unwrapped and
  judged as the embedded IPv4. `--allow-upstream` only *restricts*
  the permitted set: when given, the upstream must additionally fall
  inside a listed CIDR (loopback included only if a listed CIDR
  covers it). The proxy dials the
  validated address directly (no DNS-rebinding window) and never
  follows redirects itself — 3xx responses pass through to the client.
- Client headers are untrusted: hop-by-hop headers and any
  client-supplied `X-Forwarded-*`/`Forwarded` are discarded and
  rebuilt (`X-Forwarded-For` = real client IP, `X-Forwarded-Proto:
  https`, `X-Forwarded-Host` = validated `Host`).
- Request-smuggling shapes are rejected: duplicate `Content-Length`,
  `Content-Length` + `Transfer-Encoding`, non-digit `Content-Length`,
  unknown/mixed `Transfer-Encoding`, obs-fold, control bytes,
  whitespace in header names, underscore lookalikes of framing or
  forwarding headers (`Content_Length`, `X_Forwarded_For`, ...), and
  missing/duplicate/invalid `Host` on HTTP/1.1 (strict hostname/IPv4/
bracketed-IPv6 + port validation; an invalid Host is a `400`, never
replaced with a default). Hop-by-hop headers named by
  *any* `Connection` header are stripped. Chunked request bodies are
  not accepted in v1 (send `Content-Length`); chunked upstream
  responses are decoded (extensions/trailers consumed, not forwarded).
  Interim upstream 1xx responses are consumed, never relayed as the
  final response; `101` is rejected. A single `Expect: 100-continue`
  is answered by the proxy itself and stripped before forwarding;
  unknown, multiple or list `Expect` values are rejected with `417`
  rather than silently dropped.

## Limits and errors (explicit, v1)

| Bound | Value |
|---|---|
| Header block | 64 KiB, max 100 headers → `431` |
| Body (buffered, no streaming) | 10 MiB → `413` |
| TLS handshake timeout | 10 s |
| Client request timeout | 30 s → `408` |
| Upstream DNS + connect timeout | 5 s total → `504` |
| Upstream response timeout | 30 s → `504` |
| Write timeout (client/upstream) | 30 s |
| Simultaneous connections | 1024 (excess closed) |
| Requests per connection | 1 (`Connection: close`) |

Upstream connect/protocol failures return `502`, timeouts `504`,
malformed requests `400`, unsupported features (chunked requests,
upgrades, HTTP versions other than 1.0/1.1) `501`. Error bodies are
generic and never include internal addresses or details.

## Status

New component (issue #238). Not published to crates.io in v1
(`publish = false`), not independently audited, no FIPS validation or
production-readiness claim. The hybrid group itself is the same
`X25519MLKEM768` termination interop-verified for `nexusq-server`
(issue #236).

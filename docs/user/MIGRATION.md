# Migration guide: classical → hybrid → post-quantum

This guide is for operators and developers moving an existing system toward
post-quantum cryptography with NEXUS-Q. It describes the paths that exist in
the current codebase, how to verify each step, and how to roll back without
silently weakening security.

Capability statements and external references were checked on **2026-12-12**.
NEXUS-Q is not independently audited, FIPS-validated, or claimed to be
production-ready. A standardized algorithm name is not a certification claim
for this implementation or for a particular deployment.

## Read this first

Migration is not one switch. Key establishment, authentication, signatures,
stored data, certificates, and client support can move at different speeds.

- **Classical** means algorithms such as X25519, ECDH, Ed25519, ECDSA, and RSA.
  Their public-key security is vulnerable to a sufficiently capable quantum
  computer.
- **Hybrid** combines a classical and a post-quantum component. For TLS key
  establishment, NEXUS-Q currently offers `X25519MLKEM768`: X25519 plus
  ML-KEM-768.
- **Dual-stack** means old and new mechanisms are both accepted during a
  controlled transition. It is an operational state, not a cryptographic
  algorithm.
- **Composite** means one signature algorithm combines classical and
  post-quantum components, for example ML-DSA-65 plus Ed25519 in an X.509
  profile.
- **PQC-only** means the relevant operation no longer depends on a classical
  public-key component. NEXUS-Q does **not** currently provide a general
  PQC-only TLS, identity-signing, or application migration mode.

> **Important:** hybrid TLS key establishment is not the same as post-quantum
> authentication. In the current `nexusq-server` and `nexusq-proxy`, the TLS
> key exchange can be hybrid while the leaf certificate and handshake
> signature remain classical. A connection that falls back to X25519, P-256,
> or P-384 does not have post-quantum key-establishment protection.

AES-256-GCM, ChaCha20-Poly1305, SHA-2, SHA-3, Argon2id, and HKDF do not need
to be replaced merely because they are “classical” in the same sense as RSA or
elliptic-curve public-key cryptography. The urgent migration work is mainly
public-key key establishment, signatures, certificates, and the key wrapping
or trust decisions around long-lived data.

## Current capability matrix

“Available” means there is an implemented path in this repository. It does not
mean every client, registry package, SDK, or deployment topology supports it.

| Area | Status | Current boundary |
|---|---|---|
| Classical-crypto inventory | **Available** | `nexusq inventory` scans explicit paths and TLS endpoints; see [Inventory](../INVENTORY.md). |
| Hybrid TLS in `nexusq-proxy` | **Available** | TLS 1.3, `X25519MLKEM768` preferred, classical TLS 1.3 fallback in normal mode. Built from source in v1; not published to crates.io. |
| Hybrid-only TLS enforcement | **Available in proxy** | `nexusq-proxy --hybrid-only` offers only `X25519MLKEM768` and fails closed. |
| Hybrid TLS in `nexusq-server` | **Available** | Native TLS 1.3 with hybrid preferred and classical fallback. |
| Hybrid-only mode in `nexusq-server` | **Not available** | There is no server equivalent of proxy `--hybrid-only`. Put the proxy in front if fail-closed hybrid enforcement is required. |
| TLS certificate authentication | **Partial** | Leaf certificates must be classical: Ed25519, ECDSA P-256/P-384, or RSA-2048+. ML-DSA TLS certificates are rejected. |
| Pure ML-KEM TLS | **Not available** | No pure ML-KEM TLS group is offered by the server or proxy. |
| Vault hybrid KEM keys | **Available** | Core `Algorithm::MlKem768` and `MlKem1024` are hybrid keys with X25519, despite their short identifiers. |
| Plain ML-KEM | **Available** | Vault `mlkem512` is plain ML-KEM-512 (no X25519, not a hybrid substitute); `nexusq-ml-kem` exposes ML-KEM-512/768/1024 and core plain ML-KEM-768. No pure ML-KEM TLS mode. |
| ML-DSA and SLH-DSA | **Available** | Vault and CLI expose ML-DSA-44/65/87 and SLH-DSA-SHAKE-128f; `nexusq-ml-dsa` exposes ML-DSA-44/65/87. |
| Identity signing | **Partial** | `identity_sign` remains Ed25519. New identities also receive an ML-DSA-65 credential-signing key. |
| Credentials | **Available** | New credentials are signed with ML-DSA-65; legacy Ed25519 credentials remain verifiable. |
| General dual-sign / dual-verify | **Not available** | Applications must design and enforce their own two-signature format and acceptance policy if they need one. |
| Data encryption | **Partial** | Vault file encryption is AES-256-GCM (default) or ChaCha20-Poly1305; data encryption uses an active AEAD key. A lower-level public-key envelope uses hybrid ML-KEM-768 + X25519. |
| Vault cipher migration | **Available** | `nexusq vault migrate <vault> --cipher aes256gcm\|chacha20poly1305` re-encrypts the vault file and rewraps stored key material between AES-256-GCM and ChaCha20-Poly1305 (format v2; v1 vaults open as AES). |
| Automatic external data re-encryption or rewrapping | **Not available** | No general tool rewrites existing envelopes, files, or external data to a new algorithm; that remains application-controlled (see manual pattern). |
| Key rotation | **Available, same algorithm** | Rotation replaces a key with the same algorithm and purpose. It is not algorithm migration. |
| CLI key generation | **Available** | CLI algorithms are `ed25519`, `mlkem512`, `mlkem768`, `mlkem1024`, `mldsa44`, `mldsa65`, `mldsa87`, `slhdsa-shake128f`, `aes256gcm`, and `chacha20poly1305`. |
| X.509 ML-DSA / SLH-DSA issuance | **Available as libraries** | Internal PKI building blocks, not a public WebPKI service. |
| Composite ML-DSA-65 + Ed25519 certificates | **Experimental** | Feature-gated in `nexusq-x509`; verify exact profile interoperability before use. |
| Enrollment, OCSP/CRL, TSA, HSM | **Partial / library-level** | Host applications must provide listeners, durable state, policy, and operational controls where documented. |
| Algorithm-based policy enforcement | **Not available** | The policy engine has no condition such as “deny Ed25519” or “require ML-DSA”. |
| C ABI | **Partial** | Native interoperability surface is intentionally small and does not expose the full Rust migration surface. |
| Python | **Active product in development** | Reactivated 2026-12-18 under its [API contract](../python/README.md); complete release not shipped yet, do not assume parity today. |
| Other language bindings | **Maintenance mode** | Limited wrappers; not recommended for new production deployments. |
| WASM | **Experimental** | Proof of concept, not a general migration surface. |

## Recommended migration sequence

Use this order unless your threat model gives a documented reason to change it:

1. **Inventory and prioritize.** Find classical key establishment protecting
   long-lived confidential data first, because recorded traffic may be exposed
   later (“harvest now, decrypt later”).
2. **Enable hybrid key establishment with controlled fallback.** Prefer hybrid,
   measure classical connections, and keep rollback available.
3. **Harden.** Remove TLS 1.2 where possible, fix weak certificates, restrict
   fallback, and enable hybrid-only where client support is proven.
4. **Migrate signatures and trust anchors.** Introduce ML-DSA credentials or an
   internal PKI, dual-verify during transition, and re-sign or timestamp
   long-lived artifacts before classical signatures become untrusted.
5. **Migrate stored data deliberately.** For the vault file itself, use
   `nexusq vault migrate` to switch its internal cipher. For external data,
   create new keys and re-encrypt or rewrap under application control,
   verify, retain old keys for historical access, and destroy them only
   after copies and backups are accounted for.
6. **Move to PQC-only only when every dependency is ready.** Clients,
   certificates, protocol profiles, APIs, policy, monitoring, and rollback must
   all support the target state.

Each stage needs an owner, a verification method, a stop condition, and a
rollback expiry. “Fallback enabled forever” is not a completed migration.

## Phase 0: inventory and preparation

### Inventory files and endpoints

Install the CLI as described in [Installation](INSTALLATION.md), then point
the inventory at explicit paths and endpoints:

```sh
nexusq inventory /etc/ssl /etc/nexusq \
  --tls example.com \
  --tls api.example.com:8443
```

For machine-readable output:

```sh
nexusq --output json inventory /etc/ssl \
  --tls example.com \
  --timeout-secs 10
```

Before sharing a report outside the operations team, redact paths, names, and
hostnames:

```sh
nexusq --output json inventory /etc/ssl \
  --tls example.com \
  --redact
```

Use `--no-keys` when private-key files should not be examined at all:

```sh
nexusq inventory /etc/ssl --no-keys
```

The inventory classifies findings as classical, hybrid, post-quantum, or
unknown and assigns migration priority. For TLS, it separately attempts
hybrid-only, classical TLS 1.3, and TLS 1.2 handshakes so support is measured
rather than inferred from a default client.

Know its limits:

- Paths and endpoints are explicit; there is no disk or network discovery.
- It does not validate a certificate chain against a root store. The JSON
  report states `validation: "not_evaluated"`.
- It does not open PKCS#12 or PKCS#7/CMS containers.
- It does not scan source code, nginx/OpenSSL configuration, or SSH host keys.
- Exit code `0` means the inventory completed. It does **not** mean no
  classical cryptography was found. There is no `--fail-on` CI gate in v1.
- Private keys are classified from exterior metadata only; private material is
  not copied or processed. RSA size and some curve details are intentionally
  read from public certificates instead of private-key files.

See [Inventory](../INVENTORY.md) for the JSON schema and full limits.

### Classify what you found

For every finding, record:

- owner and business service;
- data lifetime and confidentiality requirement;
- whether traffic or ciphertext could already have been recorded;
- signature lifetime: how long verification must remain trustworthy;
- clients, libraries, middleboxes, HSMs, and certificate authorities involved;
- replacement mechanism and interoperability evidence;
- rollback method and the date by which fallback will be removed or reviewed.

Prioritize classical key exchange protecting long-lived secrets, internet-facing
TLS, VPNs, backups, archives, firmware signing, root/intermediate CAs, and
credentials that cannot be reissued quickly.

### Prepare the change

Before cutover:

- Back up configuration, certificates, vaults, audit data, and application data
  as one recoverable set. Test restoration and file permissions.
- Confirm the certificate chain, hostname, expiry, and matching private key.
- Restrict private-key files. On Unix, server and proxy require mode `0400` or
  `0600`. On Windows, restrict ACLs to the service identity and administrators.
- Test representative clients, including old TLS stacks and clients behind
  proxies, load balancers, firewalls, and TLS inspection.
- Expect larger handshakes. The X25519MLKEM768 client share is 1216 bytes and
  the server share is 1120 bytes; this can expose MTU, fragmentation, and
  middlebox problems.
- Decide what evidence proves success: inventory result, proxy log class,
  application health, error rate, and client compatibility.
- Write the rollback command/configuration before changing production.

Never put passwords, bearer tokens, private keys, vault files, or unredacted
inventory reports into source control, tickets, or chat.

## Route A: existing nginx or HTTP app through `nexusq-proxy`

Use this route when an existing HTTP/1.1 service should gain hybrid TLS
without changing the application. `nexusq-proxy` terminates TLS and forwards
plain HTTP/1.1 to a fixed loopback or private upstream. See
[Proxy](../PROXY.md) for the complete configuration and limits.

```text
client --TLS 1.3, X25519MLKEM768 preferred--> nexusq-proxy --HTTP/1.1--> nginx/app
                                                  TLS ends here          loopback/private only
```

### 1. Keep the upstream private

Configure nginx to listen only on loopback:

```nginx
server {
    listen 127.0.0.1:8080;
    server_name example.com;

    location / {
        proxy_pass http://127.0.0.1:3000;
        proxy_set_header Host $host;
        proxy_set_header X-Forwarded-For $proxy_add_x_forwarded_for;
        proxy_set_header X-Forwarded-Proto $http_x_forwarded_proto;
    }
}
```

Preserve `X-Forwarded-Proto` from `nexusq-proxy` instead of using nginx's
`$scheme`: the proxy has already discarded any client-supplied forwarding
headers and rebuilt this header as `https`, while nginx receives plain HTTP
from the proxy, so `$scheme` would overwrite it with `http`. Trust the
incoming header only in this topology, where the private nginx upstream is
intended to receive connections solely from the trusted `nexusq-proxy`; do not
reuse this pattern on a listener that untrusted clients can reach directly.

The upstream must never be publicly reachable. If clients can connect to it
directly, they bypass TLS entirely. The proxy refuses public, link-local,
multicast, broadcast, unspecified, and cloud-metadata upstream addresses.
`--allow-upstream` can only restrict the permitted private/loopback set; it
cannot authorize a forbidden category.

### 2. Build and start in normal dual-stack mode

`nexusq-proxy` is not published to crates.io in v1. Build it from this
repository:

```sh
cargo build --release -p nexusq-proxy
./target/release/nexusq-proxy \
  --listen 0.0.0.0:8443 \
  --upstream 127.0.0.1:8080 \
  --cert /etc/nexusq/cert.pem \
  --key /etc/nexusq/key.pem
```

The certificate is operator-supplied PEM. Built-in ACME is not included. The
leaf must currently be Ed25519, ECDSA P-256/P-384, or RSA-2048+. ML-DSA leaf
certificates and other ECDSA curves are rejected.

Normal mode offers groups in this order:

```text
X25519MLKEM768, X25519, SECP256R1, SECP384R1
```

Hybrid-capable clients negotiate `X25519MLKEM768`; classical TLS 1.3 clients
can still connect. TLS 1.2-only clients cannot use this endpoint. HTTP/2 and
WebSockets are not supported by proxy v1.

Start on an alternate port or behind a load balancer first. Only move public
traffic after application behavior, forwarded headers, request-size limits,
timeouts, and client compatibility are verified.

### 3. Verify what actually negotiated

Run the inventory against the proxy endpoint:

```sh
nexusq inventory --tls example.com:8443
```

A hybrid endpoint with a classical certificate chain will still be reported
with a classical-chain reason. That is expected in the current design: key
establishment and authentication are separate migration tracks.

Inspect proxy logs. Every connection records the negotiated group and one of:

```text
class=hybrid-pqc
class=classical
```

Treat `class=classical` as real fallback traffic to eliminate or explicitly
accept. Do not describe it as post-quantum protected. Client IP addresses are
not logged by default; `--log-peer-ip` is opt-in because IP addresses are
personal data.

### 4. Harden with hybrid-only

When representative clients are proven to support `X25519MLKEM768`, restart
the proxy with:

```sh
./target/release/nexusq-proxy \
  --listen 0.0.0.0:8443 \
  --upstream 127.0.0.1:8080 \
  --cert /etc/nexusq/cert.pem \
  --key /etc/nexusq/key.pem \
  --hybrid-only
```

Equivalent environment variables are documented in [Proxy](../PROXY.md),
including `NEXUSQ_PROXY_HYBRID_ONLY`.

Hybrid-only is fail-closed: a client that cannot negotiate
`X25519MLKEM768` fails the handshake. There is no silent classical fallback.
It still uses a classical leaf certificate, so it is **hybrid-only key
establishment**, not PQC-only TLS.

### 5. Roll back the proxy route

Choose the smallest rollback that restores service:

1. **Hybrid-only breaks clients:** restart without `--hybrid-only`. This
   restores classical TLS 1.3 fallback. Record the reason, owner, affected
   clients, and expiry/review date; monitor `class=classical` until fallback
   is removed again.
2. **Proxy itself breaks the service:** move public traffic back to the
   previous TLS terminator, then stop the proxy. Keep nginx/app on loopback or
   a controlled private network. Never “roll back” by exposing the plain HTTP
   upstream publicly.
3. **Certificate or key problem:** restore the previous matching certificate
   and key pair with restrictive permissions. Do not loosen key permissions to
   make startup succeed.
4. **Application incompatibility:** keep TLS termination in place if possible
   and fix the HTTP behavior. Proxy v1 is HTTP/1.1, buffers bodies up to
   10 MiB, accepts one request per connection, and rejects chunked requests.

Rollback restores availability; it may also restore classical exposure. Keep
it time-bounded and visible in logs and change records.

## Route B: native hybrid TLS in `nexusq-server`

Use this route for the authenticated NEXUS-Q HTTP API itself. The server can
terminate hybrid TLS 1.3 natively, or it can remain on loopback behind a
trusted TLS terminator. See [Server](../SERVER.md) and
[Deployment](DEPLOYMENT.md).

Required configuration:

- `NEXUSQ_VAULT_PATH`: existing vault path.
- `NEXUSQ_SERVER_TOKEN`: bearer token of at least 32 bytes, loaded through your
  secret mechanism. Do not place a real token in documentation or shell
  history.

Native TLS configuration:

```sh
export NEXUSQ_VAULT_PATH=/var/lib/nexusq/vault.nqv
export NEXUSQ_SERVER_ADDR=0.0.0.0:8443
export NEXUSQ_TLS_CERT_FILE=/etc/nexusq/cert.pem
export NEXUSQ_TLS_KEY_FILE=/etc/nexusq/key.pem
# Load NEXUSQ_SERVER_TOKEN from your secret manager here.
nexusq-server
```

`NEXUSQ_TLS_CERT_FILE` and `NEXUSQ_TLS_KEY_FILE` must be set together. TLS is
off by default. When enabled:

- only TLS 1.3 is accepted;
- `X25519MLKEM768` is offered first;
- X25519, P-256, and P-384 classical fallback remain available;
- TLS 1.2-only clients are refused;
- the leaf certificate must be classical Ed25519, ECDSA P-256/P-384, or
  RSA-2048+;
- ML-DSA certificates are rejected;
- on Unix, the key file mode must be `0400` or `0600`.

A non-loopback bind requires either native TLS or
`NEXUSQ_TRUSTED_TLS_TERMINATION=1` with an actually present trusted terminator
and `NEXUSQ_TRUSTED_PROXY_IPS`. Do not set trusted-termination flags merely to
make startup succeed.

### Verify the server route

Check health over the TLS endpoint and inspect the `tls` object:

```sh
curl --fail https://example.com:8443/health
```

It reports whether TLS is enabled, the TLS version, configured key-exchange
groups, and the leaf certificate SHA-256 fingerprint. This proves
configuration, not what every client negotiated.

Then probe support independently:

```sh
nexusq inventory --tls example.com:8443
```

The server does not currently provide a hybrid-only setting or per-connection
negotiated-group log equivalent to the proxy. If fail-closed hybrid
enforcement or negotiated-class logging is required, place `nexusq-proxy` in
front and keep the server on loopback/private HTTP, or use another terminator
that provides the required evidence.

### Roll back the server route

- If native TLS configuration is wrong, restore the previous certificate/key
  pair or return the server to loopback behind the previous trusted TLS
  terminator.
- Removing both TLS variables disables native TLS. That is safe only when the
  bind is loopback or a trusted terminator is actually in front. The server
  refuses plaintext non-loopback exposure without native TLS or trusted
  termination.
- If classical clients must be restored, they already have fallback in native
  TLS normal mode. TLS 1.2-only clients require the previous terminator or a
  client upgrade; do not weaken the whole deployment without an expiry plan.
- Do not restore an old vault backup as a TLS rollback. Vault state, revoked
  credentials, keys, and audit history are separate from transport
  configuration and restoring them can resurrect obsolete state.

## Hardening after hybrid is working

Hybrid-first is the beginning, not the end. Track and reduce fallback:

- Count hybrid and classical connections separately where the terminator
  supports it. The proxy logs the class; the server health endpoint does not.
- Identify classical clients by product/version through application telemetry
  that respects privacy requirements. Do not enable full IP logging casually.
- Disable TLS 1.2 at older terminators when client evidence allows.
- Replace expired, weak, mismatched, or soon-to-expire certificates.
- Keep private keys at `0400`/`0600` on Unix or equivalently restricted ACLs.
- Test large handshakes through load balancers, WAFs, firewalls, and TLS
  inspection paths.
- Alert on unexpected increases in classical negotiation or handshake failure.
- Put an expiry date on every fallback exception.
- Re-run inventory after certificate, load-balancer, DNS, and client changes.

Do not claim a service is “post-quantum” merely because a scanner shows hybrid
support. State the exact property, for example: “TLS 1.3 key establishment
prefers X25519MLKEM768; classical fallback is still enabled; certificate
authentication is ECDSA P-256.”

## Data, vault keys, and stored ciphertext

### What the current surfaces do

The CLI can generate a hybrid KEM key:

```sh
nexusq key generate ./vault.nqv \
  --algorithm mlkem768 \
  --purpose key_agreement \
  --activate
```

Vault `mlkem512` is plain ML-KEM-512 and must not be treated as a hybrid
substitute. Despite the identifier, vault `mlkem768` is **ML-KEM-768 +
X25519**, not plain ML-KEM-768. Core `Algorithm::MlKem1024` is likewise
ML-KEM-1024 + X25519 using
a NEXUS-Q-specific hybrid construction. The CLI exposes all ten vault
algorithms for key generation: `ed25519`, `mlkem512`, `mlkem768`,
`mlkem1024`, `mldsa44`, `mldsa65`, `mldsa87`, `slhdsa-shake128f`,
`aes256gcm`, and `chacha20poly1305`.

To migrate the vault file's own storage cipher (not the keys inside it, and
not external data), use:

```sh
nexusq vault migrate ./vault.nqv --cipher chacha20poly1305
nexusq vault migrate ./vault.nqv --cipher aes256gcm
```

This rewraps stored key material and re-encrypts the vault body under the
destination cipher, preserving keys, identities, policies, and metadata.
Format v1 vaults are read as AES-256-GCM; migrated and new vaults use
explicit-cipher format v2.

Vault data encryption uses an active AEAD key:

```sh
nexusq key generate ./vault.nqv \
  --algorithm aes256gcm \
  --purpose encrypt \
  --activate

nexusq data encrypt ./vault.nqv --key-id <key-id> ./input.bin
nexusq data decrypt ./vault.nqv ./input.bin.nqx ./output.bin
```

ChaCha20-Poly1305 is also available as `chacha20poly1305`. Migrating stored
data is therefore usually about who can obtain or unwrap the data-encryption
key, how long the ciphertext must remain confidential, and whether old copies
remain exposed—not about replacing AES-256 or ChaCha20-Poly1305 with a KEM.

A lower-level Rust envelope can encrypt to a hybrid ML-KEM-768 + X25519 public
key. That path is not exposed as a general CLI/server bulk-migration workflow.

### Manual migration pattern (external data and envelopes)

This pattern is for external data and envelopes. It does **not** apply to
the vault file's internal cipher, which `nexusq vault migrate` handles
automatically. There is **no general automatic tool** for migrating
external envelopes, files, or application data; if an application migrates
such data, it must implement and test the procedure itself:

1. Inventory ciphertexts, wrapped keys, backups, replicas, exports, and
   archives. Include data whose keys are classical or whose key wrapping is
   classical.
2. Create the replacement key with the intended algorithm and purpose.
3. Decrypt or unwrap only inside the trusted boundary; never write plaintext
   or private keys to logs, tickets, or temporary shared storage.
4. Re-encrypt or rewrap with authenticated metadata that binds algorithm,
   key identifier, format version, tenant/object identity, and policy.
5. Verify a sample and then the full migrated set by decrypting/validating in
   a controlled environment.
6. Switch readers to dual-read, then writers to the new format, then readers
   to new-only when old data is gone.
7. Retain the old key in a restricted decrypt/verify-only state until every
   copy, backup, legal hold, and rollback window has expired.
8. Destroy the old key only under the key-destruction procedure, with audit
   evidence. Revocation is not destruction.

Re-encrypting a copy does not protect ciphertext an attacker already recorded
or stole. Backups and replicas must be migrated or expired too; otherwise the
old exposure remains.

Key rotation is useful hygiene, but current rotation creates a replacement with
the same algorithm and purpose. Do not report rotation as algorithm migration.

## Identity, signatures, and credentials

Create an identity and issue a credential through the CLI:

```sh
nexusq identity create ./vault.nqv --label "Example issuer"
nexusq identity list ./vault.nqv

nexusq credential issue ./vault.nqv \
  --issuer <issuer-identity-id> \
  --subject <subject-identity-id> \
  --claims '{"role":"operator"}' \
  ./credential.bin

nexusq credential verify ./vault.nqv ./credential.bin
```

A new identity receives:

- an Ed25519 key used by `identity_sign` and CLI `sign sign`; and
- an ML-DSA-65 key used for new credentials.

This is partial dual-stack, not a hybrid signature. Legacy Ed25519 credentials
remain verifiable. There is no general API that signs the same message with
both Ed25519 and ML-DSA-65 and enforces a both-required verification policy.

For long-lived artifacts:

- Store algorithm identifiers, key identifiers, format versions, and
  verification policy with the artifact.
- Prefer dual signatures during transition when verifiers support them.
- Decide explicitly whether verification requires both signatures or accepts
  either. “Either” preserves compatibility but lets the weaker accepted path
  define security.
- Re-sign and obtain a trusted timestamp before classical signatures become
  untrusted. Adding a PQC signature later does not prove the artifact existed
  unchanged at the earlier time without trustworthy time evidence.
- Plan for size: ML-DSA-65 public keys are 1952 bytes and signatures are
  3309 bytes; SLH-DSA-SHAKE-128f signatures are 17088 bytes. Headers,
  databases, QR codes, smart cards, HSMs, and protocol buffers may need
  redesign.
- Keep historical public keys and revocation evidence available for as long as
  old signatures must be verified.

## Rust developer route

Rust is the supported development surface. Prefer the highest-level API that
fits the operation:

- `nexusq-core` for vault, identity, credential, envelope, policy, and audit
  workflows.
- `nexusq-ml-kem` and `nexusq-ml-dsa` for algorithm-level integration.
- `nexusq` metacrate when the grouped Rust library surface is desired.
- `nexusq-x509` and the PKI crates for internal PKI building blocks.

Algorithm availability differs by layer:

- Vault enum: plain ML-KEM-512, hybrid ML-KEM-768, hybrid ML-KEM-1024,
  Ed25519, ML-DSA-44, ML-DSA-65, ML-DSA-87, SLH-DSA-SHAKE-128f,
  AES-256-GCM, ChaCha20-Poly1305.
- `nexusq-ml-kem`: ML-KEM-512, ML-KEM-768, ML-KEM-1024.
- `nexusq-ml-dsa`: ML-DSA-44, ML-DSA-65, ML-DSA-87.
- CLI: every vault algorithm above for key generation.
- HTTP server: key creation accepts the core algorithm identifiers, but
  signing remains identity-based Ed25519 and data encryption remains AEAD
  envelope encryption.

Design application formats for crypto-agility from the start:

- version every envelope, credential, and signature container;
- store explicit algorithm and key identifiers;
- reject unknown algorithms and downgrade to a weaker accepted algorithm;
- separate key-establishment, signing, wrapping, and AEAD purposes;
- test old-data reading, new-data writing, mixed-version peers, and rollback;
- zeroize secret buffers and avoid copying secrets into logs or errors;
- do not invent a hybrid combiner. Use the documented NEXUS-Q construction or
  a standardized protocol profile and state exactly which one is on the wire.

Plain ML-KEM and ML-DSA primitives are appropriate for protocol integration and
interoperability work. They do not by themselves provide key management,
authentication, revocation, backup, or a safe migration procedure.

## Internal PKI route (advanced)

NEXUS-Q contains library building blocks for an internal post-quantum PKI:

- `nexusq-x509`: ML-DSA and SLH-DSA certificate issuance; RFC 10073
  composite ML-DSA-65 + Ed25519 behind the opt-in `composite` feature,
  and RFC 9763 dual-certificate association/verification. Server and
  proxy can serve a verified dual pair in TLS; see
  `docs/CERTIFICATES.md`.
- `nexusq-enrollment`: ML-DSA-65 CSR validation and ACME/EST/CMPv2-related
  enrollment adapters.
- `nexusq-ocsp`: ML-DSA-65 OCSP responses and CRL publication.
- `nexusq-tsa`: ML-DSA-65 RFC 3161 timestamp tokens.
- `nexusq-hsm`: PKCS#11 ML-DSA-65 signing and quorum-authorized ceremonies.
- `nexusq-ha`, `nexusq-admin`, and `nexusq-pki-cluster`: supporting state,
  administration, replication, and fencing primitives.

These are not a turnkey public CA. A host application and operator must still
provide:

- trust-anchor distribution and cross-signing strategy;
- durable serial allocation, revocation state, CRL numbers, and audit storage;
- authenticated administrative access and key-ceremony controls;
- listeners, TLS, rate limits, monitoring, backup, and disaster recovery;
- client and verifier interoperability testing;
- HSM mechanisms that actually support the required ML-DSA operation.

Enrollment and OCSP reference state is substantially in-memory unless the host
supplies durable stores. ACME account authentication can still involve
classical JWS algorithms even when the issued certificate is ML-DSA-65, and
the current enrollment dependency path must be reviewed for native OpenSSL
requirements before promising a pure-Rust deployment.

A prudent internal-PKI sequence is:

1. Stand up a parallel ML-DSA issuing CA under existing governance.
2. Issue to a small set of controlled relying parties.
3. Publish OCSP/CRL and test revocation, expiry, and recovery.
4. Cross-sign or dual-publish trust anchors during transition.
5. Expand enrollment only after durable state and HSM controls are proven.
6. Retire classical issuing paths by policy and monitoring, not by deleting
   historical verification material.

Composite certificates can help when verifiers support the exact profile, but
the NEXUS-Q implementation remains feature-gated and experimental. RFC 10073
is a Proposed Standard; that does not by itself prove this implementation is
conformant or interoperable with a particular verifier.

## SDKs and other languages

Do not plan a new migration around assumed SDK parity.

- Rust has the actively maintained API.
- The C ABI is a small native interoperability boundary. It currently exposes
  version/backend/error reporting, vault creation, and vault-format version; it
  does not expose the full key, TLS, inventory, signing, or migration surface.
- The C++ wrapper is a thin layer over that ABI.
- Python was reactivated on 2026-12-18 as an active product in development
  (see [NEXUS-Q for Python](../python/README.md)), but its complete release
  has not shipped yet; do not assume parity with Rust today.
- Go, Java, Kotlin, PHP, Ruby, TypeScript/Node.js, .NET, Swift, and Dart
  bindings are in Maintenance Mode, may lag Rust, and are not recommended
  for new production deployments.
- WASM is experimental.

If another language must participate, isolate it behind a reviewed Rust service
or protocol boundary and define algorithm identifiers, error handling, secret
lifetime, and downgrade behavior explicitly.

## What PQC-only would require

PQC-only is a future target for the general NEXUS-Q deployment surface, not a
flag available today. Before claiming it, all applicable items must be true:

- TLS offers and negotiates a post-quantum key-establishment group without
  classical fallback.
- TLS authentication uses a post-quantum or explicitly accepted composite
  certificate/signature profile supported by clients and servers.
- Identity signing no longer depends on Ed25519.
- Credentials, PKI, OCSP/CRL, timestamping, and trust anchors are post-quantum
  or governed by an explicit composite policy.
- Stored-data key wrapping and archival verification no longer depend on
  classical public-key mechanisms.
- CLI, HTTP API, Rust API, and any supported SDK expose the required
  operations with equivalent policy.
- Policy can deny classical algorithms and alert on attempted downgrade.
- Monitoring proves negotiated algorithms, not merely configured support.
- Rollback does not silently re-enable classical cryptography without an
  approved, time-bounded exception.
- Interoperability, size, performance, HSM, backup, and disaster-recovery tests
  pass with the actual client population.

Until then, describe the state precisely: hybrid key establishment, classical
authentication, partial dual-stack identity, ML-DSA credentials, or whichever
combination is actually deployed.

## Rollback rules

Rollback is a security decision, not only an availability decision.

- Prefer the smallest reversible step: hybrid-only → hybrid with fallback;
  proxy → previous TLS terminator; native TLS → loopback/trusted terminator.
- Never roll back to public plaintext HTTP, an exposed proxy upstream, loose
  private-key permissions, or disabled authentication.
- Record who approved rollback, why, what classical exposure returned, which
  clients are affected, and when the exception expires.
- Keep monitoring classical negotiation during rollback.
- Preserve new keys, credentials, certificates, and data created during the
  migration window. Rolling back transport must not delete them.
- Do not restore an old vault or PKI database over newer state unless the
  recovery procedure explicitly accounts for keys, revocations, serial numbers,
  CRL numbers, audit history, and credentials issued after the backup.
- If a private key may have been exposed, rollback is not enough: rotate or
  revoke according to the incident procedure and reissue dependent credentials.
- After rollback, rerun inventory and application checks to prove the actual
  state, not the intended state.

## Checklists

### Operator checklist: TLS migration

- [ ] Inventory completed for endpoints, certificates, and key files.
- [ ] Long-lived confidential traffic identified and prioritized.
- [ ] Certificate chain, hostname, expiry, and matching key verified.
- [ ] Private-key permissions restricted.
- [ ] Upstream is loopback/private and not publicly reachable.
- [ ] Alternate-port or staging test passed with representative clients.
- [ ] TLS 1.2-only and classical-only clients identified.
- [ ] Hybrid negotiation verified by inventory and, for proxy, logs.
- [ ] Classical fallback counted and assigned an owner/expiry.
- [ ] Hybrid-only enabled only after client support is proven.
- [ ] Rollback tested without exposing plaintext or loosening key permissions.
- [ ] Monitoring alerts on handshake failures and classical fallback growth.

### Developer checklist

- [ ] Algorithm, key, format, and policy identifiers are explicit and versioned.
- [ ] Unknown algorithms and downgrade attempts fail closed.
- [ ] Key purposes are separated.
- [ ] Old readers, new writers, mixed peers, and rollback are tested.
- [ ] Secret buffers are minimized, zeroized where supported, and never logged.
- [ ] Larger keys, signatures, certificates, and handshakes fit storage and
      protocol limits.
- [ ] Dual-signature acceptance policy is explicit: both required or either
      accepted.
- [ ] Historical verification and decryption keys remain available under
      restricted control.
- [ ] Vault-internal cipher migration (`nexusq vault migrate`) is not
      confused with external envelope/data migration, which remains
      application responsibility; no PQC-only capability is claimed without
      an implemented path.

### PKI checklist

- [ ] Trust-anchor distribution and relying-party support proven.
- [ ] Serial allocation, revocation state, CRL numbers, and audit data durable.
- [ ] OCSP/CRL behavior tested for good, revoked, unknown, and expired states.
- [ ] Enrollment authentication and native dependencies reviewed.
- [ ] HSM mechanism, quorum, backup, and destruction procedures tested.
- [ ] Composite profile interoperability verified with each verifier.
- [ ] Classical issuing retirement has monitoring and an exception process.
- [ ] Historical chains and revocation evidence retained.

## Troubleshooting

### Hybrid is offered but clients still negotiate classical

Check client support, load-balancer/TLS-inspection behavior, group ordering,
and whether an older terminator is still receiving traffic. With the proxy,
use `class=classical` log lines as evidence. Inventory proves endpoint support;
it does not prove every production client negotiated hybrid.

### TLS 1.2 clients fail

Native server TLS and proxy TLS accept TLS 1.3 only. Upgrade clients or keep a
separate, explicitly governed legacy endpoint with an expiry plan. Do not
describe that endpoint as hybrid-protected.

### Server or proxy refuses the certificate

Confirm the leaf is Ed25519, ECDSA P-256/P-384, or RSA-2048+, the chain is PEM,
the private key matches, and the key file mode is `0400` or `0600` on Unix.
ML-DSA leaf certificates are currently rejected by both TLS terminators.

### Proxy returns 502 or 504

Check that the upstream is listening on the configured loopback/private
address, responds within limits, and speaks HTTP/1.1. Public or metadata
upstream addresses are refused by design. Chunked requests, WebSockets,
HTTP/2, oversized headers, and oversized buffered bodies are outside proxy v1.

### Inventory says hybrid but medium priority

This commonly means hybrid key exchange is supported while the certificate
chain remains classical, or TLS 1.2 remains enabled. Read the finding reason;
do not treat the word “hybrid” as a complete migration result.

### A generated `mlkem768` key is larger than expected

Vault `mlkem768` public material includes ML-KEM-768 plus X25519. It is a
hybrid key. Plain ML-KEM-768 is a lower-level primitive and is not what the
vault identifier means.

## References and status

Status checked on 2026-12-12. “Proposed Standard” is an IETF standards-track
maturity level; it is not a claim that every implementation is conformant or
interoperable.

### NIST

- [FIPS 203, ML-KEM](https://csrc.nist.gov/pubs/fips/203/final) — Final.
- [FIPS 204, ML-DSA](https://csrc.nist.gov/pubs/fips/204/final) — Final.
- [FIPS 205, SLH-DSA](https://csrc.nist.gov/pubs/fips/205/final) — Final.
- [NIST IR 8547, Transition to Post-Quantum Cryptography Standards](https://csrc.nist.gov/pubs/ir/8547/final)
  — Final, published 2026-10-27.
- [NIST SP 800-57 Part 1 Rev. 5, Recommendation for Key Management](https://csrc.nist.gov/pubs/sp/800/57/pt1/r5/final)
  — Final.
- [NIST SP 800-56C Rev. 2, Key-Derivation Methods in Key-Establishment Schemes](https://csrc.nist.gov/pubs/sp/800/56/c/r2/final)
  — Final.

### IETF

- [RFC 9846, TLS 1.3](https://www.rfc-editor.org/rfc/rfc9846.html)
  — Proposed Standard; obsoletes RFC 8446.
- [RFC 9954, Hybrid Key Exchange in TLS 1.3](https://www.rfc-editor.org/rfc/rfc9954.html)
  — Informational.
- [RFC 10024, Post-Quantum Traditional Hybrid Key Agreement Mechanisms for TLS 1.3](https://www.rfc-editor.org/rfc/rfc10024.html)
  — Proposed Standard.
- [RFC 5280, Internet X.509 PKI Certificate and CRL Profile](https://www.rfc-editor.org/rfc/rfc5280.html)
  — Proposed Standard.
- [RFC 9881, ML-DSA in X.509](https://www.rfc-editor.org/rfc/rfc9881.html)
  — Proposed Standard.
- [RFC 9909, SLH-DSA in X.509](https://www.rfc-editor.org/rfc/rfc9909.html)
  — Proposed Standard.
- [RFC 9935, ML-KEM Algorithm Identifiers for X.509](https://www.rfc-editor.org/rfc/rfc9935.html)
  — Proposed Standard.
- [RFC 10073, Composite ML-DSA for Use in X.509 PKI](https://www.rfc-editor.org/rfc/rfc10073.html)
  — **Proposed Standard**.
- [RFC 6960, Online Certificate Status Protocol](https://www.rfc-editor.org/rfc/rfc6960.html)
  — Proposed Standard.
- [RFC 3161, Internet X.509 PKI Time-Stamp Protocol](https://www.rfc-editor.org/rfc/rfc3161.html)
  — Proposed Standard.
- [RFC 9180, Hybrid Public Key Encryption](https://www.rfc-editor.org/rfc/rfc9180.html)
  — Informational. Reference for KEM/KDF/AEAD composition; the current NEXUS-Q
  envelope is not claimed to be HPKE.
- [draft-ietf-tls-mlkem](https://datatracker.ietf.org/doc/draft-ietf-tls-mlkem/)
  — Internet-Draft in the RFC Editor queue at the check date; not an RFC.
- [draft-ietf-tls-mldsa](https://datatracker.ietf.org/doc/draft-ietf-tls-mldsa/)
  — Internet-Draft in the RFC Editor queue at the check date; not an RFC.

### NEXUS-Q references

- [Inventory](../INVENTORY.md)
- [Proxy](../PROXY.md)
- [Server](../SERVER.md)
- [Cryptography](../CRYPTOGRAPHY.md)
- [Key Management](../KEY_MANAGEMENT.md)
- [Storage](../STORAGE.md)
- [CLI Guide](CLI.md)
- [Crypto Guide](CRYPTO.md)
- [Identity Guide](IDENTITY.md)
- [SDK Guide](SDK.md)
- [Security Guide](SECURITY.md)

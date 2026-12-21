# Classical-cryptography inventory (`nexusq inventory`)

Step 1 of every post-quantum migration plan (NSA/CISA guidance) is an
inventory of the classical cryptography in use: what exists, where it
lives, and what needs migrating first. `nexusq inventory` produces
that inventory in one command, as a human report or as versioned JSON
for migration-plan tooling. See the [Migration Guide](user/MIGRATION.md) for how inventory fits into cutover, verification, hardening, and rollback.

```
nexusq inventory [path...] [--tls <host[:port]>]... [--timeout-secs <n>] [--no-keys] [--redact]
nexusq --output json inventory /etc/ssl --tls example.com
```

Paths and endpoints are always explicit. There is no default scan
root, no full-disk walk and no network discovery: the inventory looks
exactly where you point it, and nowhere else. It never modifies
anything it scans.

## What it inventories

### Disk

Under each supplied file or directory (recursive, bounded depth and
file count, symlinks inside a tree not followed):

- **X.509 certificates** (PEM and DER): subject, issuer, self-signed,
  validity and days to expiry, signature algorithm, public-key
  algorithm with size or curve (`RSA-2048`, `ECDSA P-256`,
  `ML-DSA-65`, ...), SAN DNS names, SHA-256 fingerprint.
- **Private keys**, classified by outer-structure metadata only (see
  *Private keys* below): PKCS#8, encrypted PKCS#8, traditional
  PKCS#1/SEC1, and OpenSSH formats.
- **Standalone public keys** (SPKI).
- **Encrypted containers** (PKCS#12, PKCS#7/CMS): reported by format
  and never opened.

Certificate requests and CRLs are not deployed cryptography and are
out of scope.

### TLS endpoints

For each `--tls host[:port]` the probe attempts three handshakes —
hybrid-only (X25519MLKEM768), classical TLS 1.3, and TLS 1.2 — to
establish what the endpoint *supports*, not only what it negotiates
with a default client. Restricting the offered key-exchange groups
per attempt makes the result exact: if the hybrid-only handshake
completes, the endpoint selected X25519MLKEM768, the only group it
was offered.

The report records, per endpoint: reachability, hybrid / classical /
TLS 1.2 support, negotiated version and cipher suite, ALPN, and the
presented certificate chain with the same classification as disk
certificates.

The probe is **observational** with respect to chain trust. It
records the presented chain but never fails a handshake for trust
reasons: a scanner that refuses to look at a self-signed or expired
certificate cannot inventory it. Trust facts (chain length, leaf
self-signed/expired, hostname match, handshake signature) are
reported in a separate `trust` section. **Chain validation against a
root store is not performed**; the report states
`validation: "not_evaluated"` so the trust section is never mistaken
for a trust decision.

The handshake signature is not chain trust: it is the endpoint's
proof of possession of the leaf key. If it does not verify, the
attempt fails — the presented chain and the failed verification are
still recorded, but no configuration is reported as supported and
the endpoint is classified unknown with high priority.

## Classification and priority

Every finding is classified **classical**, **hybrid**,
**post-quantum** or **unknown**, with a migration priority and a
one-line reason:

| Priority | Meaning |
|----------|---------|
| high | Migrate first: classical-only TLS key exchange (harvest-now-decrypt-later exposure), TLS 1.2-only endpoints, expired certificates, RSA below 2048 bits, MD5/SHA1 signatures |
| medium | Plan the migration: classical certificates and keys in normal use, hybrid endpoints with TLS 1.2 still enabled or a classical chain, certificates expiring within 30 days |
| low | Review manually: unopened containers, unparseable files, unreachable endpoints, unrecognised algorithms |
| info | No action: hybrid or post-quantum cryptography already in place |

A certificate's classification is its weakest component: a
post-quantum key in a classically signed certificate is still
classical cryptography in use. Unrecognised OIDs classify as
**unknown** and are reported with their OID — the inventory never
guesses. The one composite profile claimed as hybrid is
ML-DSA-65 + Ed25519 (`1.3.6.1.5.5.7.6.48`), the profile `nexusq-x509`
issues; other composite OIDs classify as unknown until their
profiles are verified.

## Private keys

Private keys are classified by **outer-structure metadata only**: the
PEM label and the algorithm identifier, plus the named curve for EC
keys in PKCS#8, where it precedes the private component. The private
component is never accessed — not decoded, not parsed, not copied,
not logged, not reported. PEM private blocks are read with bounded,
incremental base64 decoding that stops before the private component,
so the full private DER is never materialized; traditional formats
(PKCS#1, DSA) are classified from the label with no decoding at all.
Buffers that may hold key material are zeroized on drop.

One consequence: **RSA key size is not reported from key files**. The
modulus lives inside the private structure, so reading it would mean
accessing private material. Read RSA size from the matching
certificate, where it is public data and is reported. Another:
**SEC1 curve is not reported**. In SEC1 the curve parameter sits
after the private component, and base64 decodes in 3-byte groups, so
reaching it would require decoding groups that contain private
bytes. SEC1 keys report as ECDSA with curve not declared;
classification is unaffected.

`--no-keys` omits private keys entirely: private PEM blocks are not
even base64-decoded, and DER/OpenSSH key structures are not
examined. Every intermediate buffer that may hold key material —
file contents, collected base64, decoded DER — is zeroized on drop.

## Output control and redaction

The report is the only output. Nothing is logged, errors never echo
file contents, and skipped files are counted, not named. Paths,
distinguished names and hostnames appear only because you explicitly
asked to inventory them.

`--redact` strips them for sharing: disk paths keep only their
extension class (`<redacted>.key`), subjects, issuers and SAN names
are replaced, endpoint hostnames are replaced (the port is kept).
Algorithms, priorities, expiry and fingerprints (hashes) are kept —
they are the inventory's substance.

Exit code is **0** when the inventory completed, whatever it found:
findings are data, not failure. Usage errors (no scope supplied, a
supplied path that does not exist, a malformed endpoint) exit
non-zero as usual. A CI gate (`--fail-on`) is a possible follow-up,
not part of v1.

## JSON schema

`--output json` emits schema version 1:

```json
{
  "inventory_schema": 1,
  "generated_at_unix": 1796980000,
  "redacted": false,
  "summary": {
    "files_scanned": 0, "files_skipped": 0, "endpoints_probed": 1,
    "classical": 0, "hybrid": 1, "post_quantum": 0, "unknown": 0,
    "high": 0, "medium": 1, "low": 0, "info": 0
  },
  "findings": [
    {
      "source": { "type": "tls", "endpoint": "example.com:443" },
      "classification": "hybrid",
      "priority": "medium",
      "reason": "hybrid X25519MLKEM768 key exchange supported, but classical certificate chain",
      "detail": { "kind": "tls_endpoint", "...": "..." }
    }
  ]
}
```

Findings are sorted by priority, highest first. `detail.kind` is one
of `certificate`, `private_key`, `public_key`, `tls_endpoint`,
`container`, `unparsed`. The schema is versioned
(`inventory_schema`); fields may be added within a version, never
removed or re-typed.

## Limits

- Files larger than 1 MiB are not read. A cryptographic-looking file
  over the limit is reported for manual review; anything else is
  counted as skipped.
- Directory walks are bounded (depth 32, 200,000 files) and do not
  follow symlinks inside a tree. An explicitly supplied root is
  followed even if it is a symlink.
- TLS probing is per-endpoint with a per-attempt timeout
  (`--timeout-secs`, default 5). There is no port scanning and no
  range discovery.
- SSH host keys, code and configuration scanning (nginx/OpenSSL
  config downgrade detection) and CBOM (CycloneDX) export are
  follow-ups, not part of v1.

# Certificates: composite and dual (issue #243)

NEXUS-Q supports two distinct hybrid-certificate shapes. They are not
interchangeable, and neither makes TLS authentication post-quantum
for a client that cannot verify it.

## Composite certificates — RFC 10073

`nexusq-x509` implements one RFC 10073 profile behind the opt-in
`composite` feature (the old `experimental-composite` name remains as
an alias): `id-MLDSA65-Ed25519-SHA512`, OID `1.3.6.1.5.5.7.6.48`.

- Public key: ML-DSA-65 (1952 B) || Ed25519 (32 B), no ASN.1 wrapping,
  algorithm parameters absent.
- Signature: ML-DSA-65 (3309 B) || Ed25519 (64 B) over the RFC 10073
  message representative
  `CompositeAlgorithmSignatures2025 || COMPSIG-MLDSA65-Ed25519-SHA512 || len(ctx) || ctx || SHA-512(M)`;
  ML-DSA also receives the label as its FIPS 204 context.
- Verification requires **both** components. Tampering with either
  half, the message, or the context fails.
- Component keys must be freshly generated for the composite and must
  not be reused standalone or in another composite.
- Validated against the official RFC 10073 Appendix E test vector
  for this profile (keys, message representative, signatures with
  and without context, and the self-signed certificate).
- Only this profile is implemented. The RFC 10073 RSA, ECDSA and
  Ed448 combinations are not.

Ecosystem support is narrow: Bouncy Castle 1.86 verifies these
certificates (see `crates/nexusq-x509/interop/`); OpenSSL 3.5.9 does
not recognize the composite public-key algorithm. There is **no TLS
signature scheme** for composite ML-DSA, so `nexusq-server` and
`nexusq-proxy` reject composite certificates for TLS instead of
pretending to serve them. Composite is for PKI/CMS-style use where
the verifier explicitly supports RFC 10073.

## Dual certificates — RFC 9763

A classical end-entity certificate and an ML-DSA end-entity
certificate for the same identity, associated by the non-critical
`RelatedCertificate` extension (`1.3.6.1.5.5.7.1.36`) in one of them,
containing the SHA-256 digest of the entire DER of the other.

`nexusq_x509::dual::verify_dual_pair` checks, fail-closed:

- one classical and one post-quantum (ML-DSA-44/65/87 or composite)
  certificate;
- identical subject name and identical subjectAltName — identity is
  never inferred from the CN alone;
- the extension is present exactly once, non-critical, in an
  end-entity certificate, and its digest binds the other certificate
  byte-for-byte; if *both* certificates carry the extension the pair
  is rejected as ambiguous rather than silently ignoring one
  reference;
- key-usage/EKU asserted by the referencing certificate are present
  in the referenced one.

This verifies the *association*. It does not replace RFC 5280 path
validation for either certificate, revocation checking, or proof of
possession of both private keys in the protocol. A CA must only embed
the extension after the requester proves possession of the related
certificate's private key (RFC 9763 `relatedCertRequest` or an
equivalent RA check).

## Dual certificates in TLS

`nexusq-server` and `nexusq-proxy` can serve a verified dual pair.
rustls (aws-lc-rs provider) supports the ML-DSA-44/65/87 TLS
signature schemes, so selection is real, based on the client's
`signature_algorithms`:

| Mode | Client offers ML-DSA scheme | Client does not |
|---|---|---|
| `classical` (default) | classical cert | classical cert |
| `dual-prefer-pq` | ML-DSA cert | classical cert |
| `dual-pq-only` | ML-DSA cert | handshake aborted |

There is no silent downgrade: PQ-only mode never falls back to the
classical certificate. Key exchange is unchanged (hybrid
`X25519MLKEM768` first); certificate authentication is post-quantum
only on connections where the ML-DSA certificate was actually served
and verified by the client. Most current browsers do not offer
ML-DSA signature schemes and will receive the classical certificate
in `dual-prefer-pq` mode.

Configuration:

- Server: `NEXUSQ_TLS_CERT_FILE`/`NEXUSQ_TLS_KEY_FILE` (classical,
  required) plus `NEXUSQ_TLS_PQ_CERT_FILE`/`NEXUSQ_TLS_PQ_KEY_FILE`
  and optional `NEXUSQ_TLS_CERT_MODE`. Setting the PQ pair without a
  mode defaults to `dual-prefer-pq`. `/health` reports `cert_mode`
  and `pq_cert_sha256`.
- Proxy: `--cert`/`--key` plus `--pq-cert`/`--pq-key` and optional
  `--cert-mode` (same defaults; `NEXUSQ_PROXY_PQ_CERT`,
  `NEXUSQ_PROXY_PQ_KEY`, `NEXUSQ_PROXY_CERT_MODE`).

A lone ML-DSA certificate (no classical pair) is still rejected, as
are composite certificates, ambiguous half-configured pairs, and
pairs that fail RFC 9763 verification. Both private key files keep
the existing Unix `0400`/`0600` requirement and are never logged.

## Limitations

- No ACME issuance for ML-DSA or dual pairs; certificates are
  operator-supplied PEM.
- No composite TLS, no other RFC 10073 profiles, no
  `relatedCertRequest` CSR processing in the enrollment service yet.
- Path validation remains the relying party's job; NEXUS-Q verifies
  the pair association and that each private key matches its
  certificate before serving.

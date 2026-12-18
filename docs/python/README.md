# NEXUS-Q for Python — governance and API contract

**Status: reactivated as an active product, in development.** By explicit
project decision on 2026-12-18, Python (`crates/nexusq-py`, PyPI
distribution `nexusq`) leaves maintenance mode and becomes an actively
maintained product surface with its own API contract, CI, security gates
and release ownership, as defined in this document.

This is a governance decision, not a release claim:

- The Python surface currently in the repository and on PyPI is still the
  historical, limited binding. It does **not** yet provide the complete
  product described below and is not recommended for new production
  deployments until the first complete release ships.
- The first complete Python release is targeted at version **4.2.0** on
  PyPI. Nothing in this document publishes, tags or releases anything.
- All other legacy language bindings (Go, Java, Kotlin, PHP, Ruby,
  TypeScript/Node.js, .NET, Swift and Dart) **remain in maintenance
  mode**; see [Legacy language bindings](../legacy-bindings/README.md).
  Reactivating Python does not reactivate them, and the C ABI stability
  position is unchanged (no stability commitment).

## Product scope

The complete Python product is a parallel distribution of NEXUS-Q with
capability parity with the Rust product:

- importable SDK (`import nexusq`), Pythonic and fully typed;
- its own CLI (`nexusq` entry point and `python -m nexusq`);
- vault, key management and lifecycle, identities and credentials,
  encryption, passwords, audit log, policies, backup and migration;
- X.509 (including composite RFC 10073 and dual RFC 9763 profiles as
  implemented in core) and classical-crypto inventory;
- an ASGI HTTP server as an optional extra (`nexusq[server]`), deployed
  behind the official Rust `nexusq-proxy` for hybrid TLS 1.3
  (X25519MLKEM768).

Out of scope for the first complete release: advanced PKI services
(OCSP, enrollment, TSA, HSM, HA, admin, cluster — a later phase, after
issue #239 and a separate decision), encrypted single-key export/import
(vault backup comes first), musllinux and Windows ARM64 wheels, and
additional server operations (identity/credential/policy/certificate/
backup endpoints) until authorization and attack surface are reviewed.

## Architecture contract

- **Rust remains the cryptographic engine.** No cryptography, file
  format, policy or audit logic is reimplemented in Python. Capability
  gaps are closed with coordinated changes in the Rust core, never by
  duplicating logic in the Python layer.
- **One private boundary.** All native calls go through the private
  extension module `nexusq._native` (PyO3 over `nexusq-core`,
  `nexusq-x509` and `nexusq-inventory`). The public API is pure Python,
  decoupled from PyO3 types, so the backend can be replaced in the
  future without breaking the public contract.
- **Secrets never cross into Python.** No private key, seed, KEK,
  wrapped key material or raw shared secret is returned to Python.
  Secret-bearing objects are opaque handles owned by Rust. In
  particular, KEM shared secrets are handle-only in v1: there is no
  `to_bytes()` or equivalent raw export. Permitted uses are key
  derivation (`derive_key(context, info, length)`, HKDF in Rust), AEAD
  seal/open in Rust, and a domain-separated fingerprint if defined for
  interoperability tests. A protocol that requires the raw shared
  secret is out of the v1 contract and is resolved by adding that
  protocol or KDF to the core, never by opening the boundary.
- **Plaintext crosses only as a legitimate decrypt/open result**, with
  the documented caveat that CPython does not guarantee zeroization of
  Python objects; once plaintext crosses, it leaves the Rust wiping
  perimeter.
- Secret-bearing Python objects: redacted `repr`, no pickle/copy/
  deepcopy, no writable `__dict__`, idempotent `close()`/`lock()`,
  context-manager support, and a typed error on use after close.
- Passwords are accepted as `str | bytes | bytearray` (`bytearray`
  recommended), copied once into zeroizable Rust memory, with
  best-effort wiping of mutable buffers and no promise of erasure in
  CPython. Passwords are never accepted via command-line arguments.
- The base SDK has **zero mandatory runtime dependencies**; the server
  and other extras are optional. Python **3.11+** is the minimum
  (`abi3-py311`).
- Official wheels use the **RustCrypto** backend. The native backend is
  an opt-in, source-build choice only, with its C/CMake build
  requirements and license notices documented; `backend_info()` must
  always report the backend actually compiled in.

## Compatibility and parity contract

- **Capability and format parity, not bug-for-bug parity.** Vault,
  envelope, backup, sealed, credential, certificate and inventory
  formats are the core formats, interoperable in both directions
  (artifacts created by Python open in Rust and vice versa). Known Rust
  CLI/server bugs are not copied; intentional differences are
  documented and covered by golden/contract tests.
- **CLI:** Python leads the UX and may add commands (key lifecycle,
  backup, policy, certificates, vault change-password, cipher choice at
  creation), but shared operations and formats are implemented in the
  core. Shared commands keep compatible names, essential flags, JSON
  output, error shape and exit codes, verified by golden tests against
  the Rust CLI.
- **Server:** route parity with the Rust server for the v1 operation
  set, with intentional, documented hardening differences: sanitized
  JSON error envelope (no internal detail), metrics authenticated by
  default, and durable persistence of every mutation (shutdown or
  crash must not lose state or audit history). Hybrid TLS is provided
  by `nexusq-proxy` in front of the ASGI server on loopback; a plain
  ASGI/OpenSSL TLS listener is classical TLS and is documented as such.
- **Wizard (issue #316):** one shared logic only, with preference for
  the Rust CLI. Python may offer its own UX over that logic; two
  independent wizard implementations are not acceptable.
- **Change-password** is part of the first complete release and is
  implemented in the Rust core first: secure KEK rewrap, fresh salt,
  integrity checks, atomicity (failure leaves the vault intact) and
  audit recording. It is not simulated via backup/import.

## Versioning and SemVer policy

- The PyPI distribution is **`nexusq`**. The first complete release is
  **4.2.0**, aligned with the Rust product version. This does not move
  or recreate the Rust `v4.2.0` tag, and current `main` is never
  published as that tagged release.
- The package version is **dynamic and synchronized** from the Cargo
  workspace version at build time; a hand-maintained duplicate version
  string in Python packaging is not acceptable.
- After 4.2.0, Python may ship **independent patch releases**
  (4.2.1, 4.2.2, …) for Python-specific fixes and security advisories
  without waiting for a Rust minor release.
- SemVer applies to the **public Python API** (`nexusq.*` modules,
  documented types, exceptions and CLI contract): breaking changes to
  the public API require a major version bump; additive changes are
  minor; fixes are patch. The private `nexusq._native` module is not
  part of the public contract and may change in any release. On-disk
  and wire formats follow their own explicit versioning in the core
  and remain fail-closed on unknown versions/suites.
- Deprecations are announced in the changelog and kept working for at
  least one minor release before removal, except where keeping them
  would preserve a security vulnerability.

## Ownership

- **Release ownership:** the project maintainer (Manuel Echepares,
  `@lecodev-26`) owns Python releases. Publishing to PyPI, creating
  tags/releases, and configuring publishing environments or protections
  each require an explicit, separate maintainer decision; green CI is
  never by itself authorization to merge or publish.
- **Security ownership:** the maintainer owns the Python security
  boundary defined here and in the
  [#87-Python checklist](FFI_BOUNDARY_CHECKLIST.md). Every pull request
  that adds FFI surface updates that checklist in the same PR.
- **CI ownership:** GitHub Actions is the sole official validation
  route for Python work (matrix, typing, lint, interop and security
  tests). Local builds/tests are not official validation.

## Security limits and approved claims

Coherent with [Legacy language bindings](../legacy-bindings/README.md)
and the project-wide position, the Python product must not claim:

- production readiness in general, independent/external audit, or FIPS
  validation;
- complete post-quantum authentication (identity signing is Ed25519;
  hybrid TLS is hybrid key establishment with classical certificate
  authentication, except where an applicable dual-certificate mode is
  explicitly in use);
- total zeroization (CPython cannot guarantee it; see above);
- RBAC (policies are opt-in operation controls, not authentication);
- coordinated anti-rollback detection without an external checkpoint
  (issue #303);
- a stable upstream cryptographic stack while pinned RustCrypto
  release-candidate dependencies are in use. Those RCs are accepted
  for 4.2.0 only if `cargo audit`, `cargo deny`, official test
  vectors, Rust↔Python interoperability and advisory review are all
  green, and their RC status is documented explicitly in the release
  notes.

Preconditions before new secret-exposing surface ships: issue #302
(secret exposure via `Debug`) and issue #83 (zeroization/lifecycle)
are closed for the scope Python exposes, and the
[#87-Python checklist](FFI_BOUNDARY_CHECKLIST.md) is maintained without
declaring the global multi-binding problem of issue #87 resolved.

## Delivery plan and gates (reference)

Implementation proceeds in small, separately reviewed phases. This
document is Phase 0.1 (governance and API contract); no later phase
starts without its own explicit authorization.

| Phase | Deliverable | Gate |
|---|---|---|
| 0 | Governance and API contract (this document) | Maintainer review; docs coherent with `docs/legacy-bindings/`; no new code |
| 1 | Prior security: #302, #83, #87-Python boundary inventory | Canary/redaction tests; no unlock/key/decrypt surface before this gate |
| 2 | Packaging base: maturin mixed layout, `nexusq._native`, dynamic version, typed exceptions, Python CI | Wheel installs and imports on Python 3.11–3.14 in Actions |
| 3 | Cryptographic primitives with opaque handles (KEM, signatures, Sealed v1, AEAD) | Official vectors; Rust↔Python interop; non-exposure canaries |
| 4 | Vault complete: change-password in core, lifecycle, identities, policies, audit, backup, migration | Cross-open vault/envelope/backup/change-password Rust↔Python |
| 5 | X.509 and inventory | Cross-verified certificates; schema-1 inventory equivalence |
| 6 | Python CLI (parity + documented extensions; wizard #316 shared logic) | Golden tests vs Rust CLI |
| 7 | ASGI server behind `nexusq-proxy` | HTTP contract tests vs Rust server; persistence and metrics-auth tests |
| 8 | Distribution: wheels (Linux glibc x86_64/aarch64, macOS arm64/x64, Windows x64), SBOM, trusted publishing, attestations | Clean-venv install per platform; dry run; publish only on explicit maintainer OK |
| 9 | Post-v1: encrypted single-key export/import, advanced PKI, musllinux/Windows ARM64, anti-rollback checkpoint, server scopes | Separate decisions each |

Interoperability tests (Rust↔Python) are required from the first
functional PR onward, not deferred to the end.

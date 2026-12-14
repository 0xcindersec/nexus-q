# Rust toolchain policy

NEXUS-Q separates three concepts that must not be conflated:

| Concept | Version | Meaning |
|---|---:|---|
| Workspace MSRV | Rust 1.88 | Minimum guaranteed compiler for the workspace |
| Standalone MSRV exception | Rust 1.85 | Only `nexusq-ml-kem` and `nexusq-ml-dsa` |
| Official builder | Rust 1.100.1 | Compiler that produces official Docker/runtime/release artifacts |

The machine-readable source of truth is
`.github/rust-toolchain-policy.toml`, enforced in CI by
`.github/scripts/check-rust-toolchain-policy.py` and its negative
tests. Changing a value there is a deliberate policy decision.

## Rules

- The workspace `rust-version` stays at 1.88 until an explicit MSRV
  decision is made for a planned minor release. MSRV is never raised
  by a Dependabot bump or in a patch release.
- `nexusq-ml-kem` and `nexusq-ml-dsa` keep their documented 1.85
  standalone exception while it remains true and tested.
- Official artifacts are built with Rust 1.100.1 exactly. Docker uses
  `rust:1.100.1-bookworm` pinned by multiarch digest in the
  `Dockerfile`. GitHub Actions producers pin
  `dtolnay/rust-toolchain` by immutable commit SHA and pass
  `toolchain: 1.100.1` as an input; a dtolnay tag is not assumed to
  be a valid action reference for an arbitrary compiler version.
- `@stable` may be used only for CI detection (for example Clippy
  with newer lints). It must never produce official binaries,
  packages, runtime artifacts, or images. The historical v4.2.0
  workflow is frozen and exempt; it is not a template for future
  releases.
- `publish-packages.yml` stays on Rust 1.88.0 with explicit MSRV
  validation, because crates.io distributes source and that job is
  the MSRV publication gate.
- Nightly remains limited to fuzz/Miri/Dylint discovery tooling.
  PQC Arena keeps its separately pinned compiler for benchmark
  comparability, reviewed on the same cadence.

## Provenance

Official artifact provenance must record the exact `rustc -Vv`
output, the builder image digest where Docker is used, the SHA-256
of `Cargo.lock`, and the source commit. Docker images carry these
as OCI/`io.nexusq.*` labels and include
`/usr/local/share/nexusq/rustc-version.txt` plus
`/usr/local/share/nexusq/cargo-lock.sha256`. SDK runtime manifests
record the same compiler, lockfile, and commit fields. The generalised
`release.yml` does the same for binary releases, compiling inside
the pinned builder container so provenance describes the real builder. Local Compose builds only
carry complete Cargo.lock/revision labels when the operator exports
`CARGO_LOCK_SHA256` and `IMAGE_REVISION`; otherwise those labels
remain `unknown` and must not be presented as complete provenance.

## Reproducibility

Content reproducibility and variable metadata are different claims.
Packaging must normalise timestamps, file order, ownership, and
other archive metadata where possible, and repeated builds from the
same commit, lockfile, builder digest, and apt security index should
be compared by hash. If hashes differ, NEXUS-Q must not claim full
bit-for-bit reproducibility; the differing inputs or metadata must
be identified and documented. Digest pinning, SBOMs, and
attestations identify the exact artifact even when a rebuild is not
bit-identical.

## Updates and Dependabot

Compiler updates are deliberate, reviewed quarterly and before each
release. The review checks for compiler/stdlib security fixes,
whether the builder is still supported, whether the Docker digest
still matches the approved tag, whether MSRV should rise in the
next planned minor, and whether Arena/nightly pins remain justified.
The outcome is recorded even when the decision is "no change".

Dependabot must not introduce compiler updates outside this policy:
`dtolnay/rust-toolchain` is ignored, and Docker `rust`
minor/major jumps are ignored while patch/digest visibility within
the approved line is retained where Dependabot supports it.
Security visibility is maintained through Dependabot alerts,
cargo-audit/deny, Trivy image scanning, and the manual quarterly /
pre-release review above. No toolchain PR is automerged.

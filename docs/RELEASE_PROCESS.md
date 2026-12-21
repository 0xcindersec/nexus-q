# Binary release process

`.github/workflows/release.yml` prepares and publishes stable Linux
x86_64 binary releases. The historical v4.2.0 workflow
`.github/workflows/v4-release.yml`, its tag and its release are frozen
and must not be rewritten.

## Prerequisites

- Workspace version in `Cargo.toml` equals the intended stable version
  (greater than 4.2.0).
- Versioned notes exist at `docs/releases/v<version>.md`; the first
  `# ` heading is the release title.
- The commit is an ancestor of `main`.
- For publish only: annotated tag `v<version>` points at that commit,
  no GitHub Release exists for it, and the `release-production`
  environment has been pre-created in GitHub Settings with a required
  reviewer and deployment restriction to `v*` tags. Declaring the
  environment in YAML does not create that protection. This workflow
  does not create or modify environments or protections; configuring
  `release-production` remains a manual prerequisite before the first
  publish.

## Dry-run

Dispatch `release.yml` with `mode=dry-run`, the exact
`expected_version`, and empty `confirm_publish`. No prior tag is
required. Dry-run jobs have read-only permissions and never create a
tag, GitHub Release or attestation, and never publish artifacts
outside the workflow run evidence.

The quality gate and two independent builds run inside
`rust:1.100.1-bookworm` pinned by digest from
`.github/rust-toolchain-policy.toml`. The two builds use the same
commit, `Cargo.lock`, environment and deterministic packaging
(`SOURCE_DATE_EPOCH` from the commit, normalised archive timestamps,
order, ownership and modes). Their tarball, SBOM and builder-info must
be byte-identical or the workflow fails; reproducibility is not
claimed when hashes differ.

Evidence contains exactly five assets: Linux x86_64 tarball, CycloneDX
SBOM, provenance JSON, `release-manifest.json` and `SHA256SUMS`.
Provenance records the real in-container `rustc -Vv`, Cargo version,
builder image digest, pinned Debian snapshot timestamp, all installed apt package versions, Cargo.lock SHA-256, commit,
tag object when present, target and workflow run.

## Publish

Dispatch from the annotated tag ref with `mode=publish` and
`confirm_publish` exactly `PUBLISH v<version>`. After protected
environment approval on the `attest-and-publish` job itself, that job revalidates tag, commit,
confirmation and absent release, creates GitHub Artifact Attestations
for provenance and SBOM, creates a draft release, downloads and
verifies its assets, checksums and attestations, and only then
finalises the release. If verification fails, the draft is conserved
for inspection and must not be silently overwritten.

Crates.io and GHCR publication remain separate workflows and separate
authorisations. ARM64, macOS and Windows artifacts/gates are out of
scope for this workflow.

The SBOM serial number is a deterministic `urn:uuid:` value and both independent builds validate the SBOM against the vendored official CycloneDX 1.5 JSON schema. Dry-run provenance records the real `GITHUB_REF`; tag fields remain empty unless a verified annotated tag exists.

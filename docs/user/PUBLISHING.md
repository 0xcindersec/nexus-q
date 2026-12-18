# Publishing

## Supported release scope

Rust is the sole actively maintained and routinely published ecosystem. Rust crates, CLI/server release archives and versioned C ABI runtime artifacts are prepared through the repository's GitHub Actions release workflows. Registry publication is always an explicit operation tied to an already-created, verified release tag.

Use `.github/workflows/publish-packages.yml` with its explicit confirmation input to publish the Rust crates to crates.io. The workflow verifies the annotated tag and GitHub release manifest before publishing. The `v4-release.yml` workflow handles release evidence and requires a separate explicit authorization to create a GitHub Release. Review each workflow's current inputs and safeguards before dispatching it.

## Historical bindings

Go, Java, Kotlin, PHP, Ruby, TypeScript/Node.js, .NET, Swift and Dart packages are in maintenance mode. Python is not: it was reactivated on 2026-12-18 as an active product in development, and its PyPI publication follows the ownership and gates in [NEXUS-Q for Python](../python/README.md) (trusted publishing and attestations are a later phase; nothing is published by the governance decision itself). Their existing registry versions remain available; they are not published as part of routine releases. A future one-off publication requires an explicit project decision and a dedicated review of that ecosystem's build, provenance, credentials and compatibility.

The former multi-registry `publicar.sh` release script has been retired. It required credentials and tooling for ecosystems that are no longer in the supported release scope. Do not use old copies of that script or manually repeat its multi-registry sequence.

## Security and provenance boundaries

- Never commit registry credentials, signing keys or release tokens.
- Do not publish from an unreviewed working tree or an unverified tag.
- A successful CI run is evidence only for the checks actually executed on that revision.
- Registry availability is not proof of build provenance, feature parity, independent audit, certification or production readiness.
- NuGet's historical OIDC workflow remains manual and is not part of routine releases.

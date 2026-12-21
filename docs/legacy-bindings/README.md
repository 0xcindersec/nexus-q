# Legacy language bindings

**Status: maintenance mode.** These packages are retained in the repository as historical work and may be reconsidered in a future project phase. They are not part of the actively maintained NEXUS-Q product surface.

Python is **not** in this inventory anymore: by explicit project decision on 2026-12-18 it was reactivated as an active product in development, with its own API contract, CI, security gates and release ownership. See [NEXUS-Q for Python](../python/README.md). That decision applies to Python only; every binding listed below remains in maintenance mode.

## Inventory

| Language / ecosystem | Repository location | Status |
|---|---|---|
| Go | `bindings/go` | Maintenance mode |
| Java | `bindings/java` | Maintenance mode |
| Kotlin | `bindings/kotlin` | Maintenance mode |
| PHP | `bindings/php` | Maintenance mode |
| Ruby | `bindings/ruby` | Maintenance mode |
| TypeScript / Node.js | `bindings/typescript` | Maintenance mode |
| C# / .NET | `bindings/dotnet` | Maintenance mode |
| Swift | `bindings/swift` | Maintenance mode |
| Dart | `bindings/dart` | Maintenance mode |

## What maintenance mode means

- Source code and existing documentation remain available.
- Existing packages are not removed or unpublished.
- No routine feature development, compatibility guarantee, security-fix cadence or registry publication is planned.
- These bindings may expose only a small subset of the Rust engine and must not be assumed to provide feature parity.
- They are not recommended for new production deployments.
- Future reactivation requires an explicit project decision, a maintained API contract, security review, CI coverage and release ownership.

## Supported integration path

Rust is the primary actively maintained development ecosystem, and Python is an active product in development under its [governance and API contract](../python/README.md) (the complete Python release has not shipped yet). Use the Rust crates, CLI or server for supported functionality today. The C ABI remains available as a low-level native interoperability boundary. See [the SDK guide](../user/SDK.md) and [installation instructions](../user/INSTALLATION.md).

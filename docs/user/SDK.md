# SDK and native interface guide

## Supported development surface

NEXUS-Q is Rust-first. Rust is the primary actively maintained development ecosystem and provides the cryptographic core, CLI, server and library APIs. Python was reactivated on 2026-12-18 as an active product in development under its [governance and API contract](../python/README.md); until its first complete release (targeted at 4.2.0) ships, the supported surface remains Rust. Use the Rust crates when integrating NEXUS-Q into Rust applications. Install the CLI and server as documented in [INSTALLATION.md](INSTALLATION.md).

The C ABI is retained as a low-level interoperability boundary for native applications and language runtimes. The C++ wrapper is a thin convenience layer over that ABI. These interfaces expose only the operations currently implemented by the C API; they do not imply that every Rust operation is available through FFI. See the C headers and crate documentation for the exact exported surface.

## Python — active product in development

Python (`crates/nexusq-py`, PyPI `nexusq`) left maintenance mode on 2026-12-18 and is being rebuilt as a complete product with capability and format parity with Rust, an opaque-handle secret boundary, its own CLI and an ASGI server extra. The currently published binding is still the historical limited surface. See [NEXUS-Q for Python](../python/README.md) for the contract, security limits and delivery gates.

## Historical language bindings — maintenance mode

The bindings under `bindings/` (Go, PHP, Ruby, TypeScript, Java, Kotlin, .NET, Swift and Dart) are retained in the repository for historical reference and possible future redevelopment. They are not part of the active development or routine release scope. Their APIs are limited wrappers over the Rust/C boundary and do not implement independent post-quantum cryptography. They may lag behind the Rust engine and are not recommended for new production deployments.

No routine feature development, compatibility guarantee, security-fix cadence or registry publication is planned for these bindings. Existing published packages remain available; this project is not removing or unpublishing them. Any future reactivation should begin with a fresh design, security review, supported API contract and dedicated CI/release plan.

See [Legacy bindings](../legacy-bindings/README.md) for the inventory and maintenance policy. For migration planning, do not assume SDK parity with Rust; see the [Migration Guide](MIGRATION.md). Contributors looking for each binding's README and smoke example can use the [language SDK examples map](../SDK_EXAMPLES.md).

## Native build

Build the C library from the workspace:

```bash
cargo build -p nexusq-c --locked --release
```

This produces the native library used by consumers of the C ABI. For Rust application development, depend directly on the appropriate NEXUS-Q crates rather than going through a language binding.

## Cryptographic provider reporting

The core API exposes `nexusq_core::backend_info()`. The CLI reports the same compile-time choice with `nexusq backend` and includes it in health/diagnostics JSON. The server exposes the provider in `/health` and `/v1/health`. The C ABI provides `nexusq_backend_name()` and `nexusq_backend_is_experimental()`. These report the provider compiled into the binary; they do not switch it at runtime. The native provider is the default since #245 (`native-backend` is a default feature of core, CLI, server, C ABI and the metacrate). Building with `--no-default-features` selects the RustCrypto fallback; the Python product (official wheels) and the WASM crate keep RustCrypto by default.

## Native C ABI runtime artifact targets

The SDK runtime workflow builds version-matched default-provider artifacts for `x86_64-unknown-linux-gnu`, `aarch64-unknown-linux-gnu`, `aarch64-apple-darwin`, and `x86_64-pc-windows-msvc`. Each archive contains `libnexusq`, `nexusq.h`, a target/provider manifest, and SHA-256 checksums. Linux x64 requires glibc 2.35+; Linux ARM64 requires glibc 2.39+; musl/Alpine is not supported. Other OS/architecture/ABI combinations are not declared as prebuilt-runtime targets. Ordinary SDK artifacts now contain the default native provider. The separate native-runtime CI artifacts exercise the portable-C configuration on additional targets.

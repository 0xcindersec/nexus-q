# nexusq-c

C ABI bindings for [NEXUS-Q](https://nexus-q.link), an open-source
post-quantum cryptographic engine written in Rust.

This crate exposes a C ABI interface over the NEXUS-Q core so native
applications can use ML-KEM key encapsulation and ML-DSA signatures
without a Rust toolchain at the call site. It is the native interop
surface of the project; the language SDKs built on top of it are in
Maintenance Mode (Python, which binds the core directly via PyO3, was
reactivated separately as an active product in development), and no
prebuilt SDK runtime binaries are distributed
with current releases.

## Usage

Build the crate with Cargo and link the produced library from your C or
C++ project:

```bash
cargo build -p nexusq-c --release
```

## Status

NEXUS-Q is under active development. It makes no production-readiness or
FIPS-validation claim, and an independent external audit is pending.
See the [main repository](https://github.com/lecodev-26/nexus-q) for
the ABI contract, documentation and limitations.

## License

MIT OR Apache-2.0.

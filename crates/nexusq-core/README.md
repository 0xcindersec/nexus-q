# nexusq-core

Core library of [NEXUS-Q](https://nexus-q.link), an open-source
post-quantum cryptographic engine written in Rust.

This crate provides the shared building blocks used by the rest of the
workspace: encrypted vault storage, key lifecycle management, envelope
encryption, a deny-by-default policy engine and an HMAC-authenticated
audit log. ML-KEM and ML-DSA primitives live in `nexusq-ml-kem` and
`nexusq-ml-dsa`; most users should depend on the `nexusq` metacrate or
install the `nexusq-cli` executable instead of using this crate directly.

## Usage

```toml
[dependencies]
nexusq-core = "4.2"
```

## Status

NEXUS-Q is under active development. It makes no production-readiness or
FIPS-validation claim, and an independent external audit is pending.
Review the threat model and limitations in the
[main repository](https://github.com/lecodev-26/nexus-q) before relying
on it.

## License

MIT OR Apache-2.0.

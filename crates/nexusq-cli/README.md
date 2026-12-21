# nexusq-cli

Command-line interface for [NEXUS-Q](https://nexus-q.link), an
open-source post-quantum cryptographic engine written in Rust. This
package provides the `nexusq` executable.

## Install

Once the package is published to crates.io:

```bash
cargo install nexusq-cli
```

Until then, build it from the
[main repository](https://github.com/lecodev-26/nexus-q) with
`cargo build -p nexusq-cli --release`.

## Highlights

- Key generation and management for ML-KEM and ML-DSA
- Encryption, decryption, signing and verification workflows
- `nexusq inventory`: classical-cryptography inventory and discovery for
  post-quantum migration planning (disk scan and observational TLS
  probing, with redaction and versioned JSON output)

Run `nexusq --help` for the full command list.

## Status

NEXUS-Q is under active development. It makes no production-readiness or
FIPS-validation claim, and an independent external audit is pending.
See the [main repository](https://github.com/lecodev-26/nexus-q) for
documentation and limitations.

## License

MIT OR Apache-2.0.

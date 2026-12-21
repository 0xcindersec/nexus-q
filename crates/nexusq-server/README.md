# nexusq-server

Network server for [NEXUS-Q](https://nexus-q.link), an open-source
post-quantum cryptographic engine written in Rust.

The server exposes NEXUS-Q operations over HTTP and supports native
hybrid TLS 1.3 (X25519MLKEM768, group 0x11ec) on an opt-in basis: TLS is
disabled by default and enabled by providing a certificate and key.
Interoperability of the hybrid key exchange has been verified against
external implementations, including packet-capture evidence in the main
repository.

## Configuration

Key environment variables: `NEXUSQ_VAULT_PATH`, `NEXUSQ_SERVER_TOKEN` or `NEXUSQ_SERVER_TOKEN_FILE`
(at least 32 bytes; set only one), `NEXUSQ_SERVER_ADDR` (default `127.0.0.1:8443`),
and `NEXUSQ_TLS_CERT_FILE` together with `NEXUSQ_TLS_KEY_FILE` to enable
TLS.

## Status

NEXUS-Q is under active development. It makes no production-readiness or
FIPS-validation claim, and an independent external audit is pending.
See the [main repository](https://github.com/lecodev-26/nexus-q) for
documentation and limitations.

## License

MIT OR Apache-2.0.

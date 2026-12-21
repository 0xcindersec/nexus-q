# nexusq-inventory

Classical-cryptography inventory and discovery for
[NEXUS-Q](https://nexus-q.link), built for post-quantum migration
planning.

It scans explicitly given paths for certificates, keys and related
material, and can probe TLS endpoints observationally, then reports
what classical cryptography is in use and where migration to
post-quantum algorithms is most urgent. Output is available in human
form and as versioned JSON (schema 1), with optional redaction.

## Privacy guarantees

Private keys are classified exclusively from outer-structure metadata:
the private component is never decoded or copied, decoding is bounded
and incremental, intermediates are zeroized, and `--no-keys` skips
private blocks before any decoding. TLS trust validation is reported
separately from observation.

## Usage

```toml
[dependencies]
nexusq-inventory = "4.2"
```

The same functionality is available from the CLI as
`nexusq inventory` (see `nexusq-cli`).

## Status

NEXUS-Q is under active development. It makes no production-readiness or
FIPS-validation claim, and an independent external audit is pending.
See the [main repository](https://github.com/lecodev-26/nexus-q) and
`docs/INVENTORY.md` for details and limitations.

## License

MIT OR Apache-2.0.

# CLI Guide

The `nexusq` CLI is a thin wrapper around `nexusq-core`. It contains no independent cryptography.

## Global options

- `--output human` — default human-readable output.
- `--output json` — machine-readable JSON.
- `--quiet` — suppress successful non-error output.

For checked examples and guidance on scripting with JSON output, see the [JSON output guide](CLI_JSON.md).

## Health and diagnostics

```bash
nexusq health
nexusq health --vault ./example.nqv
nexusq diagnostics
nexusq diagnostics --vault ./example.nqv
nexusq --output json health
nexusq --version
```

Health and diagnostics do not unlock a vault.

## Classical-cryptography inventory

```text
nexusq inventory [path...] [--tls <host[:port]>]... [--timeout-secs <1..=120>] [--no-keys] [--redact]
nexusq --output json inventory /etc/ssl --tls example.com
```

Paths and TLS endpoints are explicit; there is no default scan root or network
discovery. Exit code `0` means the inventory completed, not that no classical
cryptography was found. See [Inventory](../INVENTORY.md) and the
[Migration Guide](MIGRATION.md).

## Vault

```text
nexusq vault create <path> [--label <label>] [--password-file <path>]
nexusq vault status <path>
nexusq vault attach-audit <vault> <audit-dir> [--password-file <path>]
nexusq vault migrate <vault> --cipher <aes256gcm|chacha20poly1305> [--password-file <path>]
```

## Keys

```text
nexusq key generate <vault> --algorithm <algorithm> --purpose <purpose> [--activate] [--password-file <path>]
nexusq key list <vault> [--password-file <path>]
nexusq key info <vault> <key-id> [--password-file <path>]
```

Current CLI algorithms are `ed25519`, `mlkem512`, `mlkem768`, `mlkem1024`, `mldsa44`, `mldsa65`, `mldsa87`, `slhdsa-shake128f`, `aes256gcm`, and `chacha20poly1305` — exactly the core `Algorithm::all()` set.
Vault `mlkem512` is plain ML-KEM-512, while `mlkem768` and `mlkem1024` are
ML-KEM + X25519 hybrid key material. `vault migrate` changes only vault
storage encryption: it rewraps stored keys and re-encrypts the body without
changing the password, KDF parameters, key algorithms, or metadata.

Current purposes are `sign`, `encrypt`, `decrypt`, `key_agreement`, and `wrap`.
Not every algorithm/purpose pair is valid.

## Data

```text
nexusq data encrypt <vault> --key-id <key-id> [--metadata <text>] <input>
nexusq data decrypt <vault> <input.nqx> <output>
```

## Signatures

The CLI uses identities for signing. Identity signing is currently Ed25519;
new credentials use ML-DSA-65. See the [Migration Guide](MIGRATION.md).

```text
nexusq sign sign <vault> --identity <identity-id> <input>
nexusq sign verify <vault> --identity <identity-id> <input> <signature>
```

## Identities

```text
nexusq identity create <vault> [--label <label>]
nexusq identity list <vault>
```

## Credentials

```text
nexusq credential issue <vault> --issuer <id> --subject <id> --claims <json> <output>
nexusq credential verify <vault> <input>
nexusq credential revoke <vault> <input> [--password-file <path>]
```

## Audit

```text
nexusq audit verify <audit-dir> --vault <vault> [--password-file <path>]
nexusq audit show <audit-dir> [--last <n>]
```

## Password handling

Interactive password input is preferred. For automation, use `--password-file`. Do not pass passwords as command-line arguments.

The CLI does not intentionally print secret material.

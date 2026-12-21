# NEXUS-Q User Guide

NEXUS-Q is a Rust-based cryptographic security engine with a CLI, library API, authenticated HTTP server, and native bindings.

**Project status:** since #245 the native backend is the default provider in `nexusq-core`, the CLI, the server and the C ABI (`native-backend` default feature), with a `--no-default-features` RustCrypto fallback. Released v4.2.0 still defaults to RustCrypto. The repository and its engineering releases do not claim production readiness, independent audit, or FIPS validation. See the root README and [`docs/performance/NATIVE_BACKEND_FEATURE.md`](../performance/NATIVE_BACKEND_FEATURE.md) for the current boundary.

This guide describes the current implemented surface. Features described as CI-only, planned, hardware-dependent, or future are not presented as available local features.

## Start here

1. [Getting Started](GETTING_STARTED.md)
2. [Installation](INSTALLATION.md)
3. [CLI Guide](CLI.md)
4. [CLI JSON Output](CLI_JSON.md)
5. [Vault Guide](VAULT.md)
6. [Crypto Guide](CRYPTO.md)
7. [Migration Guide](MIGRATION.md)
8. [Identity Guide](IDENTITY.md)
9. [API Guide](API.md)
10. [SDK Guide](SDK.md)
11. [Hardware Guide](HARDWARE.md)
12. [Security Guide](SECURITY.md)
13. [Deployment Guide](DEPLOYMENT.md)
14. [Troubleshooting](TROUBLESHOOTING.md)

## Current support boundary

The supported product includes the Rust core, CLI, authenticated HTTP server and C ABI for native interoperability. Python was reactivated on 2026-12-18 as an active product in development under its [governance and API contract](../python/README.md); its complete release has not shipped yet. The other historical language bindings are retained in maintenance mode and are not recommended for new production deployments; see the [legacy bindings inventory](../legacy-bindings/README.md).

The default server bind is loopback. `nexusq-server` can terminate hybrid TLS 1.3 natively when `NEXUSQ_TLS_CERT_FILE` and `NEXUSQ_TLS_KEY_FILE` are configured; otherwise, remote exposure requires a trusted TLS termination boundary. Hybrid key establishment still uses a classical leaf certificate in the current server and proxy. See the [Migration Guide](MIGRATION.md).

## Security rule

Never put production passwords, bearer tokens, private keys, vault files, or generated logs into source control or documentation. Examples use placeholders only.


## Project maintenance scope

Rust is the primary actively maintained development ecosystem; Python is an active product in development (see [NEXUS-Q for Python](../python/README.md)). The other historical language bindings are retained in maintenance mode; see [Legacy language bindings](../legacy-bindings/README.md).

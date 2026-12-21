# Deployment Guide

Phase 19 defines the portable deployment boundary.

## Release build

```bash
cargo build --workspace --release
./deploy/package-release.sh
```

The package contains:

- `nexusq`;
- `nexusq-server`;
- non-secret configuration example;
- deployment/server documentation;
- SHA-256 manifests.

It does not contain production secrets, vaults, private keys, or logs.

## Configuration

Required:

```text
NEXUSQ_VAULT_PATH
NEXUSQ_SERVER_TOKEN
```

Optional:

```text
NEXUSQ_SERVER_ADDR=127.0.0.1:8443
NEXUSQ_SERVER_RATE_LIMIT=60
NEXUSQ_SERVER_MAX_BODY_BYTES=1048576
NEXUSQ_TLS_CERT_FILE=/etc/nexusq/cert.pem
NEXUSQ_TLS_KEY_FILE=/etc/nexusq/key.pem
NEXUSQ_TRUSTED_TLS_TERMINATION=0
NEXUSQ_TRUSTED_PROXY_IPS=
RUST_LOG=nexusq_server=info
```

`NEXUSQ_TLS_CERT_FILE` and `NEXUSQ_TLS_KEY_FILE` must be set together to enable
native hybrid TLS 1.3. TLS is off by default. The server rejects non-loopback
binds unless native TLS is configured or trusted TLS termination is explicitly
enabled with its required trusted-proxy configuration. Native TLS prefers
`X25519MLKEM768`, retains classical TLS 1.3 fallback, and currently requires a
classical leaf certificate. See the [Migration Guide](MIGRATION.md) for
cutover, verification, hardening, and rollback.

## Operational endpoints

- `/health` and `/v1/health`: liveness.
- `/readyz` and `/v1/ready`: readiness.
- `/metrics`: Prometheus-compatible aggregate metrics.
- `X-Request-Id`: request correlation header.

## Shutdown

Unix deployments handle SIGTERM and SIGINT through the graceful shutdown path. Supervisors should allow the process to terminate gracefully.

## Backup and recovery

Protect the vault, audit data, configuration secrets, and backups according to the same sensitivity boundary. Recovery procedures must restore data and permissions before exposing the service.

For the complete operational procedure see [Deployment](../DEPLOYMENT.md).

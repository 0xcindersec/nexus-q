# NEXUS-Q Java SDK


> **Maintenance mode — historical binding.** This package is retained for reference and possible future redevelopment. It is not part of the actively maintained NEXUS-Q product surface, may expose only a limited subset of the Rust engine, and is not recommended for new production deployments. No routine feature work, compatibility guarantee or registry release is planned. Existing published packages remain available. The supported implementation is Rust; use the C ABI for native interoperability.

Java bindings for NEXUS-Q. A thin wrapper over the
[C SDK](../../crates/nexusq-c) using [JNA](https://github.com/java-native-access/jna).
It does not reimplement anything: every call goes through `libnexusq`.

## Requirements

- Java 11 or newer.
- Maven 3.6 or newer (to build).
- Published releases download the version-matched native runtime on supported
  targets (Linux x64/ARM64 glibc, macOS ARM64, Windows x64) and verify its
  SHA-256 checksum before loading it. Consumers do not need Rust installed.
- The runtime is cached under `~/.cache/nexusq/<version>/<runtime-asset>`.
- `NEXUSQ_LIBRARY` remains an advanced override for a custom/local library.

## Usage

```java
import io.github.lecodev26.nexusq.Nexusq;

System.out.println("nexusq version: " + Nexusq.version());

Nexusq.Vault vault = Nexusq.Vault.create("my.nqv", "password", "my-label");
System.out.println("vault created at " + vault.path);
System.out.println("format version: " + vault.formatVersion);
```

Run normally after installing the published Java SDK:

```bash
java -cp ... your.Main
```

For a source checkout or custom build, set `NEXUSQ_LIBRARY` to the library path.

## What is available

- `Nexusq.version()` — returns the library version.
- `Nexusq.lastError()` — returns the last C SDK error message.
- `Nexusq.Vault`:
  - `Vault.create(path, password, label)` — creates a new vault (`label` may be null).
  - `vault.path` — returns the vault file path.
  - `vault.formatVersion` — returns the format version.
- `NexusqException` — the runtime exception raised on failures.

More operations land as the C SDK grows.

## Testing

Build and run the smoke test from the repository root:

```bash
mvn -f bindings/java -q package
NEXUSQ_LIBRARY=target/debug/libnexusq.so \
  java -cp bindings/java/target/classes:$(mvn -f bindings/java dependency:build-classpath -Dmdep.outputFile=/dev/stdout -q) \
  io.github.lecodev26.nexusq.examples.Smoke
```

The JUnit suite (`mvn -f bindings/java test`) covers the same contract:
version, vault round trip (with and without label) and error propagation.

The Java binding is intentionally a thin wrapper over the C SDK, matching
the Go SDK architecture. No cryptography or business logic is duplicated
in Java.

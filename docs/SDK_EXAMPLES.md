# Language SDK examples map

This page is a contributor-facing map of the language SDKs and bindings in
this repository: where each one lives, whether it has a runnable smoke
example, and what support boundary applies to it.

It does not change any SDK behavior. For the authoritative support position,
read the [SDK guide](user/SDK.md), the
[installation guide](user/INSTALLATION.md) and the
[legacy bindings inventory](legacy-bindings/README.md). In short: Rust is
the primary actively maintained ecosystem, Python is an active product in
development, the C ABI is the low-level native interoperability boundary,
and the historical bindings under `bindings/` are in maintenance mode. No
binding should be assumed to expose the full Rust API or to have identical
platform support.

## Supported and active surfaces

| Surface | Documentation | Example / smoke entry point | Status |
|---|---|---|---|
| Rust | [README](../README.md), [SDK guide](user/SDK.md) | Rust crates in `crates/`; see each crate README | Primary actively maintained ecosystem |
| Python | [NEXUS-Q for Python](python/README.md), [`crates/nexusq-py`](../crates/nexusq-py/README.md) | No standalone smoke example yet; see the Python contract for the current surface | Active product in development; the published binding is still the historical limited surface |
| C ABI | [`crates/nexusq-c`](../crates/nexusq-c/README.md), [C SDK guide](C_SDK.md) | [`examples/c/smoke.c`](../examples/c/smoke.c) | Low-level native interoperability boundary |
| C++ | [`crates/nexusq-cpp`](../crates/nexusq-cpp/README.md) | [`crates/nexusq-cpp/examples/smoke.cpp`](../crates/nexusq-cpp/examples/smoke.cpp) | Thin header-only wrapper over the C ABI |

## Historical bindings — maintenance mode

These bindings are retained for historical reference and possible future
redevelopment. They are not part of the active development or routine
release scope, may lag behind the Rust engine, and are not recommended for
new production deployments. Each README documents its own requirements,
runtime download behavior and testing commands; the smoke entry points below
are the ones those READMEs describe.

| Binding | README | Smoke / example entry point |
|---|---|---|
| Go | [`bindings/go`](../bindings/go/README.md) | [`bindings/go/examples/smoke/main.go`](../bindings/go/examples/smoke/main.go) |
| Java | [`bindings/java`](../bindings/java/README.md) | [`Smoke.java`](../bindings/java/src/main/java/io/github/lecodev26/nexusq/examples/Smoke.java) |
| Kotlin | [`bindings/kotlin`](../bindings/kotlin/README.md) | [`bindings/kotlin/examples/smoke/Smoke.kt`](../bindings/kotlin/examples/smoke/Smoke.kt) |
| PHP | [`bindings/php`](../bindings/php/README.md) | [`bindings/php/smoke.php`](../bindings/php/smoke.php) |
| Ruby | [`bindings/ruby`](../bindings/ruby/README.md) | [`bindings/ruby/examples/smoke/smoke.rb`](../bindings/ruby/examples/smoke/smoke.rb) |
| TypeScript / Node.js | [`bindings/typescript`](../bindings/typescript/README.md) | [`bindings/typescript/src/smoke.ts`](../bindings/typescript/src/smoke.ts) |
| C# / .NET | [`bindings/dotnet`](../bindings/dotnet/README.md) | [`bindings/dotnet/examples/smoke`](../bindings/dotnet/examples/smoke/Program.cs) |
| Swift | [`bindings/swift`](../bindings/swift/README.md) | [`bindings/swift/Sources/Smoke/main.swift`](../bindings/swift/Sources/Smoke/main.swift) |
| Dart | [`bindings/dart`](../bindings/dart/README.md) | [`bindings/dart/example/smoke.dart`](../bindings/dart/example/smoke.dart) |

Most of these smoke examples need a compatible `libnexusq` runtime, either
downloaded and verified by the binding on first use or supplied through the
`NEXUSQ_LIBRARY` override documented in each README. Platform support
differs per binding; check the README for the exact prebuilt targets before
assuming an example runs on your machine.

## Contributing to an SDK

1. Start with [CONTRIBUTING.md](../CONTRIBUTING.md) and the
   [SDK guide](user/SDK.md) to see which surfaces are actively maintained.
2. For Rust, Python, the C ABI or the C++ wrapper, pick a focused issue or
   open a Discussion for anything that changes the public API surface.
3. For a maintenance-mode binding, keep changes small and honest: fixing
   documentation, correcting a smoke example or reporting a broken link is
   welcome, but new feature work or a reactivation needs an explicit project
   decision first, with a maintained API contract, security review, CI
   coverage and release ownership (see the
   [legacy bindings inventory](legacy-bindings/README.md)).
4. Do not add example commands you have not verified against the binding
   README, and do not imply feature parity with Rust where it does not
   exist.

# NEXUS-Q WASM browser tests

Real-browser integration tests for the Sealed v1 bindings exported by
`crates/nexusq-wasm` (suite `0x0001`, issue #290), run with
`wasm-bindgen-test` in headless Chrome (and Firefox when available in CI).

This crate is detached from the root workspace so browser tests do not
become binary inputs of the committed Playground package and do not change
its provenance digest. It pins `wasm-bindgen`/`wasm-bindgen-test` to the
versions matching the shipped package (`0.2.129` / `0.3.79`).

Coverage: key generation and public-key export, seal/open between
independent instances, binary and Unicode-context round trips, invalid
contexts (including NUL and BOM, rejected by the frozen #290 context
rules) and size limits, and rejection of tampered, truncated,
unknown-suite, unknown-version, and bad-magic artifacts with stable error
codes and generic opening failures.

The MIME/CSP smoke test (`scripts/wasm-http-smoke.py`) serves the package
from a local HTTP server in CI and checks the CSP declared in
`vercel.json`. It does not verify the real Vercel deployment behaviour.

Sealed v1 does not authenticate the sender. The recipient private key,
X-Wing shared secret, and derived AEAD key never cross into JavaScript.

Run in CI through the Playground WASM workflow. Locally (outside the
project's Actions-only validation rule for PRs):

```sh
wasm-pack test --headless --chrome tests/wasm-browser
```

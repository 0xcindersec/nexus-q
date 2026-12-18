# #87-Python — FFI boundary checklist

Initial checklist for the Python-specific scope of issue #87 (FFI/SDK
secret ownership). This checklist covers **only** the Python boundary
(`nexusq._native`). Completing it does **not** close issue #87
globally and says nothing about the other bindings, which remain in
maintenance mode.

Contract reference: [NEXUS-Q for Python — governance and API
contract](README.md).

## Boundary rules

- [ ] Single private boundary: every native call goes through
  `nexusq._native`; the public API exposes no PyO3 types.
- [ ] No private key, seed, KEK, wrapped key material or raw shared
  secret crosses into Python — secret equals opaque Rust-owned handle,
  or it does not cross.
- [ ] KEM shared secrets are handle-only in v1: no `to_bytes()` or
  equivalent raw export; derivation and AEAD happen in Rust.
- [ ] Plaintext crosses only as a legitimate decrypt/open result, with
  the CPython zeroization caveat documented at the call site.
- [ ] Passwords: single copy into zeroizable Rust memory, best-effort
  wipe of mutable buffers, never via argv, never logged.
- [ ] Secret-bearing objects: redacted `repr`, no pickle/copy/deepcopy,
  no writable `__dict__`, idempotent `close()`/`lock()`, typed error
  on use after close; locking a vault invalidates derived handles.
- [ ] Errors crossing the boundary are sanitized: stable codes and
  messages, no secret material, no internal detail in server errors.
- [ ] `Debug`/`repr`/logs/exceptions/tracebacks contain no secret
  canary, hex or base64 of secret material (issues #302, #83 scope).

## Per-PR requirements

Every pull request that adds or changes FFI surface must, in the same
PR:

- [ ] Add/update a row in the boundary inventory below for every value
  that crosses: name, direction, classification
  (public / secret-handle / plaintext-product), Python type, lifetime
  and owner, and the associated test.
- [ ] Add non-exposure tests (canary search over `repr`, exceptions
  and logs; no-pickle/copy; use-after-close) for new secret-bearing
  objects.
- [ ] Add Rust↔Python interoperability tests for the area touched.
- [ ] Confirm no new claim contradicts the approved-claims list in the
  [API contract](README.md#security-limits-and-approved-claims).

## Boundary inventory

Initial state (Phase 0.1, governance only — no new surface). Rows for
the historical binding are recorded so Phase 1/2 work starts from an
explicit inventory; they are revalidated when the surface is rebuilt.

| Value | Direction | Classification | Python type | Lifetime / owner | Test |
|---|---|---|---|---|---|
| `__version__`, `version()` | Rust → Python | public | `str` | immutable | pending Phase 2 |
| `backend_info()` fields | Rust → Python | public | `dict` | per call | pending Phase 2 |
| `Vault.create(path, password, label)` password | Python → Rust | secret (input) | `str` today; `str \| bytes \| bytearray` per contract | single copy, call duration | pending Phase 1/4 |
| `Vault.path`, `Vault.format_version` | Rust → Python | public | `str`, `int` | object lifetime | pending Phase 4 |

## Phase gates

- [ ] Phase 1.1 (#302): redacted `Debug` for secret-bearing Rust types
  in the exposed scope; canary tests green in GitHub Actions.
- [ ] Phase 1.2 (#83): zeroization/lifecycle for the exposed scope;
  destroy wipes prior material; claims reviewed.
- [ ] Phase 1.3: this inventory completed for the initial `_native`
  surface and signed off in the PR.
- [ ] No PR exposing unlock, keys or decrypt to Python merges before
  the Phase 1 gate is met.

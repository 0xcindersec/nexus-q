# NEXUS-Q WebAssembly package

`nexusq-wasm` is an experimental browser bridge over the existing
`nexusq-core` ML-DSA-65, pure ML-KEM-768, and Sealed v1 APIs. The committed
web package lives in `site/playground/pkg/` and powers the Playground. The
independent npm distribution [`@nexusq/wasm@0.1.0`](https://www.npmjs.com/package/@nexusq/wasm)
is published publicly on npm; the workspace `nexusq-wasm` crate itself is
not published to crates.io. Neither must be presented as an independently
audited or production-ready cryptographic product.

## Status and distribution

There are two distinct artifacts; do not mix their version lines:

- **Workspace / Playground artifact:** the `nexusq-wasm` crate and the
  committed `site/playground/pkg/` web package follow the workspace version
  (`4.2.0` at the time of writing); the generated `package.json` is compared
  byte-for-byte in CI. This artifact is not published to crates.io.
- **npm distribution:** [`@nexusq/wasm@0.1.0`](https://www.npmjs.com/package/@nexusq/wasm)
  is a separate, independent npm package with its own SemVer line. It does
  not inherit the workspace `4.2.0` version or any earlier SDK packaging.
  Install it with:

  ```bash
  npm install @nexusq/wasm
  ```

  `scripts/npm-wasm-package.py` stages it from the committed package above
  with its own `package.json`/`exports`, README, full MIT and Apache-2.0
  licenses, `build-info.json`, `artifact-manifest.json` and `SHA256SUMS`.
  In that manifest, `packaging_commit` is the workflow commit that assembled
  the npm staging package (on pull-request runs, GitHub's temporary merge
  ref), whereas `binary_source_commit` — from `producer.source_commit` in
  `build-info.json` — is the commit that produced the WASM binaries; CI
  verifies both against their respective sources, verifies the staging and
  runs `npm pack --dry-run`.

- The committed package is the `--target web` build. CI also smoke-tests a
  `--target bundler` build, but only the web package is committed. The npm
  package targets browsers and web bundlers; Node.js is not declared as a
  compatible runtime.
- The Playground WASM workflow also produces a downloadable GitHub Actions
  artifact bundle (see below); that bundle is not a GitHub Release asset and
  is identified by commit, not by version alone. Do not hot-link the
  Playground files as a stable CDN API; use the npm package or a verified
  artifact bundle.

## Build from source

The reproducible package build pins Rust `1.88.0`, `wasm-pack` `0.13.1`,
`wasm-bindgen` `0.2.129` (from `Cargo.lock`), and Binaryen `wasm-opt`
version `124`. Release packaging runs Binaryen with `-Os` plus the feature
flags declared in `crates/nexusq-wasm/Cargo.toml`
(`--enable-bulk-memory`, `--enable-nontrapping-float-to-int`, and
`--enable-mutable-globals`) so the optimizer accepts the features emitted
for `wasm32-unknown-unknown`. This is a packaging optimization only: it does
not change the JavaScript API, Sealed v1 format, suite `0x0001`, limits, or
cryptographic guarantees.

```sh
rustup target add wasm32-unknown-unknown
cargo install wasm-pack --version '=0.13.1' --locked
# Install Binaryen version_124 and put its bin/ directory on PATH.
./scripts/build-playground-wasm.sh
```

For a bundler-oriented package, build the same crate with
`wasm-pack build crates/nexusq-wasm --target bundler --release` using the
same pinned tools. The bundler output is currently a CI smoke test, not a
second committed distribution.

## Web integration

Serve the `.wasm` file as `application/wasm`, over HTTPS (or `localhost`
for development), and allow WebAssembly compilation in your Content
Security Policy. The Playground declares `'wasm-unsafe-eval'` in
`vercel.json`; your deployment must make the equivalent decision in its own
headers. The CI MIME/CSP smoke test serves the package from a local HTTP
server and checks the declared configuration; it does not verify the real
Vercel deployment behaviour.

```js
import init, {
  WasmSealedRecipientKeyPair,
  sealed_seal,
  sealed_suite_id,
} from "@nexusq/wasm"; // Playground source uses "./pkg/nexusq_wasm.js" instead

await init();

const recipient = WasmSealedRecipientKeyPair.generate();
const publicKey = recipient.public_key(); // 1216 bytes, safe to publish
const context = "example-app:document:v1";
const artifact = sealed_seal(
  publicKey,
  context,
  new TextEncoder().encode("hello"),
);
const plaintext = recipient.open(context, artifact);
console.log(sealed_suite_id(), new TextDecoder().decode(plaintext));
recipient.free();
```

Call `free()` on key-pair objects when they are no longer needed. There is
no private-key import/export or persistence API: reloading the page loses
ephemeral recipient keys, so artifacts sealed to them can no longer be
opened unless the application has a separately reviewed key-lifecycle
design. Do not invent one by storing JavaScript copies of secrets; the
Sealed v1 private key is deliberately not exposed.

## Sealed v1 contract

Sealed v1 is suite `0x0001`: X-Wing (ML-KEM-768 || X25519) +
HKDF-SHA256 + AES-256-GCM, as frozen in issue #290. The recipient private
key, X-Wing shared secret, and derived AEAD key never cross into
JavaScript; only the 1216-byte public key, sealed artifact, and opened
plaintext do.

- `context` is mandatory public UTF-8 of 1..=1024 bytes, must match
  byte-for-byte when opening, and must not contain NUL or U+FEFF (BOM).
  Treat it as a domain-separation label, not as secret data.
- Plaintext is at most 16 MiB.
- Unknown suites fail closed with no fallback or downgrade.
- Errors are stable codes (`invalid_context`,
  `invalid_recipient_public_key`, `unsupported_suite`, `invalid_artifact`,
  `open_failed`, and the other core codes). Opening failures after
  structural and suite validation are intentionally generic
  (`open_failed`) and do not distinguish tampering, truncation of the
  authenticated tail, wrong context, or wrong recipient.
- **Sealed v1 does not authenticate the sender.** Anyone who knows the
  recipient public key can create a valid artifact. Authenticate the sender
  separately if your application needs that property, and pin signer keys
  out of band.

## Other bindings and their limits

- `WasmMlDsa65KeyPair` / `ml_dsa_65_verify` expose ML-DSA-65 signing and
  verification. The private signing key remains in Rust/WASM and has no
  export method.
- `WasmMlKem768KeyPair` / `ml_kem_768_encapsulate` expose pure ML-KEM-768
  for educational interoperability demonstrations. Unlike Sealed v1, this
  demonstration API returns the shared secret to JavaScript. Do not log,
  persist, or build production encryption directly on that exposed secret;
  prefer Sealed v1 for recipient encryption.
- Browser randomness comes from `getrandom`'s `wasm_js` backend delegating
  to Web Crypto. There is no `Math.random()` fallback.

## Security limitations

- Same-origin JavaScript, XSS, or a malicious browser extension can call
  live key objects as a sign/open oracle and read plaintexts and public
  outputs. WASM is not a hardware key store and does not provide
  `extractable: false` isolation from the host page.
- Zeroization in WASM/JavaScript is best-effort. Linear memory, generated
  glue copies, `Uint8Array` copies, and garbage collection can retain data
  beyond the lifetime of a Rust value.
- The package has real-browser tests for Sealed v1 in headless Chrome (and
  Firefox when available in CI), plus bundler and MIME/CSP smoke tests.
  That is functional evidence, not an independent security audit, FIPS
  validation, or a cross-browser support guarantee.
- Do not use this experimental package to protect production secrets until
  key lifecycle, deployment, and review requirements for your application
  have been explicitly addressed.

## Package provenance and freshness

`site/playground/pkg/build-info.json` records, under `producer`, the commit
and workflow run that produced the committed package. Its
`binary_input_digest_sha256` covers only `Cargo.toml`, `Cargo.lock`, and the
`nexusq-core`, `nexusq-ml-dsa`, `nexusq-ml-kem`, and `nexusq-wasm` crates:
the inputs that determine the generated package and that existed at the
producer commit. The provenance script, workflow, and manifest itself are
listed separately as verification files and excluded from that digest, so
later verification metadata is not attributed to the producer run.

The manifest also records the pinned Rust, wasm-pack, wasm-bindgen, and
Binaryen wasm-opt versions and flags, the effective build command (with
`<output-dir>` for the temporary A/B directories), and the SHA-256 and size
of every package file. CI explicitly checks the Rust, wasm-pack, and
wasm-opt versions, the `wasm-bindgen` version in `Cargo.lock`, and the
version reported by every `wasm-bindgen` CLI binary that wasm-pack actually
used from its cache. The Binaryen archive downloaded in CI is verified
against a pinned SHA-256 before use.

`package.json` is generated by wasm-pack and compared byte-for-byte. Its
`homepage` and `keywords` fields come from crate metadata already present at
the producer commit; removing only those generated fields from the committed
copy would make it differ from a rebuild, so they are retained rather than
hidden by normalization.

The Playground WASM workflow rebuilds the package twice in GitHub Actions,
requires byte-identical outputs, and fails if the rebuilt package, the
committed package, the manifest, the input digest, or the package version do
not match. Regenerate the package and manifest together whenever a relevant
input changes; do not edit the committed package by hand.

## Downloadable artifact bundle and verification

The Playground WASM workflow assembles the rebuilt, freshness-checked web
package into a deterministic archive and uploads it as a GitHub Actions
artifact named `nexusq-wasm-4.2.0-<full-source-commit>`. The bundle contains:

- `nexusq-wasm-4.2.0-<first-12-commit-characters>.tar.gz`;
- `artifact-manifest.json`, recording the version, exact source commit and
  ref, workflow run, archive identity, every bundled file's SHA-256 and size,
  the `build-info.json` producer, binary-input and `Cargo.lock` digests, and
  the pinned tools and build flags; and
- `SHA256SUMS`, covering the archive and the manifest beside it.

Inside the archive are the five generated package files, `build-info.json`,
the same `artifact-manifest.json`, and an internal `SHA256SUMS` covering every
bundled file except itself. Version `4.2.0` alone does not identify a bundle:
artifacts from different commits can carry the same version. Identify and
verify the exact commit, archive hash, manifest, and attestation, and never
present a bundle from one commit as the artifact of another.

To obtain the final bundle for integrated code, open the Playground WASM
workflow run for the desired `main` commit (or dispatch that workflow on
`main`) and download its `nexusq-wasm-4.2.0-<full-source-commit>` artifact.
Pull-request runs produce validation bundles for their checked-out merge
commit; they are not `main` artifacts. Actions artifacts expire after the
workflow's 90-day retention period. This bundle process itself creates no tag, GitHub
Release, npm package, or crates.io publication; the npm distribution above
is published separately as `@nexusq/wasm`.

After downloading and unzipping the Actions artifact, verify the external
checksums and GitHub build-provenance attestations before extracting:

```sh
sha256sum --check --strict SHA256SUMS
for file in nexusq-wasm-4.2.0-*.tar.gz artifact-manifest.json SHA256SUMS; do
  gh attestation verify "$file" \
    --repo lecodev-26/nexus-q \
    --signer-workflow lecodev-26/nexus-q/.github/workflows/playground-wasm.yml \
    --source-ref refs/heads/main
done
```

Use `--source-ref refs/heads/main` only for a bundle produced from `main`;
for a manually dispatched branch, use that exact branch ref. Then extract the
archive and verify its internal checksums:

```sh
tar --extract --gzip --file nexusq-wasm-4.2.0-<first-12-commit-characters>.tar.gz
cd nexusq-wasm-4.2.0-<first-12-commit-characters>
sha256sum --check --strict SHA256SUMS
```

CI assembles the bundle only after the reproducible A/B build, committed
package freshness/provenance check, native tests, browser tests, bundler
smoke test, and MIME/CSP smoke test pass. It then verifies the manifest,
external and internal checksum coverage, archive members, package hashes
against `build-info.json`, and provenance fields; rejects a deliberately
tampered copy; creates GitHub attestations for the archive, manifest, and
external `SHA256SUMS`; and verifies those attestations with the signer
workflow and source ref. Fork pull requests still run the integrity checks,
but attestation creation and verification are skipped because the fork token
cannot attest for this repository.

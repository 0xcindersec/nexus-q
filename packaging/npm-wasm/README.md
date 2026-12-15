# @nexusq/wasm

Experimental WebAssembly bridge for the [NEXUS-Q](https://nexus-q.link)
post-quantum cryptographic core, for browsers and web bundlers.

This is a new, independent npm distribution with its own SemVer line
(starting at `0.1.0`). It is not one of the earlier NEXUS-Q language SDKs,
does not inherit their configuration, and must not be presented as an
independently audited or production-ready cryptographic product.

## Install

```sh
npm install @nexusq/wasm
```

## Usage: Sealed v1

Sealed v1 encrypts to a recipient public key using hybrid
ML-KEM-768 + X25519 (X-Wing), HKDF-SHA256 and AES-256-GCM. The private key,
shared secret and AEAD key never leave Rust/WASM. **Sealed v1 does not
authenticate the sender**: anyone who knows the public key can seal a
message. Authenticate senders separately if your application needs it.

```js
import init, {
  WasmSealedRecipientKeyPair,
  sealed_seal,
  sealed_suite_id,
} from "@nexusq/wasm";

await init();

const recipient = WasmSealedRecipientKeyPair.generate();
const publicKey = recipient.public_key(); // 1216 bytes, safe to publish
const context = "example-app:document:v1"; // mandatory, 1-1024 UTF-8 bytes
const artifact = sealed_seal(
  publicKey,
  context,
  new TextEncoder().encode("hello"),
);
const plaintext = recipient.open(context, artifact);
console.log(sealed_suite_id()); // 1
```

The context is bound into the artifact: opening with a different context
fails. Plaintext is limited to 16 MiB. Opening failures are generic
(`open_failed`) by design; unknown suites fail closed
(`unsupported_suite`).

The package also exposes ML-DSA-65 signing/verification and a pure
ML-KEM-768 encapsulation demo. The ML-KEM demo returns the shared secret to
JavaScript and is educational only; prefer Sealed v1 for encrypting data.

## Compatibility and limits

- Target is the **web**: browsers and bundlers (for example Vite) that can
  serve/import the `.wasm` file. Node.js is not a declared supported
  runtime; `initSync` with manually supplied bytes may work but is not
  promised.
- Serve the `.wasm` file as `application/wasm`, over HTTPS (or `localhost`
  for development), and allow WebAssembly compilation in your Content
  Security Policy (for example `'wasm-unsafe-eval'` in `script-src`).
- Keys are ephemeral: there is no key import/export or persistence API yet,
  so a page reload generates new keys.
- WASM does not protect against XSS or malicious same-origin code: script
  running in the page can use live keys as an oracle. Zeroization is
  best-effort.
- No sender authentication, no independent audit, no FIPS validation claim.

## Provenance

Every tarball carries `build-info.json`, `artifact-manifest.json` and
`SHA256SUMS`. Two different commits are recorded and must not be confused:
`packaging_commit` in `artifact-manifest.json` is the workflow commit that
assembled the npm package (on pull-request runs this is GitHub's temporary
merge ref), while `binary_source_commit` in the same manifest — copied from
`producer.source_commit` in `build-info.json` — is the commit that actually
produced the WASM binaries. The manifest also records the producer workflow
run, binary-input digest, tool versions and per-file SHA-256 hashes. The
corresponding GitHub Actions artifact bundle is attested with GitHub
build-provenance attestations; verify a downloaded bundle file with:

```sh
gh attestation verify <file> --repo lecodev-26/nexus-q
sha256sum --check SHA256SUMS
```

## License

MIT OR Apache-2.0. Full texts are included as `LICENSE-MIT` and
`LICENSE-APACHE`.

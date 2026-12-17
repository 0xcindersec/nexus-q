# NEXUS-Q — Cryptography

> **Status:** Living reference document
> **Audience:** Contributors, cryptographers, security reviewers
> **Scope:** Algorithms, parameters, and cryptographic rules

---

## 1. Purpose

This document specifies **which cryptographic algorithms NEXUS-Q uses, with
which parameters, and under which rules**. It is the authoritative reference
for anyone implementing or reviewing NEXUS-Q's crypto.

The document records both the cryptographic policy and the current implementation
status. Planned algorithms must not be described as available until they are
implemented, tested and added to `vault::Algorithm`.

---


## 2. The golden rule

> **We do not invent production cryptography.**

Concretely, this means:

1. Every production primitive is a standardized, peer-reviewed algorithm (NIST, IETF, ISO, or equivalent).
2. Production cryptographic implementations are provided by maintained cryptographic libraries. NEXUS-Q does not replace its default AES, SHA-3, ML-KEM, or ML-DSA implementations with project-written code. This project does not claim that every dependency has undergone an independent audit.
3. NEXUS-Q contains a separate `nexusq-kernels` crate with project-written, experimental reference kernels, including Keccak-f[1600], SHAKE128/SHAKE256, and ML-KEM/ML-DSA NTT operations. These are correctness-oriented experimental implementations, not constant-time production cryptography.
4. The `nexusq-kernels` feature only enables the kernel dependency. Kernel call sites are enabled separately through `experimental-kernels`. The default build does not select these experimental kernels for cryptographic operations.
5. We do not silently modify cryptographic algorithm semantics, key schedules, or padding schemes. Local changes to upstream cryptographic crates must be documented, reviewed, and tested.
6. We do not compose primitives ad hoc when a standard composition exists. Where a project-specific envelope construction is used, it is documented as such; the current envelope is HPKE-like and is not claimed to be HPKE (RFC 9180).
7. If we need a primitive that has no acceptable maintained implementation, we do not silently replace it with a custom construction.

Any deviation from this rule requires an ADR (Architecture Decision Record) in the repository and explicit approval in review. The experimental kernels are documented in ADR 0006.

---

## 3. Primitive families

NEXUS-Q uses exactly **six families** of primitives. Nothing else is
allowed in the core.

| Family         | Purpose                                     | Algorithms (see §4) |
|----------------|---------------------------------------------|---------------------|
| Randomness     | Entropy for keys, nonces, salts            | OS RNG, TRNG        |
| Hashing        | Digests, commitments, key derivation input | SHA-2, SHA-3 (implemented); BLAKE2 (not currently exposed) |
| KDF            | Deriving keys from passwords / key material | Argon2id, HKDF     |
| AEAD           | Symmetric authenticated encryption          | AES-256-GCM, ChaCha20-Poly1305 |
| KEM            | Post-quantum key encapsulation              | ML-KEM (Kyber)      |
| Signatures     | Digital signatures                          | Ed25519, ML-DSA-65, SLH-DSA-SHAKE-128f (implemented) |

Anything outside these families (e.g., raw RSA, ECDSA on arbitrary curves,
custom MACs) is forbidden.

---

## 4. Algorithms and parameters

### 4.1 Randomness

**Sources, in order of preference:**

1. **Hardware TRNG**, when accessible. On Linux and Android this is
   typically `/dev/hwrng`, but NEXUS-Q does not assume any particular
   device path: the `TrngSource` trait is the only contract, and a
   platform-specific backend decides how to open it.
2. **OS CSPRNG**, always. On Linux and Android this is
   `getrandom(2)`, which blocks until the kernel pool is initialized;
   `/dev/urandom` is the legacy fallback. On macOS this is
   `SecRandomCopyBytes`; on Windows, `BCryptGenRandom`.

**Mixing.** When a TRNG is available, NEXUS-Q does not use it alone.
The TRNG bytes and the OS bytes are concatenated and run through
HKDF-SHA256 with `info = "nexusq-mixed-rng-v1"`:

    output = HKDF-SHA256(ikm = trng_bytes || os_bytes,
                         salt = none,
                         info = "nexusq-mixed-rng-v1",
                         L = requested_length)

Mixing makes both sources single points of failure only in
combination: a faulty TRNG does not compromise the output because the
OS CSPRNG still contributes; a compromised OS does not compromise the
output because the TRNG still contributes. Both must fail
simultaneously for the output to be weak.

**Health checks.** Every TRNG sample is validated before use:

- Length is exactly the expected sample length.
- Not all bytes identical.
- At least 16 distinct byte values.
- Not identical to the previous sample.

A failing sample marks the TRNG as unusable; subsequent draws skip it
until the failure flag is reset. These checks are **not** NIST SP
800-90B compliant. Deployments that need regulatory-grade assurance
must run the full AIS 31 / SP 800-90B suite against the actual
hardware.

**Fallback policy.** When the TRNG is absent, unavailable, or fails a
health check, the mixed source silently falls back to the OS CSPRNG
alone. The fallback is always to a source of equal or greater strength
than the one that failed; NEXUS-Q never falls back to a weaker source.
If the OS CSPRNG itself fails, the operation fails closed: no key is
generated, no nonce is produced.

**Platforms without TRNG access.** Termux and any unprivileged Linux
process cannot read `/dev/hwrng` directly. On these platforms
`SoftwareTrng::try_open()` returns `None` and the mixed source reduces
to OS-only. This is not a degradation: the OS CSPRNG already mixes
hardware entropy from many sources, including the TRNG, inside the
kernel.

**Requirements:**

- Minimum 256 bits of entropy per key generation.
- Nonces: 96 bits (12 bytes) for AES-GCM and ChaCha20-Poly1305.
- Salts: 128 bits (16 bytes) minimum, 256 bits preferred.

**Forbidden:** `rand::thread_rng()` without explicit CSPRNG backing,
time as a seed, process ID as entropy, user input as entropy, using a
TRNG without mixing, falling back to a weaker source on failure.

### 4.2 Hashing

**Primary:** SHA-256 (FIPS 180-4)

- Used for: general-purpose digests, HKDF (via HMAC-SHA-256), authenticated audit records.
- 256-bit output, 128-bit collision resistance.

**Secondary:** SHA-512 (FIPS 180-4)

- Used for: contexts where a 512-bit digest is required by a standard
  (e.g., some PQC schemes), or where 256-bit collision resistance is
  needed.

**Alternative:** SHA3-256 / SHA3-512 (FIPS 202)

- Used for: domain separation where SHA-2 might be ambiguous, or when a
  sponge construction is required by a standard.

**Alternative:** BLAKE2b / BLAKE2s (RFC 7693)

- Used for: non-cryptographic-critical hashing where speed matters,
  provided it is not used as the sole integrity mechanism.

**Forbidden:** MD5, SHA-1, RIPEMD-160 in any new construction, any
truncated hash below 224 bits.

### 4.3 Key derivation

**Password-based KDF:** Argon2id (RFC 9106)

- Used for: deriving the vault Key Encryption Key (KEK) from a user
  password.
- Parameters (v1.0 minimum):
  - Memory: 64 MiB (maximum accepted: 256 MiB)
  - Iterations: 3 (maximum accepted: 10)
  - Parallelism: 1 (maximum accepted: 4)
  - Salt: 32 bytes, unique per vault or backup
  - Output: exactly 32 bytes
- Parameters are stored in each vault and backup header and are used for
  key derivation. Readers reject values below the v1 minimum, above these
  resource ceilings, or with an unsupported output length before running
  Argon2id. Existing v1 files retain their original derivation.

**Non-password KDF:** HKDF (RFC 5869) with SHA-256

- Used for: deriving subkeys from a master key (e.g., per-purpose keys,
  per-envelope keys derived from a vault master key).
- Info string: always set, always unique per purpose.
- Salt: optional, set when deriving from non-uniform input.

**Forbidden:** PBKDF2 for new passwords (kept only for legacy import, if
ever needed), raw hash as KDF (e.g., `SHA256(password)`), scrypt (Argon2id
is preferred).

### 4.4 AEAD (symmetric encryption)

**Primary:** AES-256-GCM (NIST SP 800-38D)

- Key: 256 bits
- Nonce: 96 bits (12 bytes), **never** reused with the same key
- Tag: 128 bits
- Used for: bulk data encryption, vault contents, wrapped keys

**Alternative:** ChaCha20-Poly1305 (RFC 8439)

- Key: 256 bits
- Nonce: 96 bits (12 bytes), never reused
- Tag: 128 bits
- Used for: platforms without AES hardware acceleration (ARM without
  crypto extensions, some RISC-V configurations)

**Rule:** AEAD is the **only** symmetric encryption mode allowed. No CBC,
no CTR without MAC, no raw stream ciphers without authentication.

**Associated data (AAD):** always includes:

- Version byte of the envelope/format
- Key ID or key derivation context
- Any metadata that must be authenticated but not encrypted

**Nonce policy:**

- 96-bit random nonces are allowed only when the key is used for at most
  2^32 messages (birthday bound for random 96-bit nonces).
- For keys used more frequently, use a counter-based nonce with a
  persistent counter, or derive a fresh key per message via HKDF.
- Nonce reuse with the same key is a **critical vulnerability**; parsers
  and verifiers must reject envelopes that reuse a nonce under the same
  key when detected.

**Forbidden:** AES-CBC, AES-CTR without MAC, AES-GCM with non-96-bit
nonces (unless using the GHASH-based deterministic construction from
SP 800-38D), ECB in any form, any custom mode.

### 4.5 KEM (key encapsulation)

**Primary:** ML-KEM (FIPS 203)

- Formerly known as CRYSTALS-Kyber.
- Security level currently implemented:
  - ML-KEM-768 (NIST level 3) — default
  - ML-KEM-1024 is implemented as a NEXUS-Q-specific ML-KEM-1024 + X25519 hybrid; it is not claimed to be X-Wing.
- Used for: establishing session keys, wrapping data keys, any
  public-key-based key agreement.
- Public key size: 1184 bytes (ML-KEM-768), 1568 bytes (ML-KEM-1024)
- Ciphertext size: 1088 bytes (ML-KEM-768), 1568 bytes (ML-KEM-1024)

**Hybrid mode (v2):**

- ML-KEM-768 + X25519 implements the X-Wing draft construction and its domain-separated SHA3-256 combiner; NEXUS-Q does not claim conformance to a finalized X-Wing standard.
- The combiner binds the X25519 ciphertext and recipient public component.
- The implementation follows the current active X-Wing Internet-Draft; it is not presented as a finalized IETF standard.

**Forbidden:**

- RSA in any form (including RSA-KEM, RSA-OAEP).
- ECDH on P-256, P-384, P-521 for new keys (legacy import only).
- Non-hybrid ML-KEM alone for **long-term** keys where the threat model
  includes a quantum adversary with a long horizon — hybrid is required.
- The ML-KEM-1024 + X25519 variant is explicitly versioned and domain-separated;
  it must not be represented as X-Wing or as a finalized IETF construction.

### 4.6 Digital signatures

**Implemented primary (PQC):** ML-DSA-65 (FIPS 204)

- Formerly CRYSTALS-Dilithium.
- Security levels:
  - ML-DSA-65 (NIST level 3) — **default and currently implemented**
  - ML-DSA-87 is not currently exposed by the public algorithm enum.
- Used for: signing documents, credentials, transactions, messages.
- Public key: 1952 bytes (ML-DSA-65)
- Signature: 3309 bytes (ML-DSA-65)

**Implemented secondary (PQC, stateless hash-based):** SLH-DSA-SHAKE-128f (FIPS 205)

- Formerly SPHINCS+.
- Variants: SLH-DSA-SHA2-128s, SLH-DSA-SHA2-128f, and larger.
- Used for: scenarios requiring a hash-based signature (very conservative
  assumptions), or when ML-DSA is considered too new for a specific
  application. Larger signatures, slower, but relies only on hash
  security.
- Not the default; selected per-use-case.

**Legacy/classical signature:** Ed25519 (RFC 8032)

- Existing identity document/message signing remains Ed25519 for API compatibility.
- New credentials use ML-DSA-65 and record the exact issuer key ID and signature
  algorithm in the signed payload. Legacy Ed25519 credentials remain verifiable.
- Ed25519 must not be described as post-quantum protection.

**Forbidden:**

- RSA signatures (PKCS#1 v1.5 or PSS).
- ECDSA on any curve for new keys.
- Any signature scheme without a security proof and standardization.

### 4.7 What we do not use, and why

| Algorithm       | Why not |
|-----------------|---------|
| MD5             | Broken collisions since 2004 |
| SHA-1           | Broken collisions since 2017 |
| DES / 3DES      | Too small a key space |
| RC4             | Biased keystream, banned in TLS |
| RSA             | Broken by quantum computers; also historically fragile to implement |
| ECDSA (new keys)| Broken by quantum computers |
| AES-CBC         | Padding oracle attacks |
| AES-ECB         | Leaks plaintext structure |
| Custom ciphers  | We do not invent crypto |
| Custom MACs     | HMAC / Poly1305 exist and are proven |
| Hash-as-KDF     | Not a KDF, trivially brute-forced |
| `rand::thread_rng` | Not guaranteed CSPRNG on all platforms |

---

## 4.8 Current implementation matrix

As of Phase 13, the code actually exposes:

| Primitive | Current status |
|---|---|
| OS randomness | Implemented |
| TRNG + mixed RNG | Implemented behind hardware abstractions |
| SHA-256 / SHA-512 / SHA3-256 / SHA3-512 | Implemented |
| Argon2id / HKDF-SHA256 | Implemented |
| AES-256-GCM / ChaCha20-Poly1305 | Implemented |
| ML-KEM-768 | Implemented |
| ML-KEM-768 + X25519 hybrid | Implemented |
| Ed25519 | Implemented |
| ML-DSA-65 | Implemented and used for new credentials |
| ML-DSA-87 | Not exposed |
| SLH-DSA-SHAKE-128f | Implemented as an available signing primitive |
| ML-KEM-1024 + X25519 | Implemented |
| BLAKE2 | Not exposed by the current public crypto module |

This matrix prevents the design specification from being mistaken for a
claim that every future algorithm is already shipped.

### 4.9 Known-answer test evidence

The in-tree ML-KEM and ML-DSA forks are checked against NIST ACVP
known-answer tests: a representative subset runs on every PR, and the
complete suite pinned to ACVP-Server `v1.1.0.44` runs weekly (see
`crates/nexusq-ml-kem/tests/acvp/` and `crates/nexusq-ml-dsa/tests/acvp/`).
These KATs verify known-answer correctness for the tested parameter sets
only (ML-KEM-768/1024 and ML-DSA-65); they are **not** FIPS validation or
certification, and no such claim is made or implied.

## 5. Composition rules

When combining primitives, we follow **published standards** or
well-understood constructions. Ad-hoc composition is a bug waiting to
happen.

### 5.1 Encrypt-then-MAC vs AEAD

We use **AEAD** (AES-GCM or ChaCha20-Poly1305), which already provides
encryption and authentication in one primitive. We do **not** build our
own "encrypt-then-MAC" constructions from separate AES + HMAC.

### 5.2 KEM + AEAD (envelope encryption)

Standard construction, documented in `STORAGE.md`:

1. Generate a random 256-bit data key `DK`.
2. Encrypt the plaintext with `DK` using AEAD, with AAD = envelope header.
3. Wrap `DK` with the recipient's public key using KEM, or with the
   vault's master key using AEAD.
4. Store: version, algorithm IDs, KEM ciphertext (if used), nonce, tag,
   wrapped DK, ciphertext.

This is **HPKE-like** but simplified for our needs. Where HPKE (RFC 9180)
fits, we prefer HPKE.

### 5.3 Hybrid KEM combiner

For ML-KEM-768 + X25519, NEXUS-Q implements the current X-Wing Internet-Draft
construction as pinned by this codebase: SHA3-256 over ss_M || ss_X || ct_X || pk_X || XWingLabel,
where XWingLabel is the specified six-byte domain-separation string.
The implementation is tied to the active Internet-Draft and is not
presented as a finalized IETF standard.

ML-KEM-1024 + X25519 is a separate NEXUS-Q-specific, versioned construction
and is not called X-Wing.

### 5.4 Key separation

Never use the same key for two purposes. Derive distinct keys via HKDF
with distinct `info` strings:

- `"nexusq-vault-kek-v1"` — vault key encryption key
- `"nexusq-envelope-dk-v1"` — envelope data key
- `"nexusq-audit-log-v2"` — audit chain key
- `"nexusq-signing-v1"` — signing key
- `"nexusq-kem-v1"` — KEM key
- `"nexusq-sealed-v1"` — Sealed v1 AEAD key (HKDF `info` prefix; see §5.6)

Every use of HKDF in NEXUS-Q MUST have a unique, documented `info` string.

### 5.5 Domain separation everywhere

Any time the same key or the same hash function is used in two contexts,
prepend a distinct domain-separation string. This prevents
cross-protocol attacks.

Examples:

- Signatures include the message type: `"nexusq-sig-doc-v1" || document`
- KEM AAD includes the recipient's KeyId
- Audit entries include the event type as the first field

### 5.6 Sealed v1 (`NQSL`, suite `0x0001`)

Sealed v1 is anonymous public-key encryption in `nexusq-core`
(`crypto::sealed`), frozen by issue #290. Suite `0x0001`
(`NEXUSQ_SUITE_SEALED_XWING_HKDF_SHA256_AES256GCM_V1`) is exactly:

- X-Wing ML-KEM-768 || X25519; recipient public key 1216 bytes,
  KEM ciphertext 1120 bytes, fresh encapsulation per message.
- HKDF-SHA256 with
  `salt = SHA-256("nexusq-sealed-v1-salt" || kem_ciphertext || recipient_public_key)`
  and `info = "nexusq-sealed-v1" || suite_id_u16be || context_len_u16be || context`.
- AES-256-GCM, fresh random 96-bit nonce, 128-bit tag.
- Mandatory public UTF-8 context of 1–1024 bytes; plaintext at most
  16 MiB; complete header `artifact[0..1141+N]` as AAD, where `N` is
  the context byte length. Layout: `NQSL` || version `1` ||
  suite `0x0001` || KEM ciphertext (1120) || nonce (12) ||
  context length `u16be` || context || ciphertext || tag (16).

Unknown suites fail closed before decapsulation. There is no fallback,
negotiation, downgrade, or automatic legacy interpretation; any future
legacy support must be explicit read-only opt-in under #290 policy.

Sealed v1 provides confidentiality/integrity to an authentically obtained
recipient public key. It provides **no sender authentication**: anyone
with the recipient public key can seal a message. It also provides no
replay protection, metadata hiding, or protection after recipient-key
compromise. Context and lengths are public; secrets must not be placed
in the context.

---

## 6. Parameters and sizes (summary)

| Primitive          | v1.0 default           | Notes |
|--------------------|------------------------|-------|
| Symmetric key      | 256 bits               | AES-256 or ChaCha20 |
| AEAD nonce         | 96 bits (12 bytes)     | Never reused per key |
| AEAD tag           | 128 bits               | Full length |
| Hash output        | 256 bits (SHA-256)     | 512 when needed |
| Argon2id memory    | 64 MiB                 | Per unlock |
| Argon2id iterations| 3                      | |
| HKDF output        | 32 bytes               | Per derived key |
| KEM (default)      | ML-KEM-768 + X25519    | Hybrid |
| Signature default  | ML-DSA-65 for credentials | Ed25519 remains for legacy identity API operations |
| Random salt        | 128–256 bits           | Unique per use |

---

## 7. Algorithm versioning

Current vault algorithm identifiers are `ed25519`, `mlkem512`, `mlkem768`, `mlkem1024`, `mldsa44`, `mldsa65`, `mldsa87`, `slhdsa-shake128f`, `aes256gcm`, and `chacha20poly1305`. They are stored in key metadata and validated fail-closed.
Envelope and credential formats carry their own version and algorithm fields.
Do not invent `@v1`-style identifiers for the current vault format.

Vault `mlkem512` is plain FIPS 203 ML-KEM-512: it has no X25519 component and
is not a hybrid substitute or default where hybrid protection is required.
Vault `mlkem768` and `mlkem1024` denote hybrid ML-KEM + X25519 keys, not plain
ML-KEM keys. The optional native backend covers only ML-KEM-768/1024 and
ML-DSA-65; ML-KEM-512 and ML-DSA-44/87 always use the RustCrypto path.

When a new version of an algorithm is standardized (e.g., ML-KEM-1024
becomes the default), we add a **new identifier**; we never change the
meaning of an existing one.

### 7.1 Deprecation

An algorithm moves through states:

1. **Default:** used for new keys and new data
2. **Supported:** decryptable/verifiable, not used for new data
3. **Deprecated:** still decryptable/verifiable, but logs a warning
4. **Removed:** no longer supported; data must be migrated first

Removal is a **major version** change and requires a documented migration
path (see `STORAGE.md`).

---

## 8. Cryptographic agility

NEXUS-Q is designed so that algorithms can be replaced without breaking
existing data:

- Algorithm IDs are stored with the data, not compiled in.
- Key lifecycle states allow old keys to remain available for historical
  decrypt/verify while new keys are introduced.
- There is currently **no general automatic data re-encryption or rewrapping
  tool**. Applications must implement, verify, and audit any stored-data
  migration procedure themselves; see the [Migration Guide](user/MIGRATION.md).
- No algorithm is assumed to be permanent; even SHA-256 and AES-256 will
  eventually be replaced.

**The one exception:** we do **not** support "algorithm negotiation" in
the sense of "pick the strongest we both know". We support **explicit
algorithm selection** with no silent downgrade. If a peer requests an
algorithm we do not trust, we refuse the operation; we do not fall back.

---

## 9. References

### Standards

- NIST FIPS 203 — ML-KEM (Module-Lattice-Based Key-Encapsulation Mechanism)
- NIST FIPS 204 — ML-DSA (Module-Lattice-Based Digital Signature Algorithm)
- NIST FIPS 205 — SLH-DSA (Stateless Hash-Based Digital Signature Algorithm)
- NIST FIPS 180-4 — SHA-2
- NIST FIPS 202 — SHA-3
- NIST SP 800-38D — AES-GCM
- RFC 9106 — Argon2
- RFC 5869 — HKDF
- RFC 8439 — ChaCha20-Poly1305
- RFC 8032 — Ed25519
- RFC 9180 — HPKE (Informational; reference composition, not a claim that the current envelope is HPKE)
- RFC 7693 — BLAKE2
- NIST IR 8547 — Transition to Post-Quantum Cryptography Standards (Final, 2026-10-27)
- RFC 9846 — TLS 1.3 (Proposed Standard; obsoletes RFC 8446)
- RFC 9954 — Hybrid Key Exchange in TLS 1.3 (Informational)
- RFC 10024 — PQ/T Hybrid Key Agreement Mechanisms for TLS 1.3 (Proposed Standard)
- RFC 9881 — ML-DSA in X.509 (Proposed Standard)
- RFC 9909 — SLH-DSA in X.509 (Proposed Standard)
- RFC 9935 — ML-KEM Algorithm Identifiers for X.509 (Proposed Standard)
- RFC 10073 — Composite ML-DSA for Use in X.509 PKI (Proposed Standard; `id-MLDSA65-Ed25519-SHA512` profile implemented in `nexusq-x509`, opt-in `composite` feature)
- RFC 9763 — Related Certificates for Use in Multiple Authentications within a Protocol (dual classical + ML-DSA pairs; see `docs/CERTIFICATES.md`)

### Recommended reading

- "Cryptography Engineering" — Ferguson, Schneier, Kohno
- "Real-World Cryptography" — David Wong
- "Serious Cryptography" — Jean-Philippe Aumasson
- NIST Post-Quantum Cryptography FAQ

---

## 10. Open questions

- [x] ML-KEM-768 + X25519 implements the documented X-Wing draft construction and transcript-bound SHA3-256 combiner; no finalized-standard conformance claim
- [ ] Whether to support SLH-DSA in v1.0 or defer to v1.1
- [ ] Concrete Argon2id parameters per platform (mobile vs desktop)
- [ ] Nonce management strategy for high-throughput servers
- [ ] Whether to use HPKE directly for envelope encryption

Open items are resolved as the corresponding crypto implementation lands;
implemented behavior is authoritative in the crate source and tests.

---

*End of document.*

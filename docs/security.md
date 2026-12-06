# Security Model and Limitations

To report a vulnerability privately, follow [SECURITY.md](../SECURITY.md).

## Cryptographic Scope and Trust Boundaries

- **ML-KEM-768 (FIPS 203):** Establishes an IND-CCA2 32-byte shared secret
  against a recipient's encapsulation (public) key. ML-KEM alone does **not**
  authenticate the sender; callers needing peer authentication must layer a
  standard authenticated protocol or signature scheme.
- **Pure ML-DSA-65 (FIPS 204):** Implements the external Pure ML-DSA interface
  (`M' = 0x00 || len(ctx) || ctx || M`, optional `context` up to 255 bytes,
  hedged randomness per signature). Pre-hash mode (`HashML-DSA`) is **not**
  implemented in v0.1; do not treat pre-hashed digests passed to `signature(for:)`
  as equivalent to FIPS 204 `HashML-DSA` (they use different domain-separation
  prefixes `0x00` vs `0x01` and omit hash OID binding).
- **No silent downgrade or fallback:** `SwiftPQC` never silently switches
  parameter sets or falls back to classical cryptography.

## Input Validation and Failure Contracts

- **ML-KEM-768 Encapsulation Key (`FIPS 203 §7.2`):** `MLKEM768.PublicKey(rawRepresentation:)`
  rejects any input whose length is not 1,184 bytes or where any decoded 12-bit
  coefficient is `>= 3329` (`SwiftPQCError.invalidPublicKeyLength` / `.invalidPublicKey`).
- **ML-KEM-768 Decapsulation Key (`FIPS 203 §7.3`):** `MLKEM768.PrivateKey(expandedRepresentation:)`
  rejects invalid length (`!= 2400`), mismatched embedded `H(ek)` hash, or
  invalid embedded `ek` coefficients.
- **ML-KEM-768 Implicit Rejection (`FIPS 203 §7.3`):** `decapsulate(_:)` throws
  `SwiftPQCError.invalidCiphertextLength` if the ciphertext is not 1,088 bytes.
  For any 1,088-byte ciphertext (including corrupted ciphertexts), it **never
  throws** and returns the 32-byte pseudorandom implicit rejection secret
  `J(z || c)` selected via branchless byte-masking.
- **ML-DSA-65 Keys, Context, and Signatures:**
  - `MLDSA65.PrivateKey(expandedRepresentation:)` verifies length (4,032 bytes),
    `s1`/`s2` infinity-norm bounds (`<= 4`), `t0` reconstruction, and embedded
    `tr == SHAKE256(pk, 64)`.
  - Context strings longer than 255 bytes throw `SwiftPQCError.invalidContextLength`
    on signing and return `false` on verification.
  - Non-canonical hint encodings (duplicate/unsorted indices or non-zero trailing
    bytes) and truncated signatures return `false` without crashing.
- **Internal API Isolation:** Deterministic KAT helpers (`encapsulateDeterministic`,
  `signatureExternal(..., rnd:)`, `signatureInternal`, `Kyber`, `Dilithium`,
  `MessageDigest`, `SHAKE`, `XOF`) are `internal` and cannot be called by
  consumers outside `@testable import SwiftPQC`.

## Side-Channel and Key-Lifetime Posture (Pure Swift Limits)

### Mitigations Implemented in v0.1
- **ML-KEM implicit rejection:** Constant-time XOR accumulator (`ConstantTime.equalMask`)
  and branchless byte-mask selection (`ConstantTime.select(mask:ifTrue:ifFalse:)`)
  instead of short-circuiting equality and branching.
- **Division-free `Kyber.Compress`:** Replaced integer division by `q = 3329`
  (a known KyberSlash timing vector) with multiply-shift arithmetic verified
  bit-exact across all `x in 0..<3329` and `d in 1..<12`.
- **Branch-free `Kyber.Decompress`:** Decapsulation re-encrypts the decrypted
  message `m'`, so `Decompress` now uses `floor((q * y + 2^(d-1)) / 2^d)` instead
  of branching on secret bits ("clangover" class). The `Kyber` modular helpers
  use sign masks and `SamplePolyCBD` uses `nonzeroBitCount` instead of a lookup
  table.
- **Division-free, branch-free ML-DSA rounding:** `Decompose` (and therefore
  `HighBits`, `LowBits`, `MakeHint`) and `Power2Round` use the pq-crystals
  reference multiply-shift formulas instead of run-time division by `2 * gamma2`
  and secret-dependent branches. Every signing attempt runs them on `w` and
  `w - c*s2`, so the old code leaked through `sdiv` latency and branches.
  Bit-exact equivalence is checked for every `r+ in 0..<q` and all three
  parameter sets. `modQ` and `modPMQ` (used by `checkNorm` on secret values)
  use an exact Barrett reduction (a full-width multiply by ceil(2^70 / q) and a
  shift) instead of `% q`, and `CoeffFromHalfByte` computes `b mod 5` with the
  pq-crystals `(205 * b) >> 10` quotient, so these stay division-free in
  unoptimized (`-Onone`, Debug) builds too; `Kyber.ByteEncode` and
  `SampleInBall` take bits arithmetically instead of through `? :` branches.
  `scripts/check-secret-arithmetic.py` fails CI if a listed secret-arithmetic
  routine, or an ML-KEM / ML-DSA function it calls, contains a division or
  remainder instruction or calls a standard-library division API. `-Onone` IR is
  the authoritative check (every listed routine exists there); `-O` / `-Osize`
  IR covers only the definitions that are not inlined. It checks division, not
  branches: the branch-free bit extraction is covered by review and the
  reference-equivalence tests. Debug builds still differ from Release in other
  ways (no inlining, extra loads and stores, overflow and `assert` checks, and
  the rejection-sampling branches FIPS 204 itself has), so ship Release builds.
  The remaining run-time divisions in the optimized arm64 build
  (`UseHint` in verification, byte decoding, `w1Encode` and SHA-3 padding) act
  only on public values or lengths.
- **Thread safety:** Eliminated shared mutable hash instances (`Kyber` allocates
  local `MessageDigest`/`SHAKE` instances per call); all public types conform to
  `Sendable`.
- **Memory & logging hygiene:** Private keys and `SharedSecret` wrap immutable
  `SecretBox` storage (preventing secret duplication across Swift value copies
  and performing best-effort zeroization in `deinit`), redact `description` /
  `debugDescription` as `<redacted>`, and omit default `Equatable` on private
  keys (`SharedSecret` uses constant-time `==`).
- **Per-operation secret intermediates (best-effort):** ML-KEM key generation,
  encapsulation, and decapsulation wipe their copies of `d`, `z`, `m`, `sigma`,
  `r` / `r'`, the decoded secret vector `s_hat`, the decrypted message `m'`, the
  `G` / `J` outputs (`K'`, implicit-rejection key), the noise vectors, and the
  hash inputs that contain them. ML-DSA key generation, expanded-key validation,
  and signing wipe `rho'`, `K`, decoded `s1` / `s2` / `t0` and their NTT forms,
  `t`, `mu`, `rnd`, the per-attempt mask `y`, `w`, `w1`, the challenge input,
  `c`, `c*s1`, `c*s2`, `c*t0`, and rejected `z` / hint / challenge candidates. Polynomial and vector intermediates are
  zeroed through `ConstantTime.wipe` overloads for `[Int]` / `[UInt64]`.
- **Keccak state hygiene:** SHA3 / SHAKE resets zero the Keccak lanes and sponge
  state in place, and SHA3, `MessageDigest`, and XOF instances wipe their lanes,
  sponge state, and output buffers in `deinit` (XOF has no reset; its buffer is
  wiped only on deallocation). Squeeze buffers are pre-sized so
  growth never abandons partially filled copies of hash output.

### Explicit Pure-Swift Limitations (Not Guaranteed)
- **Compiler optimizations:** Swift / LLVM provides no language-level guarantee
  that arithmetic or array indexing will remain strictly constant-time across all
  compiler versions and target architectures.
- **Wipe stores and dead-store elimination:** Every `ConstantTime.wipe` funnels
  into `ConstantTime.secureZero`, which is `@inline(never) @_optimize(none)`. The
  compiler emits its stores as written and marks it `optnone noinline` in LLVM IR,
  and in the optimized IR of the toolchains CI runs the calls and stores are kept.
  (An earlier empty "barrier" function was removed entirely by whole-module
  optimization; it was absent from optimized binaries.)
  `scripts/check-wipe-barrier.py` checks `-O` and `-Osize` IR on macOS and Linux CI,
  including that the `SecretBox`, `SHA3`, `XOFimpl` and `MessageDigest` deinits still make all their wipe calls and reach
  `secureZero`. This is verified for those toolchains only: `@_optimize(none)` is an
  underscored compiler attribute, so it relies on current Swift compiler behaviour
  rather than a language guarantee, and other compilers or link-time optimization
  setups are not covered.
- **Zeroization is best-effort:** Swift arrays are copy-on-write, so
  `ConstantTime.wipe` only reaches the original storage when the array is
  uniquely referenced at the point of the wipe; if another reference exists, it
  copies the buffer first and zeroes only the copy. SwiftPQC places wipes where
  ownership is unique, but ARC retain/release ordering, compiler-inserted
  temporaries, register spills, and stack copies are outside its control, and
  the optimizer may still elide stores it can prove dead. Temporaries created
  inside polynomial / vector / matrix arithmetic operators (unreduced NTT-domain
  products, matrix-vector partial sums, and operands of chained expressions such
  as `(A * s1_hat).INTT()` before `+ s2`) are not individually wiped; they are
  short-lived but remain in freed heap memory until reused.
- **Implicit-rejection flag:** ML-KEM decapsulation compares the ciphertext
  with its re-encryption through `ConstantTime.equalMask` and chooses the shared
  secret with a branch-free `ConstantTime.select`, so validity does not change
  timing. FIPS 203 requires intermediate values such as this flag to be
  destroyed (§3.3). Pure Swift cannot
  scrub registers: the mask and its complement can remain in general-purpose or
  SIMD registers (and register spills) after decapsulation returns, until later
  code overwrites them. A register or core-dump disclosure taken right after
  decapsulation could therefore reveal whether the ciphertext was valid.
- **ARC & `Data` copies:** Copying secret material into `Foundation.Data` (for
  example via `.seedRepresentation`, `.expandedRepresentation`, or
  `.rawRepresentation`) creates caller-owned heap buffers outside `SecretBox`'s
  lifetime; prefer `SharedSecret.withUnsafeBytes` where possible.
- **Hardware / microarchitectural leakage:** Power, EM, cache-timing, and
  speculative-execution side channels are outside the guarantees of an unaudited
  pure-Swift library.
- **Production recommendation:** Do not use `SwiftPQC` v0.1 to protect
  production keys or real assets prior to an independent audit. On iOS 26+ and
  macOS 26+, prefer Apple's native `CryptoKit` / `SecureEnclave` APIs.

## Randomness

Key generation, ML-KEM encapsulation, and hedged ML-DSA signing obtain entropy
from Swift's `SystemRandomNumberGenerator` (backed by `arc4random_buf` on Apple
platforms and `getrandom` / `/dev/urandom` on Linux).

## App Store Export Compliance

Shipping a pure-Swift third-party cryptographic implementation inside an Apple
app bundle differs from relying exclusively on Apple OS frameworks (`CryptoKit`
/ `Security`). App developers distributing through App Store Connect should
verify their `ITSAppUsesNonExemptEncryption` and EAR/export-compliance
obligations before release.

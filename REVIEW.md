# Code Review Guidelines for SwiftPQC

This file guides automated reviewers (including Devin Review) and human
reviewers on security invariants, standards conformance, and repository
conventions for `SwiftPQC`.

## Critical Invariants (Always Flag Violations)

1. **Zero-dependency pure-Swift core (`Sources/SwiftPQC/`):**
   - `Package.swift` must declare zero external SwiftPM dependencies, zero
     `.binaryTarget`, zero `.systemLibrary`, and zero C/C++/Rust targets.
   - Files under `Sources/SwiftPQC/` must never import `CryptoKit`, `Crypto`,
     `CommonCrypto`, `Security`, `Darwin`, `Glibc`, `Musl`, `OpenSSL`,
     `BoringSSL`, `ASN1`, `BigInt`, or `Digest`.
   - `CryptoKit` and OpenSSL are permitted **only** inside `Tests/SwiftPQCTests/`
     behind platform/availability guards (`#if canImport(CryptoKit)`,
     `@available(macOS 26.0, iOS 26.0, *)`, or runtime binary checks).

2. **FIPS 203 (ML-KEM-768) conformance:**
   - `MLKEM768.PublicKey(rawRepresentation:)` must enforce exact length
     (1,184 bytes) and §7.2 modulus check (every 12-bit coefficient `< 3329`).
   - `MLKEM768.PrivateKey(expandedRepresentation:)` must enforce exact length
     (2,400 bytes), §7.3 embedded `H(ek)` hash check, and embedded `ek` check.
   - `MLKEM768.PrivateKey.decapsulate(_:)` must throw only on invalid ciphertext
     length (`!= 1088`). For any 1,088-byte ciphertext (including corrupted
     inputs), it must **never throw** and must return the 32-byte implicit
     rejection secret selected via `ConstantTime.equalMask` + `ConstantTime.select`.
   - Do not reintroduce integer division by `q = 3329` in `Kyber.Compress`,
     secret-dependent branches in `Kyber.Decompress` / `addModQ` / `subModQ` /
     `reduceModQ`, table lookups in `SamplePolyCBD`, or short-circuiting
     equality / branches in `ML_KEMDecaps_internal`.

3. **FIPS 204 (Pure ML-DSA-65) conformance:**
   - Public signing/verification must use the FIPS 204 external Pure interface
     (`0x00 || len(ctx) || ctx || M`) with hedged signing by default.
   - Context strings longer than 255 bytes must throw
     `SwiftPQCError.invalidContextLength` on sign and return `false` on verify.
   - `MLDSA65.PrivateKey(expandedRepresentation:)` must validate length
     (4,032 bytes), `s1`/`s2` infinity-norm bounds (`<= 4`), `t0`
     reconstruction, and `tr == SHAKE256(pk, 64)`.
   - Do not reintroduce run-time division by `2 * gamma2` or branches on
     coefficient values in `Dilithium.Decompose`, `HighBits`, `LowBits`,
     `MakeHint`, `Power2Round`, `modQ` or `modPMQ`; `ConstantTimeArithmeticTests` must
     keep proving bit-exact equivalence with the FIPS 204 definitions.
   - Never expose deterministic signing or `*_internal` / `Kyber` / `Dilithium` /
     `MessageDigest` / `SHAKE` / `XOF` symbols as `public`.

4. **Thread safety, key lifetime, and logging hygiene:**
   - Never introduce shared mutable `static` hash/XOF instances.
   - All public types must conform to `Sendable` cleanly under
     `-strict-concurrency=complete` and Swift 6 language mode.
   - Private key types and `SharedSecret` must redact `description` /
     `debugDescription` (`<redacted>`). Private keys must not expose default
     non-constant-time `Equatable`.
   - Never commit real user keys, seeds, recovery phrases, or credentials in
     code, docs, or tests.

5. **Upstream provenance & policy gates:**
   - Any modification under `Sources/SwiftPQC/Upstream/` must be documented in
     `UPSTREAM.md`.
   - Every first-party `.swift`, `.py`, `.sh`, `.yml`, and `.yaml` file outside
     `Sources/SwiftPQC/Upstream/` must include `Copyright` and
     `SPDX-License-Identifier: MIT` within the first 12 lines (keeping
     `// swift-tools-version:` on line 1 of `Package.swift`).
   - All GitHub Actions `uses:` entries must be pinned to full 40-character
     commit SHAs with minimal `permissions` and `persist-credentials: false`.

## Intentional Patterns (Do Not Flag as False Positives)

- Files under `Sources/SwiftPQC/Upstream/` intentionally retain their original
  `Leif Ibsen` MIT copyright notices rather than `SwiftPQC` SPDX headers;
  `scripts/check-source-headers.py` explicitly excludes that directory.
- `Sources/SwiftPQC/ConstantTime.swift` funnels every wipe through
  `ConstantTime.secureZero`, marked `@inline(never) @_optimize(none)` so the zero
  stores are emitted as written and the function is `optnone noinline` in LLVM
  IR (pure Swift has no `volatile` or `memset_s`). Do not remove `@_optimize(none)`
  or replace it with an empty barrier function: an earlier empty barrier was
  deleted by whole-module optimization. `scripts/check-wipe-barrier.py` enforces
  this in CI.
- Arithmetic on secret coefficients or bits (ML-KEM / ML-DSA reductions,
  rounding, encoders, samplers) must not use `%` or `/`, nor `? :` / `if` on
  secret values: unoptimized builds compile them to hardware division and
  branches. Use the existing multiply-shift and mask helpers.
  `scripts/check-secret-arithmetic.py` checks the listed routines in CI.
- `Sources/SwiftPQC/SharedSecret.swift` uses `final class SecretBox: @unchecked Sendable`
  with immutable byte storage after initialization and `deinit` wiping so value
  copies of private keys and shared secrets do not duplicate secret buffers.
- `Sources/SwiftPQC/Upstream/SwiftKyber/Kyber.swift` uses `(((x << d) + 1664) * 20_642_679) >> 36`
  in `Compress` intentionally to avoid variable-time division by `3329`; bit-exact
  equivalence is exhaustively verified in `SecurityBoundaryTests`.
- `Sources/SwiftPQC/Upstream/SwiftDilithium/Dilithium.swift` uses the pq-crystals
  reference multiply-shift constants (`1025 >> 22`, `11275 >> 24`) in `Decompose`
  instead of dividing by `2 * gamma2`; `ConstantTimeArithmeticTests` checks every
  `r+ in 0..<q` against the FIPS 204 definition for all parameter sets.

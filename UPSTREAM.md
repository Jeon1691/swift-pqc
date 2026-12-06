# Upstream Provenance and Local Patches

`SwiftPQC` builds on three pure-Swift MIT-licensed upstream projects maintained
by Leif Ibsen, keeping the core FIPS 203 (ML-KEM) and FIPS 204 (ML-DSA)
mathematics intact while adapting them into a single zero-dependency SwiftPM
library with a CryptoKit-aligned public API.

## Pinned Upstreams

| Upstream | Release | Pinned Commit | License | Scope Imported |
| --- | --- | --- | --- | --- |
| [`leif-ibsen/SwiftKyber`](https://github.com/leif-ibsen/SwiftKyber) | `3.5.0` (2026-04-21) | `9dcd9efd90c48f10ad8ec2e6dced43e325625a1a` | MIT | ML-KEM core (`Sources/SwiftKyber/*.swift`) |
| [`leif-ibsen/SwiftDilithium`](https://github.com/leif-ibsen/SwiftDilithium) | `3.6.0` (2026-04-26) | `452e507c68879a4a584502e1ef55605efb224e79` | MIT | Pure ML-DSA core (`Sources/SwiftDilithium/*.swift`, excluding `PreHash.swift`) |
| [`leif-ibsen/Digest`](https://github.com/leif-ibsen/Digest) | `1.13.0` (2025-04-04) | `95ba89b494aaff5f3cd2933c03b9a890323dbf2c` | MIT | SHA3 / SHAKE / XOF subset (`MD.swift`, `SHA3.swift`, `SHAKE.swift`, `XOF.swift`) |

## Why This Upstream Was Selected (Stage 0 Go/No-Go)

An initial evaluation of `liviuepure/PQC-Standards-Implementation` (`cf2e2c30b3a650aed73829762739e89dba3135b9`)
revealed critical FIPS 204 defects in its ML-DSA-65 implementation (fixed 136-byte
truncation in `sampleEtaPoly` leaving ~40% of secret polynomial coefficients zero,
loop-bound truncation `0..<128` in `expandMask` leaving 50% of signing mask
coefficients zero, missing FIPS 204 external domain separation `0x00 || len(ctx) || ctx`,
missing FIPS 203 §7.2/§7.3 key validation, and unused `import CryptoKit`), failing
official NIST ACVP `v1.1.0.44` ML-DSA-65 KeyGen (0/25) and SigGen (0/15) as well
as Apple CryptoKit bidirectional interoperability (0/3).

By contrast, `SwiftKyber` + `SwiftDilithium` + `Digest` passed all evaluated
official NIST ACVP `v1.1.0.44` ML-KEM-768 and ML-DSA-65 vectors, Wycheproof
edge-case suites, and macOS 27.2.1 Apple CryptoKit bidirectional tests without
altering their core lattice mathematics.

## Verbatim Import Checksums (Baseline Commit)

Every file under `Sources/SwiftPQC/Upstream/` was imported unmodified in the
initial upstream import commit before local porting patches were applied in a
separate commit:

| Local Path | Verbatim Upstream SHA-256 |
| --- | --- |
| `Sources/SwiftPQC/Upstream/Digest/MD.swift` | `e7d08d2496d9063e0c155f17b7c02c78f64a879de6520deb9647b2d3d61c60f3` |
| `Sources/SwiftPQC/Upstream/Digest/SHA3.swift` | `a0cc8ba7a1dc7a9055308c77db599ceac95bdfb347b6b8658326806310ca555c` |
| `Sources/SwiftPQC/Upstream/Digest/SHAKE.swift` | `9a2ac0a1fcff9ead4e4752d7b38431a1b8482a4a75d9d761a283ddd160598f66` |
| `Sources/SwiftPQC/Upstream/Digest/XOF.swift` | `7c6582e00034aabe9c86262b681f98105523c933557fdd19c9bc5f832c5bbbea` |
| `Sources/SwiftPQC/Upstream/SwiftKyber/DecapsulationKey.swift` | `d57774bdeb2341e21a67fc9bc710c39d39686a72ffe44df04d1c63d2d381c5fa` |
| `Sources/SwiftPQC/Upstream/SwiftKyber/EncapsulationKey.swift` | `48924780f1517b6065e49b8bdc14d5ba751deefb97739044ecea0c5e17dd6a45` |
| `Sources/SwiftPQC/Upstream/SwiftKyber/Exception.swift` | `d68d4d54805f5d6dc12f30f5993a92cf08a900f29be2c14fffeb9c6646737471` |
| `Sources/SwiftPQC/Upstream/SwiftKyber/Kind.swift` | `00f8f9b2fb798ecad9f5e0f22187f841550eff476a997ae7faff25ca7faa6542` |
| `Sources/SwiftPQC/Upstream/SwiftKyber/Kyber.swift` | `81584f862a7df13beae58530ef241fe2fcc85b8783c37d7269d7ad11db3fb01e` |
| `Sources/SwiftPQC/Upstream/SwiftKyber/Matrix.swift` | `decedf6afc170deb2c7e2385e5ead6a0bba0c63dea50613c523e07bc4287fab6` |
| `Sources/SwiftPQC/Upstream/SwiftKyber/Parameters.swift` | `8fa8b9cf0ef6c4a1d17fb3dafeace0d64d48217ff59b9de041ce86370a27d073` |
| `Sources/SwiftPQC/Upstream/SwiftKyber/Polynomial.swift` | `703f56c0f46c8293d5be5c641d74dde708db10a0cba7927cf86775544fdda3c2` |
| `Sources/SwiftPQC/Upstream/SwiftKyber/Vector.swift` | `f7540c7c218b85b69143138ee8b2704ac24a8a8242cd0c4091ad8e4691f90f0d` |
| `Sources/SwiftPQC/Upstream/SwiftDilithium/ByteSlice.swift` | `ce5b9fd5008369da2bbeb169c7d50baaa76c47ab918c48e90f3e866be6091808` |
| `Sources/SwiftPQC/Upstream/SwiftDilithium/Dilithium.swift` | `7fb1d0edcb6bcc77325b6af0fc70dff33b174621f4bf43042565d72ceb6661e8` |
| `Sources/SwiftPQC/Upstream/SwiftDilithium/Exception.swift` | `0965659a9d183e2dd2ef8d3b1140693b6677d317a42bdcadc30c923346395592` |
| `Sources/SwiftPQC/Upstream/SwiftDilithium/Kind.swift` | `5e116e32ef13322a089300dda4caeda6b7216779cddc7682d5c5830cb95c8f4c` |
| `Sources/SwiftPQC/Upstream/SwiftDilithium/Matrix.swift` | `873434956361ccc46de03bb04116556f2e382e5d9c63754d3f321e60931cce02` |
| `Sources/SwiftPQC/Upstream/SwiftDilithium/Parameters.swift` | `d016ba56ffc197d94a35ba9e05b5ef07d5382a7789370645b2cdc19c4d980234` |
| `Sources/SwiftPQC/Upstream/SwiftDilithium/Polynomial.swift` | `9dd49b56816c907d3906d6d3d2c309e0804e258b9420d1a6e4d0f09f552408f1` |
| `Sources/SwiftPQC/Upstream/SwiftDilithium/PublicKey.swift` | `7484b26fa6dbed64ac8a9f72f64d7093306b5e9309271819c125e7b210bf78d7` |
| `Sources/SwiftPQC/Upstream/SwiftDilithium/SecretKey.swift` | `1e30fd1730fa51766529ffdd35ecda3b5cb5e8915eed4aa7d9ba951fc5aa93c8` |
| `Sources/SwiftPQC/Upstream/SwiftDilithium/Vector.swift` | `c67e5b65c55322c8a17d6d6938f49a401ec7758a6d94b6985eb65c37dd7c4025` |

## Local Modifications Applied During Porting

All local changes are intentionally scoped outside the core FIPS 203 / FIPS 204
lattice equations and can be audited directly via `git diff` from the upstream
import commit:

1. **Zero external dependencies:** Removed `ASN1` / PEM / OID methods from
   `SwiftKyber` and `SwiftDilithium`, removed SHA1/SHA2/PreHash paths from
   `Digest`/`SwiftDilithium`, and removed `import ASN1` / `import Digest`.
2. **Module isolation & access control:** Namespaced colliding internal types
   and filenames (`Kyber*`, `Dilithium*` for `Exception`, `Kind`, `Parameters`,
   `Polynomial`, `Vector`, `Matrix`) and lowered all upstream declarations from
   `public` to `internal` so only the `SwiftPQC` public API is exported.
3. **Thread safety (`Sendable` / Swift 6 strict concurrency):** Replaced
   `SwiftKyber`'s shared mutable `static let sha256`, `sha512`, and `shake256`
   singletons with per-call local instances and marked internal value types
   `Sendable`.
4. **Cross-platform OS CSPRNG:** Replaced Apple-only `SecRandomCopyBytes`
   (which required `Security.framework`) with `SystemRandomNumberGenerator`
   so the core builds identically on Apple platforms and Linux without C/Security
   dependencies.
5. **Constant-time hardening (best-effort Pure Swift):**
   - Replaced `SwiftKyber`'s short-circuiting `&&` equality and ternary branch
     in `ML_KEMDecaps_internal` with constant-time XOR byte comparison and
     branchless byte-mask selection (`ConstantTime.select`).
   - Replaced `quotientAndRemainder(dividingBy: Q)` integer division in
     `Kyber.Compress` with division-free multiply-shift reduction (verified
     bit-exact across all `x in 0..<3329` and `d in 1..<12`).
   - Replaced the branch on the low bit of `q * y` in `Kyber.Decompress` with
     `floor((q * y + 2^(d-1)) / 2^d)`. Decapsulation re-encrypts the decrypted
     message `m'` through `Decompress(_, 1)`, so the old branch leaked `m'` bits
     through timing (the "clangover" class). Verified bit-exact for all `y` and `d`.
   - Made `Kyber.addModQ`, `subModQ` and `reduceModQ` use sign-mask corrections
     instead of compare-and-select, and replaced the `onebits` lookup table in
     `SamplePolyCBD` with `nonzeroBitCount`.
   - Replaced `SwiftDilithium`'s `Decompose` (run-time division by `2 * gamma2`
     plus branches on `r0` and the `q - 1` wrap-around case) with the
     multiply-shift `decompose` from the pq-crystals reference implementation
     for both `gamma2 = (q - 1) / 32` and `(q - 1) / 88`. `HighBits`, `LowBits`
     and `MakeHint` run on secret-dependent values (`w`, `w - c*s2`) on every
     signing attempt, so the old code leaked through `sdiv` latency and branches
     (the KyberSlash class applied to ML-DSA). `Power2Round` (secret `t0`),
     `modQ`, and `MakeHint` are now branch-free too; the generic `modPM` helper
     was removed. Verified bit-exact against the FIPS 204 definitions for every
     `r+ in 0..<q` and all three parameter sets (`ConstantTimeArithmeticTests`).
     These rewrite rounding helpers, not the lattice equations; outputs are
     unchanged and NIST ACVP vectors still pass.
6. **Expanded-key validation & seed derivation:** Exposed internal `KeyGenInternal`
   seed derivation (32-byte `ξ` for ML-DSA-65, 64-byte `d || z` for ML-KEM-768)
   and added public-key reconstruction + `tr`/`t0` consistency validation when
   loading expanded 4,032-byte ML-DSA-65 private keys.
7. **Best-effort zeroization of per-operation secret intermediates:** Secret
   values derived during a single operation are wiped with `ConstantTime.wipe`
   (byte, `Int`, and `UInt64` overloads) at the point where their buffer is
   uniquely owned, so the wipe reaches the original copy-on-write storage. No
   lattice equation, encoding, or byte output changed (verified by the NIST ACVP
   vectors). Per file:
   - `SwiftKyber/Kyber.swift`: `DeriveKeyPair` wipes its `d` / `z` copies;
     `ML_KEMKeyGen` / `ML_KEMEncaps` wipe random `d`, `z`, `m`; `G` wipes the
     64-byte SHA3-512 output after splitting it; `PRF` wipes `seed || N`; new
     helper `SamplePolyCBDFromPRF` wipes each PRF output after CBD sampling;
     `K_PKEKeyGen` wipes `d || k`, `sigma`, `s`, `e`, `sHat`, `eHat`;
     `K_PKEEncrypt` wipes `y`, `e1`, `e2`, `yHat`, `u`, decoded/decompressed `m`,
     and `v`; `K_PKEDecrypt` wipes decoded `sHat`, `w`, and `Compress_1(w)`;
     `ML_KEMKeyGen_internal` assembles `dk` in pre-sized storage (no abandoned
     partial concatenations) and wipes `dkPKE`; `ML_KEMEncaps_internal` wipes
     `m || H(ek)` and `r`; `ML_KEMDecaps_internal` wipes the `dkPKE` copy, `m'`,
     `m' || h`, `K'`, `r'`, `z || c`, and the rejection key `K_bar`.
   - `SwiftKyber/KyberVector.swift`: added `wipe()`; `ByteEncode` pre-sizes its
     output and wipes per-polynomial chunks; `ByteDecode` wipes per-polynomial
     input chunk copies.
   - `SwiftKyber/KyberPolynomial.swift`: added `wipe()`.
   - `SwiftDilithium/Dilithium.swift`: `KeyGen` / `Sign` wipe random `xi` /
     `rnd`; `KeyGenInternalExpanded` wipes `xi || k || l`, `rho'`, `K`, `s1`,
     `s2`, `NTT(s1)`, `t`, `t0`; `validateAndDerivePublicKey` wipes decoded `K`,
     `s1`, `s2`, `t0`, `NTT(s1)`, `t`, derived `t0`; `SignInternal` wipes decoded
     `K`, `s1`, `s2`, `t0`, their NTT forms, `mu`, `K || rnd || mu`, `rho''`,
     and per-attempt `y`, `NTT(y)`, `w`, `w1`, `mu || w1Encode(w1)`, `c`,
     `NTT(c)`, `c*s1`, `c*s2`, `w - c*s2`, `r0`, `c*t0`, `-c*t0`, the hint
     input, and rejected `z` / `h` / `c~` (`z` and `h` are only wiped once they
     hold a candidate, so the first attempt does not copy shared zero buffers); `skEncode`
     pre-sizes `sk` and wipes packed secret chunks; `skDecode` wipes per-
     polynomial input chunk copies; `ExpandS` / `ExpandMask` wipe their
     `rho' || nonce` seeds and `ExpandMask` its XOF output; `RejBoundedPoly`
     reuses and wipes a single XOF output byte buffer. Concatenations of secrets
     (`xi || k || l`, `rho' || nonce`) were rewritten from chained `+` to a
     single `+` so no intermediate array is abandoned unwiped.
   - `SwiftDilithium/DilithiumPolynomial.swift`, `DilithiumVector.swift`: added
     `wipe()`.
   - `Digest/SHA3.swift`: `doReset` now zeroes the Keccak `lanes` and `state` in
     place (previously `lanes` kept the last permutation output); added `deinit`
     wiping both.
   - `Digest/MD.swift`: added `deinit` wiping `buffer` and the sponge state `S`;
     `digest` pre-sizes and wipes its squeeze buffer `Z`.
   - `Digest/SHAKE.swift`: `digest` pre-sizes, appends without temporary
     arrays, and wipes its squeeze buffer `Z`.
   - `Digest/XOF.swift`: refills the output block buffer in place instead of
     replacing it, and added `deinit` wiping it.

## Maintenance Cadence

The maintainer checks the three pinned upstream repositories manually once per
month (and before every release) for bug fixes and security advisories.
Unreviewed automated synchronization or automated releases are never enabled.

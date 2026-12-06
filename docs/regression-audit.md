# Regression and Defect Audit Ledger

This ledger tracks every correctness, concurrency, security, and tooling defect
identified and fixed during the development and pre-release hardening of
`SwiftPQC` (addressing the OpenSSF Best Practices `regression_tests_added50`
criterion).

## Summary

- **Total recorded defects fixed (2026-12-07):** `12`
- **Defects covered by automated regression / policy tests:** `12 / 12 (100.0%)`
- **Threshold required for Silver (`regression_tests_added50`):** `>= 50%`

## Defect Ledger

| ID | Area | Fix Commit / PR | Defect Summary | Automated Regression / Verification Test |
| --- | --- | --- | --- | --- |
| D01 | ML-KEM-768 Concurrency | `c24d14a` | Upstream `SwiftKyber` stored mutable SHA-3/SHAKE hash instances on shared `Kyber` objects, risking data races under concurrent calls. Localized hash instances per operation. | `SecurityBoundaryTests.testConcurrentOperationsAreThreadSafe` + `-strict-concurrency=complete -warnings-as-errors` + Swift 6 mode in CI. |
| D02 | ML-KEM-768 Constant-Time Selection | `c24d14a` | Upstream implicit rejection used short-circuiting equality and branch selection on `ct == ct'`. Replaced with branchless `ConstantTime.equal` and `ConstantTime.select`. | `SecurityBoundaryTests.testConstantTimeHelpers` + `SecurityBoundaryTests.testMLKEM768RoundtripAndImplicitRejection` + `MLKEM768ACVPTests`. |
| D03 | ML-KEM-768 Division Timing (KyberSlash) | `c24d14a` | Upstream `Kyber.Compress` performed runtime integer division by `q = 3329`. Replaced with division-free multiply-and-shift Barrett reduction. | `SecurityBoundaryTests.testDivisionFreeKyberCompressMatchesReferenceExhaustively` (exhaustive verification across all inputs `0..<3329` and bit widths `d ∈ 1..<12`). |
| D04 | ML-KEM-768 & ML-DSA-65 Input Validation | `c24d14a` | Strict enforcement of FIPS 203 §7.2/§7.3 key/modulus/hash checks and FIPS 204 `s1`/`s2`/`t0`/`tr`/context/non-canonical hint checks across untrusted `DataProtocol` wrappers. | `SecurityBoundaryTests.testMLKEM768RejectsInvalidLengthsAndCorruptedKeys`, `testMLDSA65RejectsMalformedKeysAndNonCanonicalHints`, `testMLDSA65RoundtripContextBoundsAndTampering`, plus 195 NIST ACVP vectors and Linux `libFuzzer`. |
| D05 | Cross-Platform CSPRNG | `c24d14a` | Upstream used Apple-only `SecRandomCopyBytes`, breaking Linux portability. Replaced with Swift's OS-backed `SystemRandomNumberGenerator`. | Full Linux `swift:6.0-noble` CI test suite (`ci.yml`), `libFuzzer` (`security.yml`), and `Examples/SwiftPQCConsumer`. |
| D06 | Fuzz Harness Error Handling & Linux Linking | PR #5 (`9d9b7c6`) | Initial `FuzzTarget.swift` used `try!` (`swift:S3661`) and SwiftPM `.executableTarget` linker conflicted on `SwiftPQCFuzz_main` under `-parse-as-library`. Replaced `try!` with `do/catch` and switched to direct two-stage `swiftc -sanitize=fuzzer`. | Linux `libFuzzer untrusted-input fuzzing (Linux)` job in `.github/workflows/security.yml` + SonarQube Cloud `0 issues`. |
| D07 | ACVP Script Path Traversal (`S8707`) | PR #7 (`0da799f`, `eaab03f`) | `scripts/extract-acvp-vectors.py` accepted unvalidated CLI directory paths (`source_dir`, `--out-dir`). Added canonical `os.path.realpath` containment validation (`resolve_safe_dir`). | Verified path-traversal rejection (`/etc`, `/tmp`) and SonarQube Cloud `pythonsecurity:S8707` cleared (`0` vulnerabilities). |
| D08 | Hardcoded OpenSSL Binary Paths (`S1075`) | PR #7 (`0da799f`) | `Tests/SwiftPQCTests/OpenSSLInteropTests.swift` hardcoded `/opt/homebrew/bin/openssl` and `/usr/local/bin/openssl`. Refactored to discover `openssl` via `SWIFTPQC_OPENSSL_BIN`, `HOMEBREW_PREFIX`, and `PATH`. | `OpenSSLInteropTests` (2/2 bidirectional ML-KEM-768 and ML-DSA-65 interop tests pass on OpenSSL 3.5.9) + SonarQube Cloud `swift:S1075` cleared. |
| D09 | ML-KEM-768 Decapsulation Timing (`Decompress`) | `fix/constant-time-decompose` | Upstream `Kyber.Decompress` branched on the low bit of `q * y`; decapsulation re-encrypts the decrypted message `m'` through `Decompress(_, 1)`, leaking `m'` bits through timing ("clangover" class). Replaced with `floor((q * y + 2^(d-1)) / 2^d)`; modular helpers use sign masks and `SamplePolyCBD` uses `nonzeroBitCount`. | `ConstantTimeArithmeticTests.testKyberDecompressMatchesReferenceExhaustively`, `testKyberModularHelpersMatchReference` + `MLKEM768ACVPTests`. |
| D10 | ML-DSA Signing Division & Branch Timing (`Decompose`) | `fix/constant-time-decompose` | Upstream `Decompose`/`HighBits`/`LowBits`/`MakeHint` divided by the run-time value `2 * gamma2` and branched on secret-dependent `r0` during every signing attempt (KyberSlash class); `Power2Round`, `modQ` and `modPMQ` branched on secret `t0`/norm inputs. Replaced with pq-crystals reference multiply-shift `decompose` and sign-mask corrections. | `ConstantTimeArithmeticTests` (exhaustive over `0..<q` for ML-DSA-44/65/87) + `MLDSA65ACVPTests`. |
| D11 | Wipe Barrier Removed by Optimizer | `fix/wipe-barrier` | IDA Pro analysis of the optimized arm64/x86_64 dylibs showed `ConstantTime.optimizationBarrier` (an empty `@inline(never)` function) was deleted by whole-module optimization, so the documented barrier did not exist in shipped code. Replaced with a single `@inline(never) @_optimize(none)` `secureZero` that performs the stores and that every wipe calls. | Survival under optimization: `scripts/check-wipe-barrier.py` (`-O` and `-Osize` whole-module LLVM IR on the macOS and Linux CI toolchains: `optnone noinline`, stores through the buffer pointer, every `wipe` and the `SecretBox`/`SHA3`/`XOFimpl`/`MessageDigest` deinits (each with its full count of wipe calls) reach `secureZero`; self-tests that each mutation is caught). Zeroing correctness only (not optimizer survival): `SecurityBoundaryTests.testSecureZeroClearsUnalignedTails`, `testSecureZeroIgnoresNonPositiveByteCounts`. |
| D12 | Secret Division & Branches in Debug Builds | `fix/debug-constant-time` | An independent review (Codex) showed `modQ` / `modPMQ` (`% q`) and `CoeffFromHalfByte` (`b % 5` while sampling `s1`/`s2`) compiled to hardware division at `-Onone`, and `Kyber.ByteEncode` / `SampleInBall` branched on secret bits through `? :`. Replaced with exact Barrett reduction, the pq-crystals `(205 * b) >> 10` quotient, and arithmetic bit extraction. | `scripts/check-secret-arithmetic.py` (no `sdiv`/`udiv`/`srem`/`urem` in the 14 listed secret-arithmetic routines in `-Onone`, `-O`, `-Osize` IR on macOS and Linux CI, with an injected-division self-test) + `ConstantTimeArithmeticTests` (Barrett constant, full-domain `modQ`/`modPMQ`, exhaustive `CoeffFromHalfByte`, `ByteEncode` vs reference). |

## Maintenance Policy

Per [CONTRIBUTING.md](../CONTRIBUTING.md), every bug fix or security fix must
include an automated regression test (using synthetic inputs only) and be
appended to this ledger before release.

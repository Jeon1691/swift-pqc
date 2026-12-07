# Security Assurance Case

This assurance case maps `SwiftPQC`'s security requirements, trust boundaries,
and threat assumptions to concrete implementation controls, automated
verification evidence, and explicit residual risks (addressing the OpenSSF Best
Practices `assurance_case`, `implement_secure_design`, and `input_validation`
criteria).

## 1. Top-Level Security Claims and Scope

`SwiftPQC` claims that its `v0.1.x` pure-Swift implementation:

1. Conforms to **NIST FIPS 203 (ML-KEM-768)** and **NIST FIPS 204 (Pure ML-DSA-65)**
   wire encodings and validation checks, interoperating bidirectionally with
   Apple `CryptoKit` and OpenSSL 3.5+.
2. Enforces **fail-closed input validation** at every public API boundary so
   untrusted public keys, private keys, seeds, ciphertexts, signatures, and
   context strings never crash the process or bypass specification checks.
3. Minimizes supply-chain and runtime attack surface by enforcing **zero
   external SwiftPM dependencies**, **zero C/Rust/binary targets**, and
   **SHA-pinned CI / Sigstore SLSA release provenance**.

**Non-claims:** `SwiftPQC` is an **unaudited pre-release** pure-Swift library.
It does not claim FIPS 140-3 module validation, an independent cryptographic
audit, hardware/microarchitectural side-channel immunity, or guaranteed
elimination of ARC/Copy-on-Write heap copies (see [docs/security.md](security.md)).

## 2. Trust Boundaries and Threat Model

| Boundary | Untrusted Input / Threat | Control & Enforcement |
| --- | --- | --- |
| Public key import (`MLKEM768.PublicKey`, `MLDSA65.PublicKey`) | Truncated, oversized, or non-canonical modulus (`>= 3329`) encodings causing crashes or malformed key acceptance | Explicit length guard + FIPS 203 §7.2 modulus check (`KyberEncapsulationKey.init`) throwing typed `SwiftPQCError` (`MLKEM768.swift`, `MLDSA65.swift`). |
| Private key import (`seedRepresentation`, `expandedRepresentation`) | Corrupted `dk`/`sk`, mismatched `H(ek)` or `tr`, out-of-range `s1`/`s2`, or mismatched optional `publicKey` | FIPS 203 §7.3 `H(ek)` + embedded `ek` checks, FIPS 204 `s1`/`s2`/`t0`/`tr` reconstruction checks, and `keyMismatch` validation; temporary input buffers wiped in `defer`. |
| ML-KEM decapsulation (`decapsulate(_:)`) | Chosen-ciphertext / timing oracle attacks via early-exit comparison or branching on `ct == ct'` | Exact `1,088`-byte length check; for any 1,088-byte ciphertext, never throws and uses branchless `ConstantTime.equal` + `ConstantTime.select` for FIPS 203 implicit rejection; division-free `Kyber.Compress` mitigates KyberSlash integer-division timing leaks. |
| ML-DSA signing & verification | Context overflow (`> 255B`), non-canonical hint malleability, malformed signatures, or nonce reuse | Rejects `context.count > 255`; validates strict ascending hint indices and norm bounds (`Verify` fails closed returning `false`); hedged signing draws fresh OS CSPRNG entropy per call (`SystemRandomNumberGenerator`); deterministic KAT hooks are `internal` only. |
| Secret material in logs & memory | Accidental secret exposure in debug logs or lingering copies | `MLKEM768.PrivateKey`, `MLDSA65.PrivateKey`, and `SharedSecret` redact `description`/`debugDescription` to `<redacted>`; `SecretBox` avoids duplicating secret arrays on struct copies and performs best-effort `ConstantTime.wipe` on `deinit`; `SharedSecret.==` uses constant-time comparison. |
| Concurrency | Data races on shared mutable hash state under concurrent Swift tasks | Localized SHA-3/SHAKE instances inside `Kyber` operations (eliminating upstream shared mutable state); all public types conform to `Sendable`; enforced by `-strict-concurrency=complete -warnings-as-errors` and Swift 6 mode. |
| Supply chain & build pipeline | Malicious transitive dependencies, unpinned GitHub Actions, tampered vectors, or unsigned releases | `scripts/check-no-deps.py` gates 0 external SwiftPM deps and forbids native/CryptoKit core imports; all Actions pinned to 40-hex commit SHAs; NIST ACVP source files SHA-256 verified in CI; GPG-signed tags + Sigstore SLSA `.sigstore.json`; `scripts/check-repeatable-build.sh` verifies bit-for-bit build repeatability. |

## 3. Verification Evidence Matrix

| Evidence Class | Mechanism | Current Verified Result |
| --- | --- | --- |
| Standards conformance | Official NIST ACVP-Server `v1.1.0.44` (`c719d09b`) extracted with SHA-256 verification (`Tests/SwiftPQCTests/Vectors/`) | **195/195 vectors PASS** (80 ML-KEM-768 + 115 ML-DSA-65) across macOS, iOS Simulator, and Linux |
| Cross-implementation interop | `CryptoKitInteropTests` (Apple CryptoKit) & `OpenSSLInteropTests` (OpenSSL 3.5.9) | Bidirectional KeyGen, Encap/Decap (including implicit rejection), and Sign/Verify (with `context`) PASS |
| Boundary, constant-time, concurrency & redaction tests | `SecurityBoundaryTests.swift` (exhaustive division-free `Compress`, malformed keys/hints, concurrent stress, `<redacted>`) and `ConstantTimeArithmeticTests.swift` (bit-exact branch-free `Decompress`/`Decompose`/`Power2Round`/modular helpers) | All suites PASS; **93.4% measured line coverage** on `Sources/SwiftPQC/` (`>= 80%` CI gate) |
| Dynamic fuzz testing | `Fuzz/Sources/SwiftPQCFuzz/FuzzTarget.swift` (`libFuzzer` on Linux `swift:6.0-noble` in `security.yml`) | Runs on every PR, `main` push, and weekly schedule; 0 crashes |
| Static analysis (SAST) | GitHub CodeQL (`swift`, `python`, `actions`) + SonarQube Cloud (`sonar.yml`) + `-warnings-as-errors` + `swift format lint --strict` | 0 CodeQL alerts, 0 SonarQube issues (Quality Gate `OK`, Ratings `A/A/A`), 0 compiler warnings |
| Defect regression tracking | [docs/regression-audit.md](regression-audit.md) | 100% (12/12) of fixed core porting/security defects backed by automated tests |
| Repeatable build & hardening | `scripts/check-repeatable-build.sh` + [docs/hardening.md](hardening.md) | Bit-for-bit identical `SwiftPQC.o` & `libSwiftPQC.a` across independent source trees; PIE + NX + RELRO verified |

## 4. Residual Risks and Limitations

- **Pure-Swift side-channel and memory-lifetime limits:** Swift's ARC, Copy-on-Write (`Data`/`[UInt8]`), LLVM dead-store elimination, and microarchitectural timing cannot provide formal constant-time or zero-copy guarantees comparable to audited assembly implementations.
- **Unaudited pre-release status:** No third-party cryptographic audit has been performed. Callers targeting iOS 26 / macOS 26+ should migrate to Apple's native `CryptoKit` (`MLKEM768`/`MLDSA65`).
- **Bus factor of one:** Operated by a sole human maintainer (`GOVERNANCE.md`); independent two-person change review is not claimed.

# Roadmap (December 2026 – December 2027)

This 12-month roadmap describes direction, not delivery dates or guarantees. The
sole maintainer prioritizes reproducible cryptographic defects, standards
conformance, and regressions ahead of new features.

## Planned Work

- **v0.1.0-alpha.1 → v0.1.0 promotion:**
  - Verify CI across macOS, Linux, and iOS Simulator (`xcodebuild test`) plus
    OpenSSL 3.5+ cross-verification on Linux.
  - Validate older Apple OS deployment targets (iOS 18, iOS 16, macOS 13) on
    corresponding SDKs / physical devices and update the verified support matrix.
  - Freeze the `0.1.0` public API (`MLKEM768`, `MLDSA65`, `KEM`, `SharedSecret`,
    `SwiftPQCError`) once consumer feedback and review checks pass.
- **Post-v0.1 parameter-set expansion (explicitly namespaced, never silent fallback):**
  - Evaluate exposing `MLKEM1024` and `MLDSA87` under matching `CryptoKit`-aligned
    namespaces with full NIST ACVP `v1.1.0.44` + Apple CryptoKit bidirectional
    verification.
- **Assurance & documentation:**
  - Maintain monthly manual reviews of `SwiftKyber`, `SwiftDilithium`, and
    `Digest` upstreams.
  - Expand negative/Wycheproof edge-case test vectors and publish DocC API
    documentation.

## Outside Current Scope

- Classical-algorithm fallback or silent parameter downgrades.
- Custom key-exchange, TLS, or messaging protocols built on top of ML-KEM/ML-DSA.
- Wallet key storage, Keychain wrappers, or replacing existing blockchain
  signature schemes.
- Claiming FIPS 140-3 validation or independent audit status without formal
  third-party assessment.

## Small Contributor Tasks

1. Add additional synthetic Wycheproof edge-case vectors for ML-KEM-768 or
   ML-DSA-65 (with source provenance and SHA-256 checksums) to `Tests/SwiftPQCTests/`.
2. Verify `swift test` and `xcodebuild test` on an iOS 16 or iOS 18 Simulator /
   device and open an issue with SDK, Xcode, and test logs.
3. Improve DocC comments and usage examples for `MLKEM768` and `MLDSA65`.

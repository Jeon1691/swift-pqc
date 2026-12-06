# SwiftPQC

[![CI](https://github.com/Jeon1691/swift-pqc/actions/workflows/ci.yml/badge.svg?branch=main)](https://github.com/Jeon1691/swift-pqc/actions/workflows/ci.yml)
[![Release](https://img.shields.io/github/v/release/Jeon1691/swift-pqc?include_prereleases&label=release&color=2ea44f)](https://github.com/Jeon1691/swift-pqc/releases)
[![OpenSSF Scorecard](https://api.scorecard.dev/projects/github.com/Jeon1691/swift-pqc/badge)](https://scorecard.dev/viewer/?uri=github.com/Jeon1691/swift-pqc)
[![OpenSSF Best Practices](https://www.bestpractices.dev/projects/17551/badge)](https://www.bestpractices.dev/projects/17551)

Pure-Swift, zero-dependency SwiftPM package implementing **ML-KEM-768 (FIPS 203)** and **Pure ML-DSA-65 (FIPS 204)** with a `Data` / `DataProtocol` API aligned with Apple's `CryptoKit` (`MLKEM768` / `MLDSA65`), so apps targeting older Apple OS versions (before iOS 26 / macOS 26) can use post-quantum key establishment and signatures with the same Swift call shape.

> **Pre-release / Unaudited Notice:** `SwiftPQC` is currently an unaudited `0.1.x` alpha package intended for compatibility testing, migration prototyping, and non-production evaluation. Do not use it to protect production keys or real financial assets without an independent security audit and your own threat-model review. See [SECURITY.md](SECURITY.md) and [docs/security.md](docs/security.md).

## Scope (v0.1)

- **Included:**
  - `MLKEM768` (FIPS 203): key generation, 64-byte `seedRepresentation` (`d || z`) and 2,400-byte `expandedRepresentation` import/export, encapsulation, decapsulation with FIPS 203 implicit rejection, and mandatory §7.2 / §7.3 input validation.
  - `MLDSA65` (FIPS 204, pure external interface `0x00 || len(ctx) || ctx || M`): key generation, 32-byte `seedRepresentation` (`ξ`) and 4,032-byte `expandedRepresentation` import/export with consistency checks, hedged signing, and verification with optional `context` strings (`0...255` bytes).
  - Pure Swift core with **zero** C/Rust/binary targets, **zero** external SwiftPM packages, and **zero** `CryptoKit` dependency in the library target (enforced by `scripts/check-no-deps.py` in CI).
- **Excluded in v0.1:** ML-KEM-512/1024, ML-DSA-44/87, HashML-DSA (pre-hash mode), public deterministic signing API, SLH-DSA, FN-DSA, hybrid KEM/composite signatures, TLS/wire protocols, wallet key storage, and drop-in replacement of existing blockchain signatures.
- **Note on ML-KEM authentication:** ML-KEM establishes a shared secret against a recipient's public key; it does **not** authenticate the sender on its own.

## Why SwiftPQC vs `apple/swift-crypto` and Apple CryptoKit?

| Option | Runtime Dependencies | Min Apple OS for ML-KEM-768 / ML-DSA-65 | Side-Channel / Audit Posture |
| --- | --- | --- | --- |
| **Apple CryptoKit** | OS framework | iOS 26 / macOS 26+ | Apple-maintained native implementation (+ Secure Enclave) |
| **`apple/swift-crypto`** | Embedded BoringSSL (C / assembly) | Older Apple OS + Linux | Battle-tested C/asm BoringSSL backend, larger native build |
| **`SwiftPQC`** | **Pure Swift (`Foundation` only)** | **iOS 16 / macOS 13 candidate** (see matrix below) | **Unaudited pure Swift** — simple zero-C build, best-effort constant-time mitigations with pure-Swift ARC/compiler limits |

When your deployment target reaches **iOS 26 / macOS 26+**, prefer Apple's native `CryptoKit.MLKEM768` and `CryptoKit.MLDSA65` (and Secure Enclave where applicable).

## Install (SwiftPM)

Add `SwiftPQC` to your `Package.swift`:

```swift
dependencies: [
    .package(url: "https://github.com/Jeon1691/swift-pqc.git", from: "0.1.0-alpha.1"),
],
targets: [
    .target(
        name: "YourTarget",
        dependencies: [
            .product(name: "SwiftPQC", package: "swift-pqc"),
        ]
    ),
]
```

## Quick Start

### ML-KEM-768

```swift
import Foundation
import SwiftPQC

let recipient = try MLKEM768.PrivateKey()
let publicKey = try MLKEM768.PublicKey(rawRepresentation: recipient.publicKey.rawRepresentation)

let result = try publicKey.encapsulate()
let sharedSecret = try recipient.decapsulate(result.encapsulated)
assert(result.sharedSecret == sharedSecret)

// Compact 64-byte seed compatible with Apple CryptoKit's seedRepresentation:
if let seed = recipient.seedRepresentation {
    let restored = try MLKEM768.PrivateKey(seedRepresentation: seed, publicKey: publicKey)
    assert(restored.publicKey == publicKey)
}
```

### ML-DSA-65 (Pure External Interface)

```swift
import Foundation
import SwiftPQC

let signingKey = try MLDSA65.PrivateKey()
let verifyingKey = try MLDSA65.PublicKey(rawRepresentation: signingKey.publicKey.rawRepresentation)

let message = Data("hello post-quantum world".utf8)
let context = Data("app.example.v1".utf8)

let signature = try signingKey.signature(for: message, context: context)
let isValid = verifyingKey.isValidSignature(signature, for: message, context: context)
assert(isValid)
```

### Transitioning to Apple CryptoKit on OS 26+

Because `SwiftPQC` shares the `seedRepresentation` format (64 bytes for ML-KEM-768, 32 bytes for ML-DSA-65) and method shape with `CryptoKit`, apps can route OS 26+ devices to `CryptoKit` and older OS versions to `SwiftPQC` while exchanging raw public keys, seeds, ciphertexts, and signatures seamlessly:

```swift
#if canImport(CryptoKit)
import CryptoKit
#endif
import SwiftPQC

func signMessage(_ message: Data, seed32: Data, context: Data) throws -> Data {
    #if canImport(CryptoKit)
    if #available(iOS 26.0, macOS 26.0, *) {
        let key = try CryptoKit.MLDSA65.PrivateKey(seedRepresentation: seed32, publicKey: nil)
        return try key.signature(for: message, context: context)
    }
    #endif
    let key = try SwiftPQC.MLDSA65.PrivateKey(seedRepresentation: seed32)
    return try key.signature(for: message, context: context)
}
```

## Platform & Verification Matrix

Declared manifest floor: `swift-tools-version: 5.9`, `.iOS(.v16)`, `.macOS(.v13)` (64-bit platforms only).

| Target / Environment | Verification Status | Notes |
| --- | --- | --- |
| **macOS 27.2.1 (arm64, Xcode 27.2, Swift 6.4.2)** | Verified | Full NIST ACVP `v1.1.0.44` (195 cases), Apple CryptoKit bidirectional, OpenSSL 3.5.9 bidirectional, Swift 6 strict concurrency |
| **iOS Simulator (iPhone 18 Pro, iOS 27.3, Xcode 27.2)** | Verified | `xcodebuild test` (all suites passed: ACVP, boundary, CryptoKit interop, concurrency) |
| **iOS 18 / iOS 16 / macOS 13** | Manifest floor candidate (unverified on older runtimes locally) | Requires matching Xcode/CI runner or physical device verification before claiming verified status |
| **Linux (x86_64, `swift:6.0-noble` CI container)** | Verified (CI) | Full NIST ACVP `v1.1.0.44` (195 cases), boundary/concurrency tests, and consumer SPM smoke test; CryptoKit tests are `#if canImport(CryptoKit)` guarded |
| **watchOS, tvOS, visionOS, Mac Catalyst, 32-bit** | Unsupported / unverified in v0.1 | Core assumes 64-bit `Int` |

## Baseline Performance (Apple Silicon, macOS 27.2.1)

Measured via `PerformanceBenchmarkTests`:

| Operation | Release (`-c release`) | Debug (`-c debug`) |
| --- | ---: | ---: |
| ML-KEM-768 KeyGen | ~0.23 ms | ~9.20 ms |
| ML-KEM-768 Encapsulate | ~0.18 ms | ~5.99 ms |
| ML-KEM-768 Decapsulate | ~0.20 ms | ~8.18 ms |
| ML-DSA-65 KeyGen | ~1.14 ms | ~13.19 ms |
| ML-DSA-65 Sign | ~0.99 ms | ~47.76 ms |
| ML-DSA-65 Verify | ~0.14 ms | ~9.34 ms |

## App Store Export Compliance & Privacy Manifest

- **Export Compliance:** Unlike apps that rely solely on Apple's OS-provided `CryptoKit` / `Security` frameworks, shipping a third-party pure-Swift cryptographic implementation inside an iOS/macOS app may affect your App Store Connect encryption export compliance declaration (`ITSAppUsesNonExemptEncryption` / EAR). Review Apple's current encryption compliance documentation before App Store submission.
- **Privacy Manifest:** `SwiftPQC` bundles `Sources/SwiftPQC/PrivacyInfo.xcprivacy` declaring zero tracking and zero collected data.

## Documentation

- [docs/interfaces.md](docs/interfaces.md) — Complete public Swift API reference (`MLKEM768`, `MLDSA65`, `KEM`, `SharedSecret`, `SwiftPQCError`) and Apple CryptoKit wire mapping
- [docs/architecture.md](docs/architecture.md) — Module layout, ML-KEM-768 / ML-DSA-65 data flows, and trust boundaries
- [docs/assurance-case.md](docs/assurance-case.md) — Security claims, threat controls, verification evidence, and residual risks
- [UPSTREAM.md](UPSTREAM.md) — Pinned upstream commits (`leif-ibsen/SwiftKyber`, `SwiftDilithium`, `Digest`), verbatim SHA-256 checksums, and local patches
- [THIRD_PARTY_NOTICES.md](THIRD_PARTY_NOTICES.md) — Upstream MIT licenses and NIST ACVP attribution
- [docs/security.md](docs/security.md) — Threat model, API security contracts, constant-time & memory limitations
- [docs/testing.md](docs/testing.md) · [docs/regression-audit.md](docs/regression-audit.md) — NIST ACVP `v1.1.0.44`, Apple CryptoKit, OpenSSL 3.5+, and regression defect ledger
- [docs/compiler-warnings.md](docs/compiler-warnings.md) · [docs/hardening.md](docs/hardening.md) — `-warnings-as-errors` policy, pure-Swift safety, and ELF/Mach-O hardening checks
- [docs/builds.md](docs/builds.md) — Repeatable builds, signed tags, SLSA provenance, and clean-checkout SwiftPM checks
- [docs/scorecard.md](docs/scorecard.md) · [docs/best-practices-assessment.md](docs/best-practices-assessment.md) · [docs/best-practices-levels.md](docs/best-practices-levels.md) · [docs/security-alerts.md](docs/security-alerts.md)
- [SECURITY.md](SECURITY.md) · [GOVERNANCE.md](GOVERNANCE.md) · [CONTRIBUTING.md](CONTRIBUTING.md) · [CODE_OF_CONDUCT.md](CODE_OF_CONDUCT.md) · [ROADMAP.md](ROADMAP.md) · [CHANGELOG.md](CHANGELOG.md)

## License

MIT License — see [LICENSE](LICENSE) and [THIRD_PARTY_NOTICES.md](THIRD_PARTY_NOTICES.md).

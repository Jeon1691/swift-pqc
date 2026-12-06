# Testing and Verification

## 1. Automated Dependency & Header Gates

```sh
python3 scripts/check-source-headers.py
python3 scripts/check-no-deps.py
```

- `check-source-headers.py` verifies `Copyright` and `SPDX-License-Identifier:`
  on all first-party Swift, Python, shell, and YAML files while preserving
  upstream copyright notices under `Sources/SwiftPQC/Upstream/`.
- `check-no-deps.py` inspects `swift package show-dependencies --format json`,
  `Package.swift`, and every file under `Sources/SwiftPQC/` to guarantee zero
  external SwiftPM packages, zero C/Rust/binary targets, and zero forbidden
  imports (`CryptoKit`, `CommonCrypto`, `Security`, etc.).

## 2. Official NIST ACVP `v1.1.0.44` Test Vectors

`Tests/SwiftPQCTests/Vectors/` stores filtered ML-KEM-768 and ML-DSA-65 subsets
extracted from [`usnistgov/ACVP-Server`](https://github.com/usnistgov/ACVP-Server)
tag `v1.1.0.44` (commit `c719d09ba78c58c8a2083f0967c23fafb2e088bc`):

- **ML-KEM-768 (80 cases):** 25 KeyGen, 25 Encapsulation, 10 Decapsulation
  (including implicit rejection), 10 `encapsulationKeyCheck`, 10
  `decapsulationKeyCheck`.
- **ML-DSA-65 (115 cases):** 25 KeyGen (+ expanded-key reconstruction/validation),
  30 external pure SigGen (deterministic + hedged), 30 internal SigGen
  (deterministic + hedged), 15 external pure SigVer, 15 internal SigVer.

All source and extracted SHA-256 digests are recorded in
`Tests/SwiftPQCTests/Vectors/manifest.json` and can be reproduced with:

```sh
python3 scripts/extract-acvp-vectors.py /path/to/acvp-json-files
```

## 3. Running Tests Locally

### macOS / Linux (SwiftPM)

```sh
swift build -Xswiftc -strict-concurrency=complete
swift test -c release
swift test
```

### Standalone Consumer Package Check

```sh
(cd Examples/SwiftPQCConsumer && swift run -c release)
```

### iOS Simulator (`xcodebuild`)

`swift test` runs on the macOS host only. To verify the iOS target on a
simulator (replace the destination name with an installed simulator):

```sh
xcodebuild test \
  -scheme SwiftPQC \
  -destination 'platform=iOS Simulator,name=iPhone 16'
```

## 4. Cross-Implementation Interoperability

- **Apple CryptoKit (`CryptoKitInteropTests.swift`):** Guarded with
  `#if canImport(CryptoKit)` and `@available(macOS 26.0, iOS 26.0, *)` so Linux
  and older macOS builds compile and skip cleanly. Verifies bidirectional seed
  derivation, ML-KEM-768 encapsulation/decapsulation + implicit-rejection parity,
  and ML-DSA-65 signing/verification with empty and non-empty `context` strings.
- **OpenSSL 3.5+ (`OpenSSLInteropTests.swift`):** Automatically detects OpenSSL
  3.5+ (or honors `SWIFTPQC_OPENSSL_BIN`) and skips if unavailable. Verifies
  bidirectional ML-KEM-768 and ML-DSA-65 (with `context-string`) interoperability
  via standard SPKI DER public keys.

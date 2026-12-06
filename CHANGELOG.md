# Changelog

All notable changes to `SwiftPQC` are documented in this file.

The format is based on [Keep a Changelog](https://keepachangelog.com/en/1.1.0/),
and this project adheres to [Semantic Versioning](https://semver.org/spec/v2.0.0.html).
During `0.x`, minor versions (`0.x.0`) may include breaking API changes; patch
versions (`0.x.y`) are reserved for bug fixes and security patches.

## [Unreleased]

### Changed
- CI: OpenSSL 3.5+ is installed on macOS and interop tests fail (instead of skipping) when `SWIFTPQC_REQUIRE_INTEROP=1`; a `macos-26` job requires CryptoKit interop via `SWIFTPQC_REQUIRE_CRYPTOKIT_INTEROP=1`.
- Release workflow now gates on tag ancestry of `main`, tag signature verification, warnings-as-errors macOS build, full tests, and a Linux container test run.
- Linux CI containers are pinned by `@sha256:` digest; added a Swift 5.10 job for the `swift-tools-version: 5.9` floor.
- Swift 6 strict-concurrency job now builds the test targets as well.
- Fuzzing builds with AddressSanitizer, adds a weekly 600-second run and crash artifact upload, and covers decapsulation and signing with keys parsed from input; removed the unused `Fuzz/Package.swift`.
- Fixed scorecard workflow condition and action version comment; README no longer hard-codes test counts.

## [0.1.0-alpha.1] — 2026-12-06

### Added
- Pure-Swift, zero-dependency `SwiftPQC` library target supporting:
  - `MLKEM768` (FIPS 203): key generation, 64-byte `seedRepresentation` (`d || z`) and 2,400-byte `expandedRepresentation` import/export, encapsulation, decapsulation with implicit rejection, and §7.2 / §7.3 input checks.
  - `MLDSA65` (FIPS 204, pure external interface `0x00 || len(ctx) || ctx || M`): key generation, 32-byte `seedRepresentation` (`ξ`) and 4,032-byte `expandedRepresentation` import/export with `s1`/`s2`/`t0`/`tr` consistency validation, hedged signing, and verification with optional `context` (`0...255` bytes).
  - `KEM.EncapsulationResult`, `SharedSecret` (constant-time `Equatable`, `<redacted>` description, `deinit` best-effort wipe), and `SwiftPQCError`.
  - Apple Privacy Manifest (`Sources/SwiftPQC/PrivacyInfo.xcprivacy`).
- Ported pure-Swift upstream cores from `leif-ibsen/SwiftKyber` (3.5.0), `leif-ibsen/SwiftDilithium` (3.6.0), and `leif-ibsen/Digest` (1.13.0 SHA3/SHAKE subset) with thread-safety fix (localized hash instances in `Kyber`), cross-platform `SystemRandomNumberGenerator`, branchless constant-time implicit rejection selection, and division-free `Kyber.Compress`.
- Verification suite covering 195 official NIST ACVP `v1.1.0.44` ML-KEM-768 and ML-DSA-65 vectors, Apple CryptoKit bidirectional interoperability (macOS 26+ / iOS 26+), OpenSSL 3.5+ bidirectional interoperability, security boundary tests, concurrency stress tests, and a standalone SwiftPM consumer example (`Examples/SwiftPQCConsumer`).
- Supply-chain and governance baseline modeled on `Jeon1691/clipsync` (SPDX header check, zero-dependency CI lint, SHA-pinned GitHub Actions, OpenSSF Scorecard workflow, signed commits/tags).

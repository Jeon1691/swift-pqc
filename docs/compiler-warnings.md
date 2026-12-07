# Compiler Warning Policy and Review

This document records compiler warning enforcement for `SwiftPQC`, addressing
the OpenSSF Best Practices `warnings`, `warnings_fixed`, and `warnings_strict`
criteria.

## Enforced Compiler Flags

`SwiftPQC` treats Swift compiler warnings as errors in continuous integration
across both macOS and Linux toolchains:

- **Strict concurrency + warnings-as-errors (macOS & Linux CI, `.github/workflows/ci.yml`):**
  ```sh
  swift build --only-use-versions-from-resolved-file \
    -Xswiftc -strict-concurrency=complete \
    -Xswiftc -warnings-as-errors
  ```
- **Swift 6 language mode + complete strict concurrency + warnings-as-errors, library and tests (`.github/workflows/security.yml`):**
  ```sh
  swift build --only-use-versions-from-resolved-file --build-tests \
    -Xswiftc -swift-version -Xswiftc 6 \
    -Xswiftc -strict-concurrency=complete \
    -Xswiftc -warnings-as-errors
  ```
- **Test targets (local verification):**
  ```sh
  swift test --only-use-versions-from-resolved-file -Xswiftc -warnings-as-errors
  ```

## Current Warning Count

As verified on **2026-12-06** across all 28 library Swift files under
`Sources/SwiftPQC/` and all test files under `Tests/SwiftPQCTests/`:

| Target / Mode | Swift Compiler Warnings | Status |
| --- | ---: | --- |
| `SwiftPQC` (Swift 5.9 tools mode, `-strict-concurrency=complete -warnings-as-errors`) | `0` | Enforced in CI (macOS + Linux) |
| `SwiftPQC` (Swift 6 language mode, `-swift-version 6 -warnings-as-errors`) | `0` | Enforced in CI |
| `SwiftPQCTests` (`-warnings-as-errors`) | `0` | Verified locally |
| `SwiftPQCFuzz` (`swiftc -O -parse-as-library -sanitize=fuzzer` on Linux) | `0` | Verified in CI |

Note: When `-Xswiftc -swift-version -Xswiftc 6` overrides the package manifest's
Swift 5.9 tools mode, SwiftPM prints an informational driver note
(`warning: language mode was overridden by extra Swift flags...`); this is a
SwiftPM CLI diagnostic rather than a source-code compiler warning, and
`swiftc` emits zero warnings across all 28 core source files.

## Policy for New Diagnostics

- Contributors must fix new compiler and strict-concurrency warnings before a
  pull request can merge.
- Blanket warning suppression flags are prohibited. Any narrow future exception
  (for example, toolchain-specific deprecations across supported Swift versions)
  must be scoped to the affected declaration and recorded in this document.

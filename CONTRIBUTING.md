# Contributing to SwiftPQC

Use [GitHub issues](https://github.com/Jeon1691/swift-pqc/issues) for bug
reports, enhancement proposals, and compatibility questions. Reports and code
comments in English are welcome. Search existing issues and pull requests before
opening a new discussion. Include the `SwiftPQC` version, Swift/Xcode version,
OS/architecture, reproduction steps, and synthetic inputs only.

For vulnerabilities, use the private reporting process in
[SECURITY.md](SECURITY.md). Keep real user keys, seeds, recovery phrases, and
sensitive payloads out of issues, logs, and test fixtures.

## Propose a Change

1. Fork the repository and create a branch from `main`.
2. Keep the change focused. For public API, serialization, or upstream-patch
   changes, describe compatibility impact in an issue or draft PR first.
3. Open a pull request against `main`. Explain the problem, behavior change,
   verification results, any untested platforms, and remaining limitations.
4. Keep commits cryptographically signed and verified by GitHub. Register your
   public signing key under GitHub **Signing Keys** and use a verified commit
   identity. See [docs/builds.md](docs/builds.md).

Contributions are made under the [MIT license](LICENSE-MIT). Project roles are
described in [GOVERNANCE.md](GOVERNANCE.md). Follow
[CODE_OF_CONDUCT.md](CODE_OF_CONDUCT.md).

## Build and Check Locally

Requires Swift 5.9 or newer (64-bit macOS or Linux). Optionally install the
pre-commit hook:

```sh
git config core.hooksPath .githooks
```

Run the full local verification suite from the repository root:

```sh
python3 scripts/check-source-headers.py
python3 scripts/check-no-deps.py
swift format lint --strict --configuration .swift-format \
  Sources/SwiftPQC/*.swift \
  Tests/SwiftPQCTests/*.swift \
  Fuzz/Sources/SwiftPQCFuzz/FuzzTarget.swift \
  Examples/SwiftPQCConsumer/Sources/SwiftPQCConsumer/main.swift
swift build --only-use-versions-from-resolved-file -Xswiftc -strict-concurrency=complete -Xswiftc -warnings-as-errors
swift test -c release
swift test
./scripts/check-repeatable-build.sh
(cd Examples/SwiftPQCConsumer && swift run -c release)
```

On macOS with Xcode installed, also run the iOS Simulator test suite:

```sh
xcodebuild test -scheme SwiftPQC -destination 'platform=iOS Simulator,name=iPhone 16'
```

See [docs/testing.md](docs/testing.md) for NIST ACVP vector regeneration,
Apple CryptoKit interoperability, and OpenSSL 3.5+ cross-verification.

## Coding Standards

First-party Swift code follows the [Swift API Design Guidelines](https://www.swift.org/documentation/api-design-guidelines/)
and the repository [`.swift-format`](.swift-format) configuration (4-space
indentation, 120-character line limit, `NeverUseForceTry`, `DoNotUseSemicolons`,
`AlwaysUseLowerCamelCase`). Vendored MIT upstream files under
`Sources/SwiftPQC/Upstream/` preserve original upstream formatting to keep
audit diffs minimal.

Formatting and style compliance are enforced automatically on every pull request
and push to `main` via `swift format lint --strict --configuration .swift-format`
in `.github/workflows/ci.yml`, alongside `-warnings-as-errors`,
`scripts/check-source-headers.py`, `scripts/check-no-deps.py`, CodeQL, and
SonarQube Cloud.

## Requirements for Accepted Changes

- Preserve the **zero-dependency pure-Swift** core contract: `Sources/SwiftPQC/`
  must not introduce external SwiftPM dependencies, C/Rust/binary targets, or
  `CryptoKit` / `CommonCrypto` / `Security` imports.
- Keep first-party source/script/workflow copyright + SPDX headers valid
  (`python3 scripts/check-source-headers.py`), while preserving original
  upstream notices in `Sources/SwiftPQC/Upstream/`.
- Record any change to `Sources/SwiftPQC/Upstream/` in [UPSTREAM.md](UPSTREAM.md)
  and keep upstream imports cleanly separated from local porting patches.
- Keep compiler and strict-concurrency warnings at zero (`-warnings-as-errors` is enforced in CI; see [docs/compiler-warnings.md](docs/compiler-warnings.md)).
- Add automated regression tests covering both valid and malformed/boundary
  inputs (never using real private keys or sensitive material).
- Update `CHANGELOG.md` and documentation whenever public APIs, key formats, or
  verified platform matrices change.

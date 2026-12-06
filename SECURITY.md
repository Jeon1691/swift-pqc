# Security Policy

## Supported Versions

Security fixes are applied to the latest release and the `main` branch. Upgrade
to the latest release before reporting a vulnerability.

> **Important:** `SwiftPQC` v0.1 is an **unaudited pre-release** pure-Swift
> implementation. It does not hold FIPS 140-3 module validation, has not
> undergone an independent cryptographic audit, and is not recommended for
> production keys or high-value assets until independently audited.

## Reporting a Vulnerability

Please [report vulnerabilities privately using GitHub Security Advisories](https://github.com/Jeon1691/swift-pqc/security/advisories/new).
Include the affected version, reproduction steps, expected impact, and any
suggested mitigation. Do **not** include real user keys, recovery phrases, or
production secrets in reports or public issues.

If private reporting is unavailable, [open an issue requesting a private contact](https://github.com/Jeon1691/swift-pqc/issues/new)
without publishing vulnerability details or sensitive material.

See the [security model](docs/security.md) for trust boundaries, pure-Swift
side-channel/memory limitations, and FIPS 203/204 input-handling contracts, and
[GitHub Security Advisories](https://github.com/Jeon1691/swift-pqc/security/advisories)
for published advisories.

## Response and Disclosure

The security contact in [GOVERNANCE.md](GOVERNANCE.md) handles reports privately:

1. Acknowledge receipt, request missing reproduction details, and open a private
   discussion. This project is operated by a sole maintainer; this policy does
   not promise continuous monitoring or an unverified response SLA.
2. Reproduce against supported versions, identify affected releases and trust
   boundaries, assess impact/severity, and evaluate mitigations (including
   checking whether upstream `SwiftKyber`, `SwiftDilithium`, or `Digest` is also
   affected). Keep exploit details and reporter identity private during
   coordination.
3. Develop a focused fix and regression test; run the full NIST ACVP, boundary,
   interoperability, and zero-dependency checks; and prepare upgrade guidance.
4. Coordinate disclosure timing with the reporter where possible, publish a
   patched release and a GitHub Security Advisory (GHSA / CVE when applicable),
   and state affected versions, remediation, and remaining limitations.
5. Credit reporters in the advisory and release notes using their preferred name
   or handle unless anonymity is requested.

## Upgrading and Migrating to Apple CryptoKit

Upgrade consumers by bumping the pinned version tag in `Package.swift` and
running `swift package update`. For apps targeting iOS 26 / macOS 26 or newer,
migrate production key operations to Apple's native `CryptoKit` (`MLKEM768` /
`MLDSA65`, or `SecureEnclave` hardware-backed keys) while preserving wire
compatibility via `seedRepresentation` and `rawRepresentation`.

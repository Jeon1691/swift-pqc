# OpenSSF Best Practices Passing Assessment Worksheet

Reviewed on **2026-12-06** against the official
[OpenSSF Best Practices Passing criteria](https://www.bestpractices.dev/en/criteria/0?details=true&rationale=true)
for `Jeon1691/swift-pqc` (`v0.1.0-alpha.1`, commit `da47557` and this documentation
commit).

## Registration State and Prepared Project Data

[Project 17551](https://www.bestpractices.dev/en/projects/17551) was registered
for `https://github.com/Jeon1691/swift-pqc` on **2026-12-06**. Proposed answers
for all objective Passing criteria are mirrored in root
[`.bestpractices.json`](../.bestpractices.json) so `bestpractices.dev` can
auto-populate the Passing form for maintainer review (leaving personal
attestations `know_secure_design` and `know_common_errors` as `?` for direct
maintainer selection). Do not display an OpenSSF Best Practices badge in
`README.md` until [project 17551](https://www.bestpractices.dev/en/projects/17551)
reports **Passing**.

| Form Field | Prepared Value / Evidence |
| --- | --- |
| Project name | `SwiftPQC` |
| Description | Pure-Swift, zero-dependency SwiftPM package implementing NIST FIPS 203 (ML-KEM-768) and FIPS 204 (Pure ML-DSA-65) with a `Data`/`DataProtocol` API aligned with Apple CryptoKit for older Apple OS versions and Linux. |
| Homepage URL | `https://github.com/Jeon1691/swift-pqc` |
| Repository URL | `https://github.com/Jeon1691/swift-pqc` |
| License | `MIT` (`https://github.com/Jeon1691/swift-pqc/blob/main/LICENSE`) |
| Implementation languages | `Swift` (library, tests, fuzz harness); `Python` (CI policy/ACVP/coverage helper scripts). |
| Public issue tracker | `https://github.com/Jeon1691/swift-pqc/issues` |
| Contribution guide | `https://github.com/Jeon1691/swift-pqc/blob/main/CONTRIBUTING.md` |
| Vulnerability reporting | `https://github.com/Jeon1691/swift-pqc/blob/main/SECURITY.md` |
| Releases | `https://github.com/Jeon1691/swift-pqc/releases` (`v0.1.0-alpha.1` published with GPG-signed tag, `.sha256`, and Sigstore SLSA `.sigstore.json`) |
| CPE / optional identifiers | Leave unset unless an official CPE is assigned. |

## How to Use This Worksheet

The [OpenSSF Best Practices badge rules](https://www.bestpractices.dev/en/criteria_discussion#achieving-a-badge)
require every **MUST / MUST NOT** criterion to be satisfied, every **SHOULD**
criterion to be satisfied or justified if unmet, and every **SUGGESTED**
criterion to be considered. Single-maintainer projects are explicitly supported
at Passing level.

## Basics

| Criterion ID | Level | Candidate Answer & Public Evidence / Justification |
| --- | --- | --- |
| `description_good` | MUST | **Met** — `https://github.com/Jeon1691/swift-pqc/blob/main/README.md` explains purpose, FIPS 203/204 scope, non-goals, Apple CryptoKit comparison, and platform verification status. |
| `interact` | MUST | **Met** — `README.md` provides SwiftPM installation and quick-start examples; `https://github.com/Jeon1691/swift-pqc/blob/main/CONTRIBUTING.md` explains how to report issues and submit pull requests. |
| `contribution` | MUST | **Met** — `https://github.com/Jeon1691/swift-pqc/blob/main/CONTRIBUTING.md` describes forking, branching, signed PRs, CI verification, and review expectations. |
| `contribution_requirements` | SHOULD | **Met** — `CONTRIBUTING.md` specifies zero-dependency rules, SPDX headers, `UPSTREAM.md` tracking, regression tests, warning checks, and changelog updates. |
| `floss_license` | MUST | **Met** — MIT License (`https://github.com/Jeon1691/swift-pqc/blob/main/LICENSE` and `LICENSE-MIT`); all vendored upstream files are MIT (`THIRD_PARTY_NOTICES.md`). |
| `floss_license_osi` | SUGGESTED | **Met** — MIT is an OSI-approved license (`https://opensource.org/license/mit`). |
| `license_location` | MUST | **Met** — Standard root-level `LICENSE` and `LICENSE-MIT` files (`https://github.com/Jeon1691/swift-pqc/blob/main/LICENSE`). |
| `documentation_basics` | MUST | **Met** — `README.md` covers installation, ML-KEM-768 / ML-DSA-65 usage, and CryptoKit migration; `docs/security.md`, `docs/testing.md`, and `docs/builds.md` document security boundaries, testing, and release verification. |
| `documentation_interface` | MUST | **Met** — `https://github.com/Jeon1691/swift-pqc/blob/main/docs/interfaces.md` documents every public type, initializer, method, byte length, error case, `Sendable`/redaction contract, and CryptoKit mapping, verified directly against `Sources/SwiftPQC/*.swift`. |
| `sites_https` | MUST | **Met** — GitHub repository, releases, documentation, and SonarQube Cloud project all use HTTPS. |
| `discussion` | MUST | **Met** — Public searchable GitHub Issues (`https://github.com/Jeon1691/swift-pqc/issues`) and Pull Requests (`https://github.com/Jeon1691/swift-pqc/pulls`). |
| `english` | SHOULD | **Met** — All documentation, source comments, and contribution instructions are in English, and `CONTRIBUTING.md` explicitly welcomes English reports and code comments. |
| `maintained` | MUST | **Met** — Actively developed and released (`v0.1.0-alpha.1` on 2026-12-06) with automated CI, Dependabot weekly updates, CodeQL, SonarQube, and fuzzing. |

## Change Control

| Criterion ID | Level | Candidate Answer & Public Evidence / Justification |
| --- | --- | --- |
| `repo_public` | MUST | **Met** — Public Git repository at `https://github.com/Jeon1691/swift-pqc`. |
| `repo_track` | MUST | **Met** — Full Git commit history tracks every change, author, GPG signature, and timestamp (`https://github.com/Jeon1691/swift-pqc/commits/main`). |
| `repo_interim` | MUST | **Met** — Interim commits and pull requests are public on `main` and PRs (`https://github.com/Jeon1691/swift-pqc/pulls`). |
| `repo_distributed` | SUGGESTED | **Met** — Uses Git, a distributed version control system. |
| `version_unique` | MUST | **Met** — Unique semantic release tags protected by immutable tag ruleset (`v0.1.0-alpha.1`). |
| `version_semver` | SUGGESTED | **Met** — Follows SemVer 2.0.0 (`CHANGELOG.md`), with pre-1.0 alpha identifier `0.1.0-alpha.1`. |
| `version_tags` | SUGGESTED | **Met** — GPG-signed annotated Git tags (`https://github.com/Jeon1691/swift-pqc/tags`). |
| `release_notes` | MUST | **Met** — Human-curated release notes in `docs/releases/v0.1.0-alpha.1.md` published to `https://github.com/Jeon1691/swift-pqc/releases/tag/v0.1.0-alpha.1`; `release.yml` enforces presence of `docs/releases/<tag>.md`. |
| `release_notes_vulns` | MUST | **N/A** — No publicly identified runtime vulnerabilities (CVEs/GHSAs) existed in `SwiftPQC` prior to or during `v0.1.0-alpha.1`; future security fixes will explicitly cite identifiers in release notes (`SECURITY.md`). |

## Reporting

| Criterion ID | Level | Candidate Answer & Public Evidence / Justification |
| --- | --- | --- |
| `report_process` | MUST | **Met** — `CONTRIBUTING.md` documents how to submit bug reports with version, toolchain, OS/arch, and synthetic reproducers to `https://github.com/Jeon1691/swift-pqc/issues`. |
| `report_tracker` | SHOULD | **Met** — GitHub Issues (`https://github.com/Jeon1691/swift-pqc/issues`). |
| `report_responses` | MUST | **Met** — Maintainer confirms no external bug reports have been received through any channel since repository creation (2026-12-06); public issue tracker has 0 unanswered reports. |
| `enhancement_responses` | SHOULD | **Met** — Maintainer confirms no external enhancement requests have been received since repository creation; public tracker has 0 unanswered enhancement issues. |
| `report_archive` | MUST | **Met** — GitHub Issues and PR discussions provide a public searchable archive (`https://github.com/Jeon1691/swift-pqc/issues`). |
| `vulnerability_report_process` | MUST | **Met** — `https://github.com/Jeon1691/swift-pqc/blob/main/SECURITY.md` documents private reporting steps, response workflow, and fallback procedure. |
| `vulnerability_report_private` | MUST | **Met** — GitHub Private Vulnerability Reporting is enabled and linked from `SECURITY.md` (`https://github.com/Jeon1691/swift-pqc/security/advisories/new`). |
| `vulnerability_report_response` | MUST | **Met** — No external vulnerability reports received in the past 6 months (verified `0` open advisories on 2026-12-06); `SECURITY.md` commits to private acknowledgment and remediation. |

## Quality

| Criterion ID | Level | Candidate Answer & Public Evidence / Justification |
| --- | --- | --- |
| `build` | MUST | **Met** — Reproducible SwiftPM build (`Package.swift`) verified in `.github/workflows/ci.yml` on macOS, iOS Simulator, and Linux. |
| `build_common_tools` | SUGGESTED | **Met** — Standard Swift Package Manager (`swift build`, `swift test`, `xcodebuild`). |
| `build_floss_tools` | SHOULD | **Met** — Builds and passes full ACVP/boundary/fuzz suites on Linux (`swift:6.0-noble`) using exclusively FLOSS Swift toolchain and Python 3. |
| `test` | MUST | **Met** — MIT-licensed automated test suite (`Tests/SwiftPQCTests/`) covering 195 NIST ACVP `v1.1.0.44` vectors, security boundary tests, concurrency tests, Apple CryptoKit interop, and OpenSSL 3.5+ interop. |
| `test_invocation` | SHOULD | **Met** — Standard `swift test` / `swift test -c release` invocation. |
| `test_most` | SUGGESTED | **Met** — Measured **93.4% line coverage** on `Sources/SwiftPQC/` via SwiftPM `llvm-cov` uploaded to SonarQube Cloud (`https://sonarcloud.io/project/overview?id=Jeon1691_swift-pqc`). |
| `test_continuous_integration` | SUGGESTED | **Met** — `.github/workflows/ci.yml`, `security.yml`, `codeql.yml`, and `sonar.yml` run automatically on every PR and push to `main`. |
| `test_policy` | MUST | **Met** — `CONTRIBUTING.md` explicitly requires automated regression tests for valid and malformed/boundary inputs on new features and fixes. |
| `tests_are_added` | MUST | **Met** — Every major feature and security fix is accompanied by automated tests (for example, 195-case ACVP suite + boundary tests in `22ef9c7`, libFuzzer harness + seeds in PR #5, OpenSSL discovery refactor verified in PR #7). |
| `tests_documented_added` | SUGGESTED | **Met** — Documented in `CONTRIBUTING.md` ("Requirements for Accepted Changes") and `docs/testing.md`. |
| `warnings` | MUST | **Met** — Strict concurrency (`-strict-concurrency=complete`), Swift 6 mode (`-swift-version 6`), and `-warnings-as-errors` are enabled in CI (`.github/workflows/ci.yml`, `.github/workflows/security.yml`). |
| `warnings_fixed` | MUST | **Met** — Zero compiler warnings across all 28 library Swift files and all test targets; documented in `docs/compiler-warnings.md`. |
| `warnings_strict` | SUGGESTED | **Met** — `-Xswiftc -warnings-as-errors` is strictly enforced in CI (`docs/compiler-warnings.md`). |

## Security

| Criterion ID | Level | Candidate Answer & Public Evidence / Justification |
| --- | --- | --- |
| `know_secure_design` | MUST | **Verify / Maintainer confirmation** — Primary developer confirms familiarity with secure design principles (least privilege, fail-closed input validation, implicit rejection, zero-dependency minimal TCB, explicit threat modeling in `docs/security.md`). |
| `know_common_errors` | MUST | **Verify / Maintainer confirmation** — Primary developer confirms knowledge of common vulnerability classes relevant to cryptographic libraries and CI tooling (nonce reuse, non-canonical encodings, timing leaks / KyberSlash, memory exposure, path traversal, Actions injection). |
| `crypto_published` | MUST | **Met** — Implements published NIST standards exclusively: FIPS 203 (ML-KEM-768) and FIPS 204 (Pure ML-DSA-65) using FIPS 202 (SHA-3 / SHAKE). Unaudited pre-release status is prominently disclosed. |
| `crypto_call` | SHOULD | **N/A (or Unmet with justification)** — `SwiftPQC` *is* a pure-Swift cryptographic primitive library porting audited-reference-shape MIT upstream cores (`leif-ibsen/SwiftKyber`, `SwiftDilithium`, `Digest`) specifically for older Apple OS versions lacking native OS PQC APIs; `README.md` directs callers on iOS 26 / macOS 26+ to Apple's native `CryptoKit`. |
| `crypto_floss` | MUST | **Met** — Zero proprietary or closed-source cryptographic dependencies; all core and vendored code is MIT-licensed pure Swift (`UPSTREAM.md`, `THIRD_PARTY_NOTICES.md`, enforced by `scripts/check-no-deps.py`). |
| `crypto_keylength` | MUST | **Met** — ML-KEM-768 and ML-DSA-65 both target NIST Security Category 3 (~192-bit classical / quantum-resistant security), meeting modern key-length recommendations. |
| `crypto_working` | MUST | **Met** — No broken primitives (MD5, SHA-1, DES, RC4, ECB) are used; verified against 195 official NIST ACVP `v1.1.0.44` vectors plus bidirectional Apple CryptoKit and OpenSSL 3.5.9 interoperability tests. |
| `crypto_weaknesses` | SHOULD | **Met** — Applies branchless constant-time implicit rejection selection, division-free `Kyber.Compress` (KyberSlash mitigation), hedged ML-DSA signing, mandatory FIPS 203 §7.2/§7.3 and FIPS 204 hint/key checks; documents pure-Swift ARC/compiler side-channel limits honestly in `docs/security.md`. |
| `crypto_pfs` | SHOULD | **N/A** — `SwiftPQC` is a cryptographic primitive library rather than a network transport protocol; callers achieve forward secrecy by generating ephemeral `MLKEM768.PrivateKey()` instances per session. |
| `crypto_password_storage` | MUST | **N/A** — `SwiftPQC` does not store user passwords or operate an authentication database. |
| `crypto_random` | MUST | **Met** — All random key generation, KEM encapsulation, and hedged ML-DSA signing use Swift's OS-backed CSPRNG (`SystemRandomNumberGenerator`). Deterministic hooks are `internal` for KAT tests only. |
| `delivery_mitm` | MUST | **Met** — Source repository, SwiftPM Git fetches, and GitHub Release downloads are served exclusively over HTTPS. |
| `delivery_unsigned` | MUST | **Met** — Release tags are GPG-signed (`docs/keys/allowed_signers`, `docs/builds.md`), and `v0.1.0-alpha.1` attaches `.sha256` digests and Sigstore SLSA provenance (`.sigstore.json`) over HTTPS. |
| `vulnerabilities_fixed_60_days` | MUST | **Met** — Zero unpatched known vulnerabilities (0 Dependabot alerts, 0 SonarCloud vulnerabilities, 0 external advisories; all 6 initial SonarCloud findings and 2 Dependabot PRs resolved on 2026-12-06 prior to `v0.1.0-alpha.1`). |
| `vulnerabilities_critical_fixed` | SHOULD | **Met** — No unpatched critical vulnerabilities; zero external runtime dependencies eliminate transitive CVE exposure (`scripts/check-no-deps.py`). |
| `no_leaked_credentials` | MUST | **Met** — GitHub Secret Scanning & Push Protection enabled with `0` open alerts; `gitleaks v8.30.1` scanned all 19 commits (3.02 MB) on 2026-12-06 and confirmed `0` real credentials (only 2 regex false positives on Swift type annotations `MLKEM768.PrivateKey` / `MLDSA65.PrivateKey` in `FuzzTarget.swift`). |

## Analysis

| Criterion ID | Level | Candidate Answer & Public Evidence / Justification |
| --- | --- | --- |
| `static_analysis` | MUST | **Met** — GitHub CodeQL (`swift`, `python`, `actions` via `.github/workflows/codeql.yml`) and SonarQube Cloud (`.github/workflows/sonar.yml`) run automatically before releases and on every PR/`main` push. |
| `static_analysis_common_vulnerabilities` | SUGGESTED | **Met** — CodeQL security queries (`codeql/swift-queries`, `python`, `actions`) and SonarQube Cloud security/taint rules scan for common vulnerability classes (CWE). |
| `static_analysis_fixed` | MUST | **Met** — All 6 SonarQube Cloud vulnerabilities and 8 first-party code smells were remediated in PR #7 (`0` open SonarQube issues, Quality Gate `OK`, `0` CodeQL alerts on `main` @ `da47557`). |
| `static_analysis_often` | SUGGESTED | **Met** — Both CodeQL and SonarQube Cloud execute on every pull request and push to `main` (plus weekly CodeQL schedule). |
| `dynamic_analysis` | SUGGESTED | **Met** — Standalone Swift `libFuzzer` target (`Fuzz/Sources/SwiftPQCFuzz/FuzzTarget.swift`) exercises all untrusted parsers on every PR, `main` push, and weekly schedule (`.github/workflows/security.yml`). |
| `dynamic_analysis_unsafe` | SUGGESTED | **N/A (with note)** — `SwiftPQC` is 100% memory-safe pure Swift with zero C/C++/Rust code (`scripts/check-no-deps.py`), and `libFuzzer` executes all untrusted-input parsing paths under Swift runtime bounds/overflow checks. |
| `dynamic_analysis_enable_assertions` | SUGGESTED | **Met** — Debug test runs (`swift test`) enable Swift `assert` and `precondition` checks, and Release/libFuzzer builds preserve Swift bounds, integer-overflow, and `precondition` traps. |
| `dynamic_analysis_fixed` | MUST | **Met** — Zero crashes or unpatched exploitable dynamic-analysis findings across `libFuzzer` runs and the full test suite. |

## Registration and Submission Steps

1. Sign in with GitHub (`Jeon1691`) at [https://www.bestpractices.dev/en/projects/new](https://www.bestpractices.dev/en/projects/new) and register `https://github.com/Jeon1691/swift-pqc`.
2. Fill the Passing criteria form using the verified URLs and justifications in the tables above (personally confirming `know_secure_design`, `know_common_errors`, and reporting-history answers).
3. Verify the saved public entry at `https://www.bestpractices.dev/en/projects/<PROJECT_ID>` reports **Passing (100%)**.
4. Once Passing is confirmed on `bestpractices.dev`, record `<PROJECT_ID>` in `docs/scorecard.md` and add the dynamic OpenSSF Best Practices badge to `README.md`.

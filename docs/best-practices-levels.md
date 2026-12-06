# OpenSSF Best Practices: Silver and Gold Register

Reviewed on **2026-12-06** against the official
[Silver](https://www.bestpractices.dev/en/criteria/1?details=true&rationale=true)
and [Gold](https://www.bestpractices.dev/en/criteria/2?details=true&rationale=true)
criteria for `Jeon1691/swift-pqc`. This register covers all **55 Silver** and
**23 Gold** criteria. The [public project 17551 entry](https://www.bestpractices.dev/en/projects/17551)
is authoritative for earned badges (**Silver 100%** earned on **2026-12-06**,
`achieved_silver_at: 2026-12-06T12:41:00Z`, `tiered_percentage: 230`). The dynamic
badge in `README.md` automatically displays the highest level actually earned.
Gold is **not** claimed.

## Remaining Work for Gold

- **People & Governance (`bus_factor`, `contributors_unassociated`, `two_person_review`):**
  `SwiftPQC` is currently operated by a single human maintainer (`Jeon1691`).
  Bots and AI review tools (Devin Review, CodeQL, SonarQube) assist quality but
  do not count as additional independent human maintainers, unrelated
  contributors, or two-person human reviewers.
- **Branch coverage (`test_branch_coverage80`) & independent dual-environment
  reproducibility (`build_reproducible`):** Current CI enforces `>= 80%` line
  coverage (`93.3%` measured) and bit-for-bit repeatable single-environment
  Linux builds (`scripts/check-repeatable-build.sh`). Gold branch-coverage
  gating and independent dual-environment reconstruction remain future work.

## Silver: All 55 Criteria

| Criterion | Level | Status and Public Evidence |
| --- | --- | --- |
| `achieve_passing` | MUST | **Met** — [Project 17551](https://www.bestpractices.dev/en/projects/17551) earned Passing (100%) on 2026-12-06. |
| `contribution_requirements` | MUST | **Met** — [CONTRIBUTING.md](../CONTRIBUTING.md) specifies coding standards, zero-dependency policy, SPDX notices, `-warnings-as-errors`, regression tests, and review expectations. |
| `dco` | SHOULD | **Unmet** — Commits are GPG-signed rather than carrying historical `Signed-off-by:` DCO trailers; historical commits will not be rewritten to manufacture DCO sign-offs. |
| `governance` | MUST | **Met** — [GOVERNANCE.md](../GOVERNANCE.md) documents project decision-making, maintainer authority, dispute resolution, and MIT licensing rights. |
| `code_of_conduct` | MUST | **Met** — [CODE_OF_CONDUCT.md](../CODE_OF_CONDUCT.md) defines community standards, reporting, and enforcement. |
| `roles_responsibilities` | MUST | **Met** — [GOVERNANCE.md](../GOVERNANCE.md) explicitly assigns maintainer, release manager, security contact, conduct contact, and contributor responsibilities. |
| `access_continuity` | MUST | **Met** — On 2026-12-06 the maintainer personally confirmed in [project 17551](https://www.bestpractices.dev/en/projects/17551) that an emergency custodian, necessary administrative access and legal rights, and recovery procedures are established privately to resume issue management, merging, and releases within one week if incapacitated ([GOVERNANCE.md](../GOVERNANCE.md)). |
| `bus_factor` | SHOULD | **Unmet** — Solo human maintainer (`Jeon1691`); bots and AI tools do not count as a second maintainer ([GOVERNANCE.md](../GOVERNANCE.md)). |
| `documentation_roadmap` | MUST | **Met** — [ROADMAP.md](../ROADMAP.md) documents the 12-month horizon (December 2026 – December 2027), explicit non-goals, and concrete small contributor tasks. |
| `documentation_architecture` | MUST | **Met** — [docs/architecture.md](architecture.md) documents module layout, ML-KEM-768 / ML-DSA-65 data flows, OS CSPRNG boundary, trust boundaries, and out-of-scope boundaries. |
| `documentation_security` | MUST | **Met** — [docs/security.md](security.md) documents API security contracts, FIPS 203/204 input validation, implicit rejection, constant-time mitigations, and pure-Swift memory limitations. |
| `documentation_quick_start` | MUST | **Met** — [README.md](../README.md) provides SwiftPM installation, ML-KEM-768 and ML-DSA-65 quick-start snippets, and Apple CryptoKit migration examples. |
| `documentation_current` | MUST | **Met** — All docs, API reference, release notes, and verification matrices match `v0.1.0-alpha.1` and `main`; [CONTRIBUTING.md](../CONTRIBUTING.md) requires keeping docs current with API changes. |
| `documentation_achievements` | MUST | **Met** — [README.md](../README.md) links the earned OpenSSF Best Practices badge (`#17551`), OpenSSF Scorecard, CI status, and published releases without claiming unearned tiers. |
| `accessibility_best_practices` | SHOULD | **N/A** — `SwiftPQC` is a headless Swift cryptographic library with no graphical, web, or interactive user interface. |
| `internationalization` | SHOULD | **N/A** — `SwiftPQC` is a programmatic Swift library exposing typed `SwiftPQCError` enum cases with no user-facing localized UI strings. |
| `sites_password_security` | MUST | **Met** — Repository, documentation, issues, and releases are hosted on GitHub (explicitly accepted by this criterion); no separate project-operated password database exists. |
| `maintenance_or_update` | MUST | **Met** — [SECURITY.md](../SECURITY.md) defines supported versions, SwiftPM upgrade instructions, Apple CryptoKit migration guidance, and disclosure workflow. |
| `report_tracker` | MUST | **Met** — Public GitHub Issues (`https://github.com/Jeon1691/swift-pqc/issues`), linked from [CONTRIBUTING.md](../CONTRIBUTING.md). |
| `vulnerability_report_credit` | MUST | **N/A** — Zero external vulnerability reports have been received since repository creation (2026-12-06); [SECURITY.md](../SECURITY.md) commits to crediting future reporters unless anonymity is requested. |
| `vulnerability_response_process` | MUST | **Met** — [SECURITY.md](../SECURITY.md) defines private receipt, triage, reproduction, patching, coordinated disclosure, GHSA/CVE publication, and reporter credit. |
| `coding_standards` | MUST | **Met** — [CONTRIBUTING.md](../CONTRIBUTING.md) defines Swift API Design Guidelines and repository [`.swift-format`](../.swift-format) rules for first-party Swift code. |
| `coding_standards_enforced` | MUST | **Met** — `swift format lint --strict --configuration .swift-format`, `-warnings-as-errors`, `scripts/check-source-headers.py`, `scripts/check-no-deps.py`, CodeQL, and SonarQube Cloud are enforced automatically in CI. |
| `build_standard_variables` | MUST | **Met** — SwiftPM build flags and environment overrides (`-c`, `--scratch-path`, `-Xswiftc`, `-Xcc`, `SDKROOT`, `SWIFT_EXEC`) are documented in [docs/builds.md](builds.md) (no GNU Make `CFLAGS` overrides apply). |
| `build_preserve_debug` | SHOULD | **Met** — Debug builds preserve DWARF debug info by default; Release debug symbol preservation (`-Xswiftc -g`) is documented in [docs/builds.md](builds.md). |
| `build_non_recursive` | MUST | **Met** — Single root `Package.swift` SwiftPM manifest defines a flat, non-recursive build graph ([docs/builds.md](builds.md)). |
| `build_repeatable` | MUST | **Met** — [scripts/check-repeatable-build.sh](../scripts/check-repeatable-build.sh) compiles `SwiftPQC.o` and `libSwiftPQC.a` twice from independent clean `git archive` source trees and verifies bit-for-bit SHA-256 identity in Linux CI (`.github/workflows/security.yml`). |
| `installation_common` | MUST | **Met** — Consumed via standard Swift Package Manager `.package(url:..., from:)` dependency ([README.md](../README.md)). |
| `installation_standard_variables` | MUST | **N/A** — Source-only SwiftPM library with no filesystem install prefix (`PREFIX`/`DESTDIR`) or install script ([docs/builds.md](builds.md)). |
| `installation_development_quick` | MUST | **Met** — Standard `git clone` followed by `swift test` builds and verifies the package immediately ([CONTRIBUTING.md](../CONTRIBUTING.md)). |
| `external_dependencies` | MUST | **Met** — Zero external SwiftPM dependencies (enforced by [scripts/check-no-deps.py](../scripts/check-no-deps.py)); all vendored MIT upstream files, pinned commit SHAs, and SHA-256 hashes are listed in [UPSTREAM.md](../UPSTREAM.md) and [THIRD_PARTY_NOTICES.md](../THIRD_PARTY_NOTICES.md). |
| `dependency_monitoring` | MUST | **Met** — Weekly `.github/dependabot.yml`, GitHub Dependabot vulnerability alerts, `scripts/check-no-deps.py` CI gate, and monthly manual upstream tracking documented in [UPSTREAM.md](../UPSTREAM.md) and [docs/security-alerts.md](security-alerts.md). |
| `updateable_reused_components` | MUST | **Met** — Zero runtime packages; vendored MIT upstream cores live in isolated directories (`Sources/SwiftPQC/Upstream/{Digest,SwiftKyber,SwiftDilithium}`) with minimal documented patch diffs in [UPSTREAM.md](../UPSTREAM.md) so each component can be updated cleanly. |
| `interfaces_current` | SHOULD | **Met** — Clean under Swift 5.9 (`-strict-concurrency=complete -warnings-as-errors`) and Swift 6 language mode with zero deprecation warnings ([docs/compiler-warnings.md](compiler-warnings.md)). |
| `automated_integration_testing` | MUST | **Met** — CI executes standalone `Examples/SwiftPQCConsumer` SwiftPM integration tests, 195 NIST ACVP vectors, iOS Simulator `xcodebuild test`, Linux `swift:6.0-noble` tests, Apple CryptoKit interop, and OpenSSL 3.5+ interop (`.github/workflows/ci.yml`). |
| `regression_tests_added50` | MUST | **Met** — 10/10 (100%) of recorded porting, concurrency, constant-time, validation, fuzzing, and tooling defects have automated regression tests documented in [docs/regression-audit.md](regression-audit.md). |
| `test_statement_coverage80` | MUST | **Met** — Linux CI measures **93.3% / 93.4%** line coverage across `Sources/SwiftPQC/` via SwiftPM `llvm-cov`, enforces a hard `>= 80.0%` gate in [scripts/llvm-cov-to-sonar.py](../scripts/llvm-cov-to-sonar.py), and publishes to SonarQube Cloud. |
| `test_policy_mandated` | MUST | **Met** — [CONTRIBUTING.md](../CONTRIBUTING.md) mandates automated regression tests for accepted changes. |
| `tests_documented_added` | MUST | **Met** — Documented in [CONTRIBUTING.md](../CONTRIBUTING.md) and [docs/testing.md](testing.md). |
| `warnings_strict` | MUST | **Met** — `-Xswiftc -warnings-as-errors` is enforced in `.github/workflows/ci.yml` (macOS + Linux) and `.github/workflows/security.yml` (Swift 6) with 0 warnings ([docs/compiler-warnings.md](compiler-warnings.md)). |
| `implement_secure_design` | MUST | **Met** — [docs/assurance-case.md](assurance-case.md) maps fail-closed validation, constant-time selection, division-free compression, OS CSPRNG hedging, redaction, `Sendable` isolation, and zero-dependency minimal TCB directly to source files and CI gates. |
| `crypto_weaknesses` | MUST | **Met** — Mitigates KyberSlash (division-free `Compress`), early-exit implicit rejection, non-canonical hints, and nonce reuse; documents pure-Swift ARC/compiler side-channel limits honestly in [docs/security.md](security.md). |
| `crypto_algorithm_agility` | SHOULD | **Unmet** — v0.1 intentionally fixes concrete NIST standards `MLKEM768` and `MLDSA65` with zero silent negotiation or fallback; future `MLKEM1024`/`MLDSA87` expansion is planned under explicit separate namespaces ([ROADMAP.md](../ROADMAP.md)). |
| `crypto_credential_agility` | MUST | **Met** — Keys are never hardcoded; `MLKEM768.PrivateKey` and `MLDSA65.PrivateKey` accept runtime `seedRepresentation` / `expandedRepresentation` inputs so credentials rotate freely without recompiling ([docs/interfaces.md](interfaces.md)). |
| `crypto_used_network` | SHOULD | **N/A** — Pure cryptographic primitive library performing zero network I/O ([docs/architecture.md](architecture.md)). |
| `crypto_tls12` | SHOULD | **N/A** — Pure cryptographic primitive library performing zero TLS or network connections ([docs/architecture.md](architecture.md)). |
| `crypto_certificate_verification` | MUST | **N/A** — Pure cryptographic primitive library performing zero TLS/X.509 certificate verification ([docs/architecture.md](architecture.md)). |
| `crypto_verification_private` | MUST | **N/A** — Pure cryptographic primitive library performing zero network or TLS connections ([docs/architecture.md](architecture.md)). |
| `signed_releases` | MUST | **Met** — `v0.1.0-alpha.1` publishes GPG-signed Git tag, `.sha256`, and Sigstore SLSA `.sigstore.json` (`Signed-Releases: 8/10` in Scorecard; [docs/builds.md](builds.md)). |
| `version_tags_signed` | SUGGESTED | **Met** — 100% of release tags (`v0.1.0-alpha.1`) are GPG-signed and protected by immutable tag ruleset `28851909` ([docs/builds.md](builds.md)). |
| `input_validation` | MUST | **Met** — All untrusted public keys, private keys, seeds, ciphertexts, signatures, and context strings are strictly validated at the public API boundary (`SwiftPQCError` / `false` / constant-time implicit rejection) and fuzzed with `libFuzzer` ([docs/assurance-case.md](assurance-case.md)). |
| `hardening` | SHOULD | **Met** — 100% memory-safe pure Swift (bounds + overflow traps, 0 C/C++/Rust) plus verified PIE, non-executable stack, and RELRO on Release consumer executables across macOS and Linux CI ([docs/hardening.md](hardening.md)). |
| `assurance_case` | MUST | **Met** — [docs/assurance-case.md](assurance-case.md) documents security claims, trust boundaries, controls, automated verification evidence, and residual risks. |
| `static_analysis_common_vulnerabilities` | MUST | **Met** — GitHub CodeQL (`swift`, `python`, `actions`) and SonarQube Cloud CWE security/taint rules run on every PR and push to `main` (0 open alerts/issues). |
| `dynamic_analysis_unsafe` | MUST | **N/A** — 100% memory-safe pure Swift with zero C/C++/Rust/ObjC targets (enforced by `scripts/check-no-deps.py`), complemented by Linux `libFuzzer` fuzzing with Swift bounds/overflow traps enabled. |

## Gold: All 23 Criteria (Tracking Only — Gold Not Claimed)

| Criterion | Level | Current Posture |
| --- | --- | --- |
| `achieve_silver` | MUST | **Met** — Earned on 2026-12-06 in [project 17551](https://www.bestpractices.dev/en/projects/17551). |
| `bus_factor` | MUST | **Unmet** — Solo human maintainer (`GOVERNANCE.md`). |
| `contributors_unassociated` | MUST | **Unmet** — Single contributor (`GOVERNANCE.md`). |
| `copyright_per_file` | MUST | **Met** — Enforced by `scripts/check-source-headers.py` in CI. |
| `license_per_file` | MUST | **Met** — SPDX headers enforced by `scripts/check-source-headers.py` in CI. |
| `repo_distributed` | MUST | **Met** — Git. |
| `small_tasks` | MUST | **Met** — Listed in [ROADMAP.md](../ROADMAP.md). |
| `require_2FA` | MUST | **Met** — Required by [GOVERNANCE.md](../GOVERNANCE.md) for write/release/security access. |
| `secure_2FA` | SHOULD | **Met** — [GOVERNANCE.md](../GOVERNANCE.md) prefers passkeys/hardware keys/TOTP over SMS. |
| `code_review_standards` | MUST | **Met** — Defined in [CONTRIBUTING.md](../CONTRIBUTING.md) and [REVIEW.md](../REVIEW.md). |
| `two_person_review` | MUST | **Unmet** — Solo human maintainer (`GOVERNANCE.md`). |
| `build_reproducible` | MUST | **Unmet** — Single-environment repeatability is verified (`scripts/check-repeatable-build.sh`), not yet independent dual-environment reconstruction. |
| `test_invocation` | MUST | **Met** — `swift test`. |
| `test_continuous_integration` | MUST | **Met** — GitHub Actions on macOS, iOS Simulator, Linux. |
| `test_statement_coverage90` | MUST | **Met (measured 93.4%)** — Line coverage exceeds 90%; formal 90% CI gate not yet raised above 80%. |
| `test_branch_coverage80` | MUST | **Unmet** — Branch coverage not yet separately gated in CI. |
| `crypto_used_network` | MUST | **N/A** — No network I/O. |
| `crypto_tls12` | MUST | **N/A** — No TLS connections. |
| `hardened_site` | MUST | **Met** — Hosted on GitHub (`https://github.com/Jeon1691/swift-pqc`). |
| `security_review` | MUST | **Pending** — Requires explicit human design/security review record by maintainer. |
| `hardening` | MUST | **Met** — Documented in [docs/hardening.md](hardening.md) and gated in Linux CI. |
| `dynamic_analysis` | MUST | **Met** — Linux `libFuzzer` runs on every PR, `main` push, and weekly schedule. |
| `dynamic_analysis_enable_assertions` | SHOULD | **Met** — Debug tests + Release/libFuzzer Swift bounds/overflow/precondition traps. |

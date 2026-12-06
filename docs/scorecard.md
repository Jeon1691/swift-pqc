# OpenSSF Scorecard Improvement Plan

This document tracks OpenSSF Scorecard findings for `Jeon1691/swift-pqc`,
separating controls already implemented from constraints inherent to a newly
created solo-maintainer repository.

## Initial Baseline Alerts (2026-12-06, pre-ruleset commit `39570f4`)

| Alert | Rule ID | Status | Remediation / Tracking |
| --- | --- | --- | --- |
| #1 | `BranchProtectionID` | Improved (`0/10` → `4/10`); Tier 2 approver cap for solo maintainer | Active `Protect default branch and main` ruleset (`28851908`) requires PRs, thread resolution, signed commits, strict up-to-date status checks, and blocks deletion/force-push (`bypass_actors: []`). Tag ruleset (`28851909`) protects `refs/tags/v*`. Scorecard verified `4/10` (full Tier 1 + strict checks/PRs/admins); requiring `≥1` approving review is deferred until a second maintainer joins so the solo maintainer is not locked out. |
| #2 | `SASTID` | Improved (`0/10` → `9/10`, PR #4 + PR #7) | Added `.github/workflows/codeql.yml` analyzing `actions`, `python`, and `swift` (`github/codeql-action` SHA-pinned `v4.39.5`) plus `.github/workflows/sonar.yml` (`SonarSource/sonarqube-scan-action@v8.5.1` + Linux `llvm-cov` coverage: `0` issues, `93.4%` coverage, Quality Gate `OK`). Only the 2 initial pre-PR bootstrap commits lacked SAST runs. |
| #3 | `FuzzingID` | **Fixed** (`0/10` → `10/10`, PR #5) | Added standalone Swift `libFuzzer` harness (`Fuzz/Sources/SwiftPQCFuzz/FuzzTarget.swift`, `@_cdecl("LLVMFuzzerTestOneInput")`), synthetic seeds, and Linux `swift:6.0-noble` fuzzing job in `.github/workflows/security.yml`. Code Scanning Alert #3 is `fixed`. |
| #4 | `CodeReviewID` | Inherent (solo maintainer) | `GOVERNANCE.md` documents a bus factor of one; GitHub does not allow self-approval. All changes enter `main` through PRs with required CI checks, without claiming independent two-person approval. |
| #5 | `MaintainedID` | Time-based (<90 days old) | Repository was created on 2026-12-06; Scorecard marks repositories younger than 90 days as `0/10` until 90 days of sustained maintenance elapse. |
| #6 | `CIIBestPracticesID` | **Earned Passing (100%)** ([project 17551](https://www.bestpractices.dev/en/projects/17551)) | Registered and achieved Passing (`badge_percentage_0: 100`) on 2026-12-06 with all 67 criteria satisfied; documented in [docs/best-practices-assessment.md](best-practices-assessment.md), [docs/interfaces.md](interfaces.md), [docs/compiler-warnings.md](compiler-warnings.md), and root [`.bestpractices.json`](../.bestpractices.json). Official dynamic badge added to `README.md`. |

## Release Provenance (`Signed-Releases`)

`.github/workflows/release.yml` packages the tagged source tree with
`git archive`, records its SHA-256 digest, and signs SLSA provenance with
GitHub OIDC via `actions/attest` (`v4.2.2`), attaching `.tar.gz`, `.sha256`,
and `.sigstore.json` to each GitHub Release alongside the GPG/SSH-signed Git
tag. Verified on `v0.1.0-alpha.1` (Scorecard `Signed-Releases: 8/10`).

# GitHub Security Alert Remediation Log

Reviewed on 2026-12-06 against `Jeon1691/swift-pqc`.

## Alert & Dependency Remediation

| GitHub Item | Finding | Resolution |
| --- | --- | --- |
| Dependabot PR #1 | `ossf/scorecard-action` `2.5.0` → `2.6.0` | Merged after verifying all 5 required CI/security checks and verified signature. |
| Dependabot PR #2 | `github/codeql-action/upload-sarif` `4.39.3` → `4.39.5` | Updated branch and merged after full CI pass. |
| Code Scanning #1 (`BranchProtectionID`) | Branch protection absent during initial push | Enabled `Protect default branch and main` (`28851908`) and `Protect version tags` (`28851909`) rulesets; Scorecard verified `0/10` → `4/10` (full Tier 1 + PR/status/signature rules; Tier 2 reviewer approval deferred for solo maintainer). |
| Code Scanning #2 (`SASTID`) | No SAST tool configured | Added SHA-pinned `.github/workflows/codeql.yml` scanning `actions`, `python`, and `swift` (PR #4). |
| Code Scanning #3 (`FuzzingID`) | No fuzzer integration detected | Added standalone `Fuzz/` Swift `libFuzzer` target (`LLVMFuzzerTestOneInput`) and Linux CI fuzzing job in `.github/workflows/security.yml` (PR #5). |
| Code Scanning #4 (`CodeReviewID`) | 0/5 independently approved changesets | Documented solo-maintainer limitation in `GOVERNANCE.md` and `docs/scorecard.md`; all changes still merge via PRs with required CI checks. |
| Code Scanning #5 (`MaintainedID`) | Repository age < 90 days | Time-based heuristic; recheck after 2027-03-06. |
| Code Scanning #6 (`CIIBestPracticesID`) | No `bestpractices.dev` badge detected | Registered [project 17551](https://www.bestpractices.dev/en/projects/17551) and achieved OpenSSF Best Practices **Silver (100%)** on 2026-12-06; added dynamic badge to `README.md`; Alert #6 is `fixed`. |

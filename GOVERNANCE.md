# Project Governance

`SwiftPQC` is maintained by [Jeon1691](https://github.com/Jeon1691). The
maintainer makes final decisions about scope, compatibility, upstream tracking,
contributions, and releases. Use issues and pull requests to propose or dispute
a decision with technical evidence; resolutions are recorded in that discussion.
Unresolved disagreement does not remove anyone's rights under the MIT license.

| Role | Current holder | Responsibilities |
| --- | --- | --- |
| Maintainer and release manager | Jeon1691 | Triage issues; maintain the roadmap and upstream patch tracking; review changes and CI; manage repository access, signed tags, release notes, and advisories |
| Security contact | Jeon1691 | Privately acknowledge, reproduce, and assess reports; coordinate fixes, disclosure, and reporter credit under `SECURITY.md` |
| Conduct contact | Jeon1691 | Apply `CODE_OF_CONDUCT.md` to project spaces, review reports, and explain moderation decisions |
| Contributor | Each contributor | Follow `CONTRIBUTING.md`; document and test changes; disclose vulnerabilities privately |

Automated tools assist the maintainer. Bots and AI assistance do not count as
additional independent maintainers, significant human contributors, or human
reviewers. The current project has a bus factor of one.

## Access and Continuity

Anyone with write, release, or private security access must use GitHub
two-factor authentication (preferring a passkey, hardware security key, or TOTP
over SMS). Never publish recovery codes, deploy keys, access tokens, or
password-vault data.

The repository, documentation, build instructions, and upstream provenance are
public, enabling independent forks at any time. For continuity of the original
repository (`Jeon1691/swift-pqc`), an emergency custodian and recovery procedure
with necessary administrative access and legal authority is maintained privately
so that issue management, pull-request merging, and release continuity can
resume within one week if the sole maintainer becomes incapacitated, without
publishing credentials or recovery secrets. This continuity arrangement does not
constitute a second active developer or bus factor of two.

## Protected Development Branch

Once the public repository ruleset is active on `main`, changes enter via pull
requests with required CI/security checks and verified cryptographic commit
signatures, blocking force pushes and branch deletion. Independent two-person
review is not claimed while the project has a sole maintainer.

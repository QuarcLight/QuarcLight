# Source access and protection — internal decision record

Status: proposed. Do not publish or grant a public license until the owners approve the scope, ownership and final license.

## Objectives
- Preserve exclusive commercial licensing of QuarcLight-owned code and official builds.
- Allow inspection for trust and security research while choosing whether noncommercial modifications and redistribution are permitted.
- Reserve official branding separately, clarify unofficial builds, keep signing keys and secrets outside repositories.
- Do not call a noncommercial or no-fork license open source.
- Do not imply that licensing can prevent independent development or that switching a public repo back to private revokes copies already obtained.

## Options
A. PolyForm Noncommercial 1.0.0 — noncommercial use, modification and distribution under its terms; commercial permissions require separate authorization. Review exceptions and rights ownership before applying. https://polyformproject.org/licenses/noncommercial/1.0.0
B. PolyForm Strict 1.0.0 — noncommercial permitted use under its terms, no distribution or derivative-work permission. GitHub public repository terms nevertheless allow platform-level forks; keep private if even that is unacceptable. https://polyformproject.org/licenses/strict/1.0.0
C. Keep source private — strongest access control, no general community source access.

Ownership, collaborator agreements, permission to license third-party materials, trademark clearance and any custom terms must be reviewed before granting rights. An approved commercial agreement must be separate and identify the relevant rights holder, scope, term and obligations.

## Release controls
- Source history and all refs screened before public access; rotate any exposed secrets immediately.
- Every change reviewed via pull request; CODEOWNERS, required tests, no force-push/deletions when the organization plan supports enforcing rulesets.
- Use least-privilege GitHub Actions permissions and pinned actions; do not expose secrets to untrusted pull request workflows.
- Keep release signing keys out of repository; sign binaries, provide checksums, build provenance and SBOM; verification and a revocation/rotation procedure required before alpha distribution.
- Use dependency-license inventory, lockfiles, vulnerability scanning and CI checks; sign off external contributions and verify origin.
- QuarcHelper, support tickets, user data, credentials, build secrets and internal infrastructure remain private.
- Treat vulnerabilities through private, documented reporting; no publicly disclosed personal data or exploit details.

References: https://opensource.org/osd ; https://docs.github.com/en/site-policy/github-terms/github-terms-of-service ; https://www.wipo.int/en/web/trademarks/protection ; https://github.com/ossf/scorecard/blob/main/docs/checks.md

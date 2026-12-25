# Source access and protection — decision

Selected: PolyForm Noncommercial License 1.0.0. Community members may use, study, modify and redistribute software for permitted noncommercial purposes. Separate written authorization is required for commercial uses outside the license. This is source-available, not OSI-approved open source. Public GitHub permits platform-level forks. Rights in original branding remain distinct from software licensing.

## Required release protections
- Screen all source history, workflow logs and artifacts before public access. Revoke/rotate exposed credentials.
- Require PR review, CODEOWNERS, passing CI, no direct/force push or deletion, where enforcement is available.
- Pin Actions and restrict tokens; never run untrusted PR code with privileged secrets.
- Keep signing keys outside repositories; sign official builds, publish checksums, provenance and SBOM before distribution.
- Maintain dependency licenses, lockfiles, vulnerability scans and contributor-rights records; DCO alone does not grant commercial rights.
- Keep credentials, user data, private infrastructure, and QuarcHelper separate from public launcher source.
- Provide a private vulnerability-reporting mechanism. Never publish private account data, logs or exploit details.
- Verify trademark ownership and registration before asserting registered rights.

References: https://polyformproject.org/licenses/noncommercial/1.0.0 ; https://docs.github.com/en/site-policy/github-terms/github-terms-of-service ; https://github.com/ossf/scorecard/blob/main/docs/checks.md

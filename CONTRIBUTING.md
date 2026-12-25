# Development rules

Private repository: authorized contributors only. Open a focused issue, create a branch from main, and submit a pull request. Prefer small independently reviewable changes.

1. Use a descriptive branch (`feature/...`, `fix/...`, `docs/...`).
2. Explain user impact, risks, tests and rollback. Add tests for behavior changes.
3. Run format, Clippy, tests and build exactly as CI does. No merge on failing checks.
4. Do not bypass review or push directly to main after bootstrap. Releases, merges and deployments require maintainer approval.
5. Never commit tokens, private account data, real world saves, third-party assets without permission, or incompatible code. Record dependency provenance and licenses.
6. Keep destructive filesystem writes within an explicitly owned instance. Test recovery using fixtures, not real player files.
7. Do not claim a feature is complete until its acceptance tests pass on the stated platforms.
8. Document significant decisions with ADRs; keep user-facing roadmap aligned with demonstrated status.

CI is a quality gate, not evidence of game compatibility by itself. Branch protection is expected once available under the organization plan.

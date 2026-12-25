# Development and contribution rules

QuarcLight is source-available under PolyForm Noncommercial 1.0.0. Discussion, issues and pull requests are welcome; acceptance of contributions is subject to review and rights clearance.

1. Use focused issues and descriptive branches; submit a pull request explaining impact, risks, tests and rollback.
2. Run format, Clippy, tests and build as CI does. Never merge failing checks.
3. Do not bypass review, push directly to main, or release without maintainer approval.
4. Sign off commits using the [Developer Certificate of Origin](https://developercertificate.org/) (git commit -s); only submit material you have the right to contribute. Sign-off documents origin, not copyright transfer.
5. Significant external contributions require review of licensing and separate commercial permission, where needed, before merging. Do not assume that forks or GPL/AGPL material may be relicensed under PolyForm.
6. Never commit tokens, private account data, real saves or third-party assets without permission. Record dependency provenance and licenses.
7. Confine destructive filesystem operations to explicitly owned instances; exercise recovery with fixtures.
8. Only claim completed features after acceptance tests. Document major decisions and keep roadmap claims factual.
9. Community forks must comply with the license and not impersonate official QuarcLight builds. Review [RIGHTS](RIGHTS.md) and [TRADEMARKS](TRADEMARKS.md).

CI is a quality gate, not proof of game compatibility.

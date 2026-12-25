# QuarcLight desktop (planned)

This directory is a placeholder for the future desktop application. It does not
contain a Tauri project or a working launcher.

The first candidate is Tauri 2 with a TypeScript interface and a reviewable,
typed boundary to the Rust core. Benchmark alternative native UI approaches
on identical workloads before making a final choice.

Planned boundaries:

- Keep domain operations, validation and storage in the Rust core.
- Make UI and CLI use the same application contracts.
- Add plan/apply operations with expected revisions, safe staging and recovery.
- Prefer local-first operation and explicit authorization for any external service.
- Keep authentication secrets outside project manifests and diagnostic exports.
- Start with narrowly scoped IPC permissions; no arbitrary shell execution or
  remote content with privileged IPC access.
- Add no game launch or download feature until official source and
  authentication requirements have been reviewed.

There is no Java runtime, game distribution, authentication, WorldGit or
extension runtime implemented in this scaffold.

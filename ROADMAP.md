# QuarcLight — development roadmap

QuarcLight is an independent Minecraft: Java Edition launcher in development. The aim is a fast, carefully designed local-first experience with reliable installation, reversible updates and safer world management.

**Current stage: pre-alpha / foundation.** There is no public build or release date yet. All milestones are plans, not shipped features.

| Milestone | Planned scope | Release gate |
|---|---|---|
| Foundation | Native launcher core, local profiles, reproducible CI, design system | Reviewed build and tests |
| Internal MVP | Install and launch a supported vanilla version with a legitimate Minecraft entitlement, Java discovery, download verification, clear errors | Complete end-to-end launch and recovery tests |
| Invited alpha | Modpack installation and migration from supported launchers, update previews, rollback, local world snapshots | Verified restore and interruption recovery, no known critical data-loss issues |
| Public beta | Broader tested game versions/platforms, accessible UI, pack tools, signed distribution | Published support matrix, reproducible performance measurements and tested rollback |
| Stable | Reliable everyday launcher, documentation, support and maintenance | Explicit release review |

## Longer-term exploration

- World history: local snapshots and restore points, optional versioned workflows.
- Creator workflows: pack manifests, compatibility checks and controlled export/import.
- Performance: efficient downloads, deduplicated storage and measured startup latency.
- Interface: modern design, keyboard navigation, localization, reduced motion and customization.

## Planned QuarcLight File System (QLFS) and native file formats

QuarcLight plans its own cross-platform **virtual file system / storage layer** for launcher-managed content, built on the host OS filesystem. QLFS is a working name, not an implemented or kernel-level disk filesystem. The design will use versioned manifests, content-addressed deduplication, transactional updates, integrity verification and isolated profiles/worlds. Snapshots and rollback must work safely after interruptions. Minecraft will still receive ordinary compatible game files; users will retain import/export and recovery options.

Proposed native extensions (working names, to be validated):

| Extension | Planned purpose |
|---|---|
| `.qlprofile` | Portable launcher instance/profile manifest: game version, loader, settings and dependency references |
| `.qlpack` | Versioned modpack manifest or package with compatibility and integrity metadata |
| `.qlworld` | Portable world archive with recovery metadata, retaining standard Minecraft world compatibility |
| `.qlsnapshot` | Versioned snapshot/rollback manifest, with verified restore and deduplicated content references |
| `.qlmanifest` | Structured content manifest for file hashes, provenance and reproducible installations |

Development gates: specify formats and schema migration; implement atomic writes and content verification; test safe archive extraction, corrupted and interrupted writes, cross-platform imports/exports; benchmark space use and startup vs existing layouts. Credentials and private keys must never be stored in shareable packages. Prefer documented, interoperable formats rather than vendor lock-in. File associations, extension names and exact storage design are provisional until validated.

Roadmap priorities can change based on testing and community feedback. No AI features are planned. Development progress and launcher source follow the noncommercial source-access policy; infrastructure, secrets and user data remain private.

## Internal engineering sequence

1. Define stable typed Core commands and error categories; establish local storage schema and atomic metadata writes.
2. Verify a supported vanilla install using authorized metadata and account entitlement, with content hashes, bounded retries and transaction recovery.
3. Implement safe Java discovery and process launch; add structured logs with secret redaction.
4. Add UI only through Core commands; keyboard and reduced-motion tests accompany the first vertical slice.
5. Add versioned profile manifests, safe archive extraction, preview/apply and rollback; test copied sample profiles and closed worlds first.
6. Build signed distribution and recovery gates before inviting external testers. Record OS/game support only after tests.

Every milestone must link acceptance results and known limitations. Performance claims require controlled measurements against named baselines.

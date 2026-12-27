# QLFS technical preview

QuarcLight File System (QLFS) is a Rust application-level storage foundation, not an NTFS driver. The public preview exposes a testable implementation for technical evaluation. **It is not a game launcher, stable backup utility or private-world storage product.** Use only disposable synthetic fixtures and explicitly public data. Never point this preview at personal Minecraft installations or worlds.

## What is implemented

| Component | Current boundary |
| --- | --- |
| REF2 journal | Independently retained checkpoint, hash-linked revisions, bounded recovery and rejection of stale or mismatched operations |
| SafeIO | Windows NTFS handle-relative file and directory operations, pinned native identities, owner-only stage validation and rejection of unsupported links/streams |
| Streaming CAS | SHA-256 and size checked public blobs, bounded streaming buffers, immutable content and verification |
| Chunk engine | Fixed and content-defined chunking, versioned QLMF manifests and verified byte reconstruction |
| Descriptors | Versioned profile, pack, world, snapshot and manifest foundations; QLTR v2 preserves empty directory leaves while retaining v1 bytes for file-only trees |
| WorldGit foundation | Closed synthetic-world capture, anchored history, file/empty-directory changes, and verified restore into a new directory; no semantic world merge |
| Integrity and maintenance | Bounded FSCK, supplied-root reachability, dry-run GC planning, stale-plan rejection and reversible quarantine; **no permanent automatic deletion** |
| Private-world namespace | Reserved owner-only boundary, separately pinned from public CAS and key roots; public capture, restore, journals and repositories refuse it. No private-world encryption or payload API is provided. |

## Verification

Profile creation emits a generic result and progress status; query the explicit list or inspect command when an identifier is needed. The workspace includes normal automated Rust tests and explicitly ignored higher-cost/isolated test fixtures. The normal test suite never needs a valuable personal world or game account.

    cargo fetch --locked
    cargo fmt --all -- --check
    cargo clippy --workspace --all-targets --locked --offline -- -D warnings
    cargo test --workspace --locked --offline
    cargo build --workspace --locked --offline

Ignored fixtures require deliberate setup; do not run all ignored tests on your everyday system. Power-cut cases are designed for a dedicated disposable virtual machine, never the host. A hash verifies bytes against an independent expected value; it is not a signature or proof of authenticity by itself.

## Limitations and next gates

The supported development target is Windows NTFS. Portable parsing does not establish cross-platform filesystem correctness. Paths are bounded and currently use a restricted ASCII grammar. Active Minecraft sessions, uncooperative writers, full user-facing file metadata, arbitrary Unicode, whole-repository rollback, encrypted private snapshots, actual game integration and distribution remain outside the preview. Public CAS must not store unapproved private material. A visible verified restore is not necessarily durable across a power failure; recovery uses the independently retained operation and descriptor.

No official playable release, performance superiority claim or guaranteed data recovery is made. Keep original data and independently verified backups. See the [roadmap](https://github.com/QuarcLight/roadmap) and [security policy](../SECURITY.md) for project status and responsible reporting.

## Engineering references

Designs were informed by the official Windows file/stream interfaces and public documentation/source behavior of established storage projects. The QLFS implementation is independent Rust code; third-party dependencies are identified in Cargo.lock.

* [Microsoft GetSecurityInfo](https://learn.microsoft.com/en-us/windows/win32/api/aclapi/nf-aclapi-getsecurityinfo)
* [Microsoft FileStreamInformation](https://learn.microsoft.com/en-us/openspecs/windows_protocols/ms-fscc/c54dec26-1551-4d3a-a0ea-4fa40f848eb3)
* [Restic directory nodes](https://github.com/restic/restic/blob/4ed79c0ab6c68dffb686b884f69b8ec9ade08b1e/internal/data/node.go)
* [Borg archive extraction](https://github.com/borgbackup/borg/blob/74c1e8f4c14acbd85699a1042296b6155db5bdc5/src/borg/archive.py)
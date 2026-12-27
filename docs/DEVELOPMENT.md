# Development guide

The current repository contains the Rust workspace and diagnostic CLI, not a playable Minecraft launcher.

## Repository map

```text
QuarcLight/
├── apps/desktop/       # Planned desktop application boundary
├── crates/
│   ├── quarc-core/     # Rust domain foundation
│   └── quarc-cli/      # Diagnostic CLI and smoke tests
├── assets/             # Official project artwork
├── docs/               # Architecture and decisions
├── scripts/            # Development utilities
└── .github/            # CI, security and repository automation
```

## Build and verify

With Rust and Cargo installed:

```sh
git clone https://github.com/QuarcLight/QuarcLight.git
cd QuarcLight

cargo fetch --locked
cargo fmt --all -- --check
cargo clippy --workspace --all-targets --locked --offline -- -D warnings
cargo test --workspace --locked --offline
cargo build --workspace --locked --offline
cargo run -p quarc-cli -- version
```

A successful build verifies the technical foundation, not gameplay compatibility. See [QLFS technical preview](QLFS_TECHNICAL_PREVIEW.md) for the supported test boundary. Windows NTFS is the first target; portable code is also checked on the cross-platform CI matrix.

Before contributing, read [CONTRIBUTING.md](../CONTRIBUTING.md). See [Architecture](ARCHITECTURE.md) for domain boundaries, the [protection plan](PROTECTION_PLAN.md) for security direction, and [SECURITY.md](../SECURITY.md) for private vulnerability reporting. Never include access tokens, personal files or private worlds in reports. Official release signing and provenance verification are planned.

## Follow development

- [Project board](https://github.com/orgs/QuarcLight/projects/1)
- [Roadmap and acceptance gates](https://github.com/QuarcLight/roadmap/blob/main/ROADMAP.md)
- [Benchmark methodology](https://github.com/QuarcLight/roadmap/blob/main/PERFORMANCE.md)
- [Changelog](https://github.com/QuarcLight/roadmap/blob/main/CHANGELOG.md)

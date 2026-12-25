<div align="center">
  <img src="assets/quarclight-banner.png" alt="QuarcLight" width="760" />
  <br />
  <strong>A Minecraft: Java Edition launcher built around local control.</strong>
  <br /><br />
  <a href="https://github.com/QuarcLight/QuarcLight/actions/workflows/ci.yml"><img src="https://img.shields.io/github/actions/workflow/status/QuarcLight/QuarcLight/ci.yml?branch=main&style=flat-square&label=CI" alt="CI status" /></a>
  <a href="https://github.com/orgs/QuarcLight/projects/1"><img src="https://img.shields.io/badge/status-pre--alpha-16CAE5?style=flat-square" alt="Pre-alpha" /></a>
  <a href="LICENSE"><img src="https://img.shields.io/badge/license-PolyForm%20NC-eee1cd?style=flat-square" alt="PolyForm Noncommercial" /></a>
  <br /><br />
  <a href="https://github.com/orgs/QuarcLight/projects/1">Roadmap</a> &nbsp;·&nbsp;
  <a href="https://discord.gg/8RdsDNWYTj">Discord</a> &nbsp;·&nbsp;
  <a href="https://github.com/QuarcLight/QuarcLight/issues">Issues</a> &nbsp;·&nbsp;
  <a href="CONTRIBUTING.md">Contribute</a>
</div>

---

## About

QuarcLight is an independent, source-available launcher for Minecraft: Java Edition, currently in pre-alpha. We're building a Rust core for managing game instances, installing modpacks, and keeping worlds safe during updates.

There is no public playable build yet. The current repository contains the initial Rust workspace and diagnostic CLI. The [public project board](https://github.com/orgs/QuarcLight/projects/1) tracks what is implemented and what remains to be built.

## What we're working toward

- **Reliable installations:** verify downloads, isolate each instance, and make installation failures understandable and recoverable.
- **World management:** local snapshots, restore points and a versioned history for Minecraft worlds.
- **Modpack tooling:** reproducible manifests, dependency checks, controlled imports and exports, and update previews.
- **Performance:** measure startup time, memory consumption and storage usage against repeatable workloads before optimizing.
- **Desktop experience:** accessible, responsive interface with keyboard navigation, localization, reduced motion and customization.

## Roadmap

| Milestone | Target |
| :--- | :--- |
| **Foundation** · current | Rust core, CLI, tests, CI and local profile model |
| Internal MVP | Install and launch vanilla Minecraft with legitimate game entitlement |
| Invited alpha | Modpack imports, world snapshots, reversible updates and recovery |
| Public beta | Broader compatibility, benchmarks and signed distribution |
| Stable | Published support matrix, documentation and release review |

No release dates are announced. See the [full roadmap](https://github.com/QuarcLight/roadmap/blob/main/ROADMAP.md) and [live development board](https://github.com/orgs/QuarcLight/projects/1).

## Architecture

```text
QuarcLight/
├── apps/desktop/       # Planned desktop application
├── crates/
│   ├── quarc-core/     # Rust domain foundation
│   └── quarc-cli/      # Diagnostic CLI
├── docs/               # Architecture and decisions
├── scripts/            # Development utilities
└── .github/            # CI and repository automation
```

The [architecture notes](docs/ARCHITECTURE.md) describe the current foundation and boundaries.

### QLFS (planned)

QuarcLight File System is a proposed application-level storage layer for profiles, packages and worlds. The aim is to support deduplicated content, verified manifests and transactional updates while retaining compatibility with ordinary Minecraft files and the host filesystem.

| Format (proposed) | Purpose |
| :--- | :--- |
| `.qlprofile` | Portable instance configuration |
| `.qlpack` | Versioned modpack manifest or package |
| `.qlworld` | World archive with recovery metadata |
| `.qlsnapshot` | Snapshot and rollback manifest |
| `.qlmanifest` | Content integrity and provenance |

The formats and implementation are subject to validation. QLFS is not a kernel-level filesystem.

## Development

The workspace is intended for contributors and technical evaluation, not end-user gameplay.

```sh
git clone https://github.com/QuarcLight/QuarcLight.git
cd QuarcLight

cargo fmt --all -- --check
cargo clippy --workspace --all-targets --locked --offline -- -D warnings
cargo test --workspace --locked --offline
cargo build --workspace --locked --offline
cargo run -p quarc-cli -- version
```

CI covers Windows, Linux and macOS. A successful build verifies the current scaffold, not Minecraft compatibility.

- [Contributing guidelines](CONTRIBUTING.md)
- [Performance methodology](https://github.com/QuarcLight/roadmap/blob/main/PERFORMANCE.md)
- [Development changelog](https://github.com/QuarcLight/roadmap/blob/main/CHANGELOG.md)

## Community

[**Join the official QuarcLight Discord.**](https://discord.gg/8RdsDNWYTj) All official announcements, community discussions, support and early-testing information are published there. GitHub is for source code, the roadmap and technical issues.

## Security

Protected branches, required CI, secret protection and CodeQL scanning are enabled. Report vulnerabilities privately following our [security policy](SECURITY.md). Do not include credentials or private worlds in public reports. Signed releases and provenance verification are planned before public distribution.

## License

QuarcLight is available under the **[PolyForm Noncommercial License 1.0.0](LICENSE)** (source-available, not OSI-approved open source).

- **Permitted:** personal use, studying the code, noncommercial modification and redistribution under the license.
- **Not authorized:** using QuarcLight or its components as part of commercial servers, paid distributions or other monetized offerings outside the permitted purposes without separate written permission.
- **Commercial servers & partners:** contact the QuarcLight team in our [official Discord](https://discord.gg/8RdsDNWYTj) to discuss commercial licensing.

The full license text governs, including its specified exceptions and permitted purposes. See [Rights](RIGHTS.md) and [Commercial rights](COMMERCIAL_RIGHTS.md).

Official branding is separate from the software license. See the [Trademark policy](TRADEMARKS.md). Unofficial builds must not be represented as official releases.

QuarcLight is independent of Mojang and Microsoft. Minecraft and related marks belong to their respective owners.

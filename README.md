<div align="center">
  <img src="assets/quarclight-banner.png" alt="QuarcLight — official quartz emblem and wordmark" width="100%" />
  <h1>Your game. Your worlds. Your control.</h1>
  <p><strong>Precision-engineered for the Minecraft experience.</strong><br />An independent, source-available Minecraft: Java Edition launcher in development.</p>
  <p>
    <a href="https://github.com/orgs/QuarcLight/projects/1"><img src="https://img.shields.io/badge/STAGE-PRE--ALPHA-16CAE5?style=for-the-badge&labelColor=0D1017" alt="Pre-alpha" /></a>
    <a href="https://github.com/QuarcLight/QuarcLight/actions/workflows/ci.yml"><img src="https://img.shields.io/github/actions/workflow/status/QuarcLight/QuarcLight/ci.yml?branch=main&style=for-the-badge&labelColor=0D1017&logo=github" alt="CI status" /></a>
    <a href="LICENSE"><img src="https://img.shields.io/badge/LICENSE-POLYFORM%20NC-FBEFDC?style=for-the-badge&labelColor=0D1017" alt="PolyForm Noncommercial 1.0.0" /></a>
  </p>
  <p>
    <a href="https://discord.gg/8RdsDNWYTj"><img src="https://img.shields.io/badge/COMMUNITY-JOIN%20DISCORD-5865F2?style=for-the-badge&logo=discord&logoColor=white&labelColor=0D1017" alt="Join Discord" /></a>
    <a href="https://github.com/orgs/QuarcLight/projects/1"><img src="https://img.shields.io/badge/EXPLORE-PUBLIC%20ROADMAP-16CAE5?style=for-the-badge&logo=github&labelColor=0D1017" alt="Public interactive roadmap" /></a>
  </p>
  <p><a href="#the-vision">Vision</a> · <a href="#architecture">Architecture</a> · <a href="#development">Development</a> · <a href="#security--trust">Security</a> · <a href="#license">License</a></p>
</div>

---

> [!IMPORTANT]
> **Pre-alpha / Foundation.** This repository currently contains a Rust workspace and a diagnostic CLI, not a runnable Minecraft launcher. There are no public playable builds or announced release dates. Planned capabilities are not yet implemented unless explicitly marked otherwise.

## The vision

Launching Minecraft should be simple. Managing dozens of mods, different instances and years of world history should not require guesswork. QuarcLight aims to make the entire workflow predictable, from preparing an instance to understanding an update and recovering from a failed change.

<picture>
  <source media="(max-width: 600px)" srcset="assets/readme/vision-mobile.svg" />
  <img src="assets/readme/vision.svg" alt="Planned: measured performance, isolated instances and reversible updates, versioned world snapshots, and reproducible modpack tools." width="100%" />
</picture>

| Design goal | Practical meaning |
| :--- | :--- |
| **Modern interface** | Responsive layouts, discoverable actions, keyboard navigation, localization, reduced motion and customization. |
| **Local-first by design** | Keep worlds and profiles under the player's control, with understandable import/export and recovery. |
| **Performance with evidence** | Measure startup latency, memory, disk usage and downloads; publish repeatable benchmarks instead of promising unproven gains. |
| **Transparency** | Public source, explicit licensing, visible progress, required checks and private security reporting. |

## Development path

<a href="https://github.com/orgs/QuarcLight/projects/1"><img src="assets/readme/roadmap.svg" alt="Development path: Foundation is current; MVP, invited alpha, public beta and stable are planned." width="100%" /></a>

[**Open the live project board →**](https://github.com/orgs/QuarcLight/projects/1) · [Milestones and acceptance gates](https://github.com/QuarcLight/roadmap/blob/main/ROADMAP.md)

| Component | Direction | Status |
| :--- | :--- | :--- |
| **QuarcCore** | Shared Rust domain foundation and orchestration | Scaffold |
| **Desktop launcher** | Modern interface for game instances and everyday play | Planned |
| **QLFS** | Virtual storage, integrity, transactions and deduplication | Planned |
| **World history** | Versioned snapshots, comparison and recovery | Planned |
| **Creator tools** | Reproducible packs, dependencies and update previews | Planned |
| **Performance tooling** | Repeatable benchmarks and diagnostics | Planned |

## Architecture

### QuarcLight File System (QLFS)

<img src="assets/readme/qlfs.svg" alt="Proposed QLFS architecture: profiles, packs and world archives enter transactional storage with integrity and deduplication, producing ordinary compatible Minecraft files." width="100%" />

QLFS is a planned cross-platform application-level storage layer, not a replacement for the operating system's filesystem. The design focuses on portable formats, atomic changes, content verification and safe recovery after interruptions.

| Proposed extension | Purpose |
| :--- | :--- |
| `.qlprofile` | Portable instance configuration |
| `.qlpack` | Versioned modpack manifest or package |
| `.qlworld` | World archive with recovery metadata |
| `.qlsnapshot` | Snapshot and rollback manifest |
| `.qlmanifest` | Verified content and provenance manifest |

These names and designs are provisional; see the [public roadmap](https://github.com/QuarcLight/roadmap/blob/main/ROADMAP.md) for validation gates.

### Repository map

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

## Development

The current workspace is for contributors and technical evaluation, not an end-user Minecraft installer.

<details>
<summary><strong>Build and verify the Rust foundation</strong></summary>

With a Rust/Cargo toolchain available:

```sh
git clone https://github.com/QuarcLight/QuarcLight.git
cd QuarcLight

cargo fmt --all -- --check
cargo clippy --workspace --all-targets --locked --offline -- -D warnings
cargo test --workspace --locked --offline
cargo build --workspace --locked --offline
cargo run -p quarc-cli -- version
```

A successful build verifies the scaffold, not gameplay compatibility. CI covers Windows, Linux and macOS.

</details>

| Resource | Purpose |
| :--- | :--- |
| [Public project board](https://github.com/orgs/QuarcLight/projects/1) | Track planned and completed work |
| [Performance methodology](https://github.com/QuarcLight/roadmap/blob/main/PERFORMANCE.md) | Benchmark design and measurement discipline |
| [Development changelog](https://github.com/QuarcLight/roadmap/blob/main/CHANGELOG.md) | Verified progress and future release notes |
| [Technical issues](https://github.com/QuarcLight/QuarcLight/issues) | Reproducible technical reports |
| [Contributing](CONTRIBUTING.md) | Review process and contribution rights |

## Join the community

<a href="https://discord.gg/8RdsDNWYTj"><img src="assets/readme/community.svg" alt="Join the official QuarcLight Discord for announcements, discussion, support and early testing." width="100%" /></a>

Discord is the single official hub for announcements, community discussion, support, events and early testing. GitHub holds source code, roadmap and technical issues. Join the server and choose the notification roles that interest you.

## Security & trust

QuarcLight uses protected development branches, required CI and secret protection. CodeQL scanning and private vulnerability reporting are enabled. No security scanner guarantees the absence of vulnerabilities.

Report security concerns through the [security policy](SECURITY.md), not public issue comments. Never share access tokens, personal files or private worlds. Signed official releases and provenance verification are planned before public distribution.

## License

QuarcLight is available under the **[PolyForm Noncommercial License 1.0.0](LICENSE)** (source-available, not OSI-approved open source).

- ✅ **Permitted:** personal use, studying the code, noncommercial modification and redistribution under the license.
- ❌ **Not authorized:** using QuarcLight or its components as part of commercial servers, paid distributions or other monetized offerings outside the license's permitted purposes without separate written permission.
- 💼 **Commercial servers & partners:** contact the QuarcLight team in our [official Discord](https://discord.gg/8RdsDNWYTj) to discuss commercial licensing.

The full license text (including its specified exceptions and permitted purposes) governs; this summary does not replace or modify it. See [Rights](RIGHTS.md) and [Commercial rights](COMMERCIAL_RIGHTS.md).

## Official identity

Official QuarcLight branding is separate from the software license. Review [Rights](RIGHTS.md), [Commercial rights](COMMERCIAL_RIGHTS.md) and [Trademark policy](TRADEMARKS.md). Unofficial community builds must not be represented as official QuarcLight releases.

QuarcLight is independent of Mojang and Microsoft. Minecraft and related marks belong to their respective owners.

---

<div align="center">
  <strong>QUARC<span>LIGHT</span></strong><br />
  <sub>Built around a simple idea: the player should remain in control.</sub>
</div>

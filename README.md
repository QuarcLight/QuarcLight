<div align="center">
  <img src="assets/quarclight-banner.png" alt="QuarcLight" width="100%" />
  <h1>QuarcLight</h1>
  <p><strong>Your game. Your worlds. Your control.</strong></p>
  <p>An independent, source-available Minecraft: Java Edition launcher in development.<br />
  Carefully designed for performance, control and a modern player experience.</p>
  <p>
    <a href="https://github.com/QuarcLight/roadmap/blob/main/ROADMAP.md"><img src="https://img.shields.io/badge/stage-pre--alpha-16CAE5?style=for-the-badge&labelColor=0D1017" alt="Stage: pre-alpha" /></a>
    <a href="https://github.com/QuarcLight/QuarcLight/actions/workflows/ci.yml"><img src="https://img.shields.io/github/actions/workflow/status/QuarcLight/QuarcLight/ci.yml?branch=main&style=for-the-badge&labelColor=0D1017" alt="CI status" /></a>
    <a href="LICENSE"><img src="https://img.shields.io/badge/license-PolyForm%20NC%201.0.0-FBEFDC?style=for-the-badge&labelColor=0D1017" alt="PolyForm Noncommercial 1.0.0" /></a>
    <a href="https://discord.gg/8RdsDNWYTj"><img src="https://img.shields.io/badge/Discord-join%20the%20community-5865F2?style=for-the-badge&logo=discord&logoColor=white&labelColor=0D1017" alt="Join the official QuarcLight Discord" /></a>
  </p>
  <p><a href="https://github.com/QuarcLight/roadmap/blob/main/ROADMAP.md">Roadmap</a> · <a href="https://discord.gg/8RdsDNWYTj">Official Discord</a> · <a href="https://github.com/QuarcLight/QuarcLight/issues">Issues</a> · <a href="CONTRIBUTING.md">Contribute</a> · <a href="SECURITY.md">Security</a></p>
</div>

---

> [!IMPORTANT]
> **Pre-alpha / foundation.** The current repository contains a Rust workspace and diagnostic CLI, not a runnable Minecraft launcher. No official public launcher builds or release dates have been announced. Performance claims must be backed by repeatable measurements.

## The idea

Launching Minecraft should be simple. Managing dozens of mods, multiple installations and years of world history should not require guesswork.

QuarcLight aims to make the entire workflow predictable — from preparing a game instance to understanding an update and recovering from a failed change. We are starting with a small, testable core before adding the desktop interface and advanced tools.

<table>
<tr>
<td width="50%"><strong>⚡ Performance</strong><br />Measure startup, memory, storage and download costs. Optimize across real workloads rather than chasing unsupported claims.</td>
<td width="50%"><strong>◈ Control</strong><br />Isolated instances, reversible updates and local-first management to help protect valuable worlds and profiles.</td>
</tr>
<tr>
<td><strong>✦ Clarity</strong><br />A modern, responsive interface for everyday players, modpack creators and power users.</td>
<td><strong>🛡️ Transparency</strong><br />Public source, clear licensing, a roadmap, verified checks and private security reporting.</td>
</tr>
</table>

## What we're building

| Component | Direction | Status |
| :--- | :--- | :---: |
| **QuarcCore** | Shared Rust domain foundation and orchestration | Scaffold |
| **Desktop launcher** | Modern interface for game instances and everyday play | Planned |
| **QLFS** | Virtual storage layer, integrity checking, transactions and deduplication | Planned |
| **World history** | Versioned world snapshots, comparison and safe recovery | Planned |
| **Creator tools** | Reproducible modpacks, dependency analysis and update previews | Planned |
| **Performance tooling** | Repeatable benchmarks and diagnostics | Planned |

**QLFS native formats (proposed):** `.qlprofile`, `.qlpack`, `.qlworld`, `.qlsnapshot` and `.qlmanifest`.

QLFS is a planned application-level storage layer, not a replacement for your operating system's filesystem. Native formats, architecture and scope are subject to validation. See the [full public roadmap](https://github.com/QuarcLight/roadmap/blob/main/ROADMAP.md).

## Repository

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

The current workspace is intended for contributors and technical evaluation. It is **not** an end-user Minecraft installer.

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

A successful build verifies the current scaffold, not gameplay compatibility. CI covers Windows, Linux and macOS.

## Join the community

[**Official QuarcLight Discord →**](https://discord.gg/8RdsDNWYTj)

Discord is the single official hub for announcements, community discussion, support, events and early testing. GitHub holds source code, roadmap and technical issues. Join the server and choose the notification roles that interest you.

## Follow development

| Resource | Purpose |
| :--- | :--- |
| [Public roadmap](https://github.com/QuarcLight/roadmap/blob/main/ROADMAP.md) | Planned milestones and acceptance gates |
| [Performance methodology](https://github.com/QuarcLight/roadmap/blob/main/PERFORMANCE.md) | Benchmark design and measurement discipline |
| [Development changelog](https://github.com/QuarcLight/roadmap/blob/main/CHANGELOG.md) | Verified progress and future release notes |
| [Discord community](https://discord.gg/8RdsDNWYTj) | Official news, support, community ideas and testing |
| [Technical issues](https://github.com/QuarcLight/QuarcLight/issues) | Reproducible technical reports |
| [Contributing](CONTRIBUTING.md) | Review process and contribution rights |

## Security and trust

QuarcLight uses protected development branches, required CI and secret protection. CodeQL scanning and private vulnerability reporting are enabled. No security scanner guarantees the absence of vulnerabilities.

Report security concerns through the [security policy](SECURITY.md), not public issue comments. Never share access tokens, personal files or private worlds. Signed official releases and provenance verification are planned before public distribution.

## License / Лицензия

QuarcLight is available under the **[PolyForm Noncommercial License 1.0.0](LICENSE)** (source-available, not OSI-approved open source).

- ✅ **Permitted:** personal use, studying the code, noncommercial modification and redistribution under the license.
- ❌ **Not authorized:** using QuarcLight or its components as part of commercial servers, paid distributions or other monetized offerings outside the license's permitted purposes without separate written permission.
- 💼 **Commercial servers & partners:** contact the QuarcLight team in our [official Discord](https://discord.gg/8RdsDNWYTj) to discuss commercial licensing.

---

Проект распространяется под лицензией **[PolyForm Noncommercial 1.0.0](LICENSE)**.

- ✅ **Разрешено:** личное использование, изучение кода, некоммерческие модификации и распространение в рамках лицензии.
- ❌ **Не разрешено без отдельной лицензии:** коммерческое использование лаунчера или его компонентов, включая монетизируемые серверы и платные сборки, если такое использование выходит за рамки разрешённых лицензией целей.
- 💼 **Для владельцев коммерческих серверов и партнёров:** напишите команде QuarcLight в [официальном Discord](https://discord.gg/8RdsDNWYTj) для обсуждения условий коммерческой лицензии.

The full license text (including its specified exceptions and permitted purposes) governs; this summary does not replace or modify it. See [Rights](RIGHTS.md) and [Commercial rights](COMMERCIAL_RIGHTS.md).

## Official identity

Official QuarcLight branding is separate from the software license. Review [Rights](RIGHTS.md), [Commercial rights](COMMERCIAL_RIGHTS.md) and [Trademark policy](TRADEMARKS.md). Unofficial community builds must not be represented as official QuarcLight releases.

QuarcLight is independent of Mojang and Microsoft. Minecraft and related marks belong to their respective owners.

<div align="center">
  <sub>Built around a simple idea: the player should remain in control.</sub>
</div>

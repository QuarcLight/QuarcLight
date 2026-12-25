<div align="center">
  <img src="assets/quarclight-banner.png" alt="QuarcLight" width="100%" />
  <h2>Your game. Your worlds. Your control.</h2>
  <p>An independent, source-available Minecraft: Java Edition launcher in development.</p>
  <p>
    <a href="https://github.com/orgs/QuarcLight/projects/1"><img src="https://img.shields.io/badge/stage-pre--alpha-16CAE5?style=for-the-badge&labelColor=0D1017" alt="Pre-alpha" /></a>
    <a href="https://github.com/QuarcLight/QuarcLight/actions/workflows/ci.yml"><img src="https://img.shields.io/github/actions/workflow/status/QuarcLight/QuarcLight/ci.yml?branch=main&style=for-the-badge&labelColor=0D1017&logo=github" alt="CI status" /></a>
    <a href="LICENSE"><img src="https://img.shields.io/badge/license-PolyForm%20NC-FBEFDC?style=for-the-badge&labelColor=0D1017" alt="PolyForm Noncommercial 1.0.0" /></a>
  </p>
  <p>
    <a href="https://discord.gg/8RdsDNWYTj"><img src="https://img.shields.io/badge/COMMUNITY-JOIN%20DISCORD-5865F2?style=for-the-badge&logo=discord&logoColor=white&labelColor=0D1017" alt="Join Discord" /></a>
    <a href="https://github.com/orgs/QuarcLight/projects/1"><img src="https://img.shields.io/badge/EXPLORE-PUBLIC%20ROADMAP-16CAE5?style=for-the-badge&logo=github&labelColor=0D1017" alt="Public interactive roadmap" /></a>
  </p>
  <p><a href="https://github.com/orgs/QuarcLight/projects/1">Roadmap</a> · <a href="#quarclight-file-system">Architecture</a> · <a href="#development">Development</a> · <a href="https://discord.gg/8RdsDNWYTj">Discord</a></p>
</div>

> [!NOTE]
> **Pre-alpha / Foundation.** The Rust workspace and diagnostic CLI are available for technical evaluation. The desktop launcher and features below are planned; no public playable build is available yet.

## Vision

A modern, local-first launcher designed for fast installations, manageable modpacks and safe world recovery.

<picture>
  <source media="(max-width: 600px)" srcset="assets/readme/vision-mobile.svg" />
  <img src="assets/readme/vision.svg" alt="Planned: measured performance, isolated instances and reversible updates, local world snapshots, and reproducible modpacks." width="100%" />
</picture>

Performance will be evaluated against [repeatable benchmarks](https://github.com/QuarcLight/roadmap/blob/main/PERFORMANCE.md), not unverified claims. Accessibility, localization and customization are part of the [product roadmap](https://github.com/QuarcLight/roadmap/blob/main/ROADMAP.md).

## Roadmap

<a href="https://github.com/orgs/QuarcLight/projects/1"><img src="assets/readme/roadmap.svg" alt="Foundation is current; MVP, invited alpha, public beta and stable are planned." width="100%" /></a>

[**Live project board →**](https://github.com/orgs/QuarcLight/projects/1) · [Release gates](https://github.com/QuarcLight/roadmap/blob/main/ROADMAP.md) · [Changelog](https://github.com/QuarcLight/roadmap/blob/main/CHANGELOG.md)

## QuarcLight File System

<img src="assets/readme/qlfs.svg" alt="Planned QLFS architecture: portable manifests, transactional storage and compatible Minecraft files." width="100%" />

QLFS is a proposed application-level storage layer, not an operating system filesystem. It aims to make profiles, modpacks and world snapshots portable and recoverable.

**Proposed formats:** `.qlprofile` · `.qlpack` · `.qlworld` · `.qlsnapshot` · `.qlmanifest`

[Architecture notes](docs/ARCHITECTURE.md) · [Format details and validation gates](https://github.com/QuarcLight/roadmap/blob/main/ROADMAP.md)

## Development

The project currently uses Rust. To verify the foundation with Cargo installed:

```sh
git clone https://github.com/QuarcLight/QuarcLight.git
cd QuarcLight
cargo test --workspace --locked --offline
cargo run -p quarc-cli -- version
```

[Build and verification guide](docs/DEVELOPMENT.md) · [Contributing](CONTRIBUTING.md) · [Report a technical issue](https://github.com/QuarcLight/QuarcLight/issues)

## Community

<a href="https://discord.gg/8RdsDNWYTj"><img src="assets/readme/community.svg" alt="Join the official QuarcLight Discord." width="100%" /></a>

Discord is the official hub for announcements, discussion, support and early testing.

## Security

Required CI, CodeQL scanning, secret protection and protected branches are enabled. Report vulnerabilities privately through our [security policy](SECURITY.md). Signed releases are planned before public distribution.

## License

**[PolyForm Noncommercial 1.0.0](LICENSE)** · Source-available, not OSI-approved open source.

- **Permitted:** personal use, study, noncommercial modifications and redistribution under the license.
- **Commercial use:** monetized distributions, commercial servers or other use outside the license's permitted purposes require separate written permission. Contact the team in our [official Discord](https://discord.gg/8RdsDNWYTj).

The full license, including its specified exceptions, governs. [Rights](RIGHTS.md) · [Commercial rights](COMMERCIAL_RIGHTS.md) · [Trademark policy](TRADEMARKS.md)

<sub>QuarcLight is independent of Mojang and Microsoft. Minecraft and related marks belong to their respective owners. Official QuarcLight branding is separate from the software license; unofficial builds must not impersonate official releases.</sub>

---

<div align="center">
  <strong>QUARCLIGHT</strong><br />
  <sub>From idea to implementation. Built around a simple idea: the player should remain in control.</sub>
</div>

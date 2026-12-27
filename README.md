<div align="center">
  <img src="assets/quarclight-banner.png" alt="QuarcLight" width="100%" />
  <h2>Your game. Your worlds. Your control.</h2>
  <p>An independent, source-available Minecraft: Java Edition launcher in development.</p>
  <p>
    <a href="https://github.com/orgs/QuarcLight/projects/1"><img src="https://img.shields.io/badge/stage-pre--alpha-F9EEDE?style=for-the-badge&labelColor=0A0B10" alt="Pre-alpha" /></a>
    <a href="https://github.com/QuarcLight/QuarcLight/actions/workflows/ci.yml"><img src="https://img.shields.io/github/actions/workflow/status/QuarcLight/QuarcLight/ci.yml?branch=main&style=for-the-badge&labelColor=0A0B10&logo=github" alt="CI status" /></a>
    <a href="LICENSE"><img src="https://img.shields.io/badge/license-PolyForm%20NC-F9EEDE?style=for-the-badge&labelColor=0A0B10" alt="PolyForm Noncommercial 1.0.0" /></a>
  </p>
  <p>
    <a href="https://discord.gg/8RdsDNWYTj"><img src="https://img.shields.io/badge/COMMUNITY-JOIN%20DISCORD-F9EEDE?style=for-the-badge&logo=discord&logoColor=white&labelColor=0A0B10" alt="Join Discord" /></a>
    <a href="https://github.com/orgs/QuarcLight/projects/1"><img src="https://img.shields.io/badge/EXPLORE-PUBLIC%20ROADMAP-F9EEDE?style=for-the-badge&logo=github&labelColor=0A0B10" alt="Public interactive roadmap" /></a>
  </p>
  <p><a href="https://github.com/orgs/QuarcLight/projects/1">Roadmap</a> · <a href="#quarclight-file-system">Architecture</a> · <a href="#development">Development</a> · <a href="https://discord.gg/8RdsDNWYTj">Discord</a></p>
</div>

<p align="center"><strong>Pre-alpha / Foundation</strong><br />
The Rust workspace, QLFS storage foundation and diagnostic CLI are available for technical evaluation.<br />
This is a technical source preview, not a playable launcher or a safe tool for personal Minecraft worlds.</p>

<h2 align="center">Vision</h2>

<p align="center">A modern, local-first launcher designed for fast installations,<br />manageable modpacks and safe world recovery.</p>

<div align="center">
  <picture>
    <source media="(max-width: 600px)" srcset="assets/readme/quarc-polished-vision-mobile.svg" />
    <img src="assets/readme/quarc-polished-vision.svg" alt="Planned: measured performance, isolated instances and reversible updates, local world snapshots, and reproducible modpacks." width="100%" />
  </picture>
</div>

<p align="center">Performance will be evaluated against <a href="https://github.com/QuarcLight/roadmap/blob/main/PERFORMANCE.md">repeatable benchmarks</a>.<br />
Accessibility, localization and customization are part of the <a href="https://github.com/QuarcLight/roadmap/blob/main/ROADMAP.md">product roadmap</a>.</p>

<h2 align="center">Roadmap</h2>

<p align="center"><a href="https://github.com/orgs/QuarcLight/projects/1"><picture><source media="(max-width: 600px)" srcset="assets/readme/quarc-assembled-roadmap-mobile.svg" /><img src="assets/readme/quarc-assembled-roadmap.svg" alt="Foundation is current; MVP, invited alpha, public beta and stable are planned." width="100%" /></picture></a></p>

<p align="center"><a href="https://github.com/orgs/QuarcLight/projects/1"><strong>Live project board →</strong></a> · <a href="https://github.com/QuarcLight/roadmap/blob/main/ROADMAP.md">Release gates</a> · <a href="https://github.com/QuarcLight/roadmap/blob/main/CHANGELOG.md">Changelog</a></p>

<a name="quarclight-file-system"></a>
<h2 align="center">QuarcLight File System</h2>

<p align="center"><picture><source media="(max-width: 600px)" srcset="assets/readme/quarc-polished-qlfs-mobile.svg" /><img src="assets/readme/quarc-polished-qlfs.svg" alt="Planned QLFS architecture: portable manifests, transactional storage and compatible Minecraft files." width="100%" /></picture></p>

<p align="center">QLFS is an application-level storage foundation, not an operating system filesystem.<br />Its experimental Rust implementation includes verified content storage, versioned descriptors, journal recovery and synthetic-world snapshots.</p>
<p align="center"><strong>Versioned format foundations</strong><br />
<code>.qlprofile</code> · <code>.qlpack</code> · <code>.qlworld</code> · <code>.qlsnapshot</code> · <code>.qlmanifest</code></p>
<p align="center"><a href="docs/QLFS_TECHNICAL_PREVIEW.md">Technical preview and limitations</a> · <a href="docs/ARCHITECTURE.md">Architecture notes</a> · <a href="https://github.com/QuarcLight/roadmap/blob/main/ROADMAP.md">Format details and validation gates</a></p>

<a name="development"></a>
<h2 align="center">Development</h2>

<p align="center">The project currently uses Rust. Verify the foundation with Cargo installed:</p>

```sh
git clone https://github.com/QuarcLight/QuarcLight.git
cd QuarcLight
cargo fetch --locked
cargo test --workspace --locked --offline
cargo run -p quarc-cli -- version
```

<p align="center"><a href="docs/DEVELOPMENT.md">Build and verification guide</a> · <a href="CONTRIBUTING.md">Contributing</a> · <a href="https://github.com/QuarcLight/QuarcLight/issues">Technical issues</a></p>

<h2 align="center">Community</h2>

<p align="center"><a href="https://discord.gg/8RdsDNWYTj"><picture><source media="(max-width: 600px)" srcset="assets/readme/quarc-community-button-mobile.svg" /><img src="assets/readme/quarc-community-button.svg" alt="Join Discord: follow QuarcLight development, share ideas, and help shape what comes next." width="100%" /></picture></a></p>

<p align="center">Discord is the official hub for announcements, discussion, support and early testing.</p>

<p align="center">Project email: <a href="mailto:quarclight@gmail.com">quarclight@gmail.com</a></p>

<h2 align="center">Security</h2>

<p align="center">Required CI, CodeQL scanning, secret protection and protected branches are enabled.<br />
Report vulnerabilities privately through our <a href="SECURITY.md">security policy</a>.<br />
Signed releases are planned before public distribution.</p>

<h2 align="center">License</h2>

<p align="center"><strong><a href="LICENSE">PolyForm Noncommercial 1.0.0</a></strong> · Source-available, not OSI-approved open source.</p>

<p align="center"><strong>Permitted:</strong> personal use, study, noncommercial modifications and redistribution under the license.<br />
<strong>Commercial use:</strong> monetized distributions, commercial servers or other use outside the license's permitted purposes require separate written permission. Contact the team in our <a href="https://discord.gg/8RdsDNWYTj">official Discord</a>.</p>

<p align="center">The full license, including its specified exceptions, governs.<br />
<a href="RIGHTS.md">Rights</a> · <a href="COMMERCIAL_RIGHTS.md">Commercial rights</a> · <a href="TRADEMARKS.md">Trademark policy</a></p>

<p align="center"><sub>QuarcLight is independent of Mojang and Microsoft. Minecraft and related marks belong to their respective owners. Official QuarcLight branding is separate from the software license; unofficial builds must not impersonate official releases.</sub></p>

<p align="center"><picture><source media="(max-width: 600px)" srcset="assets/readme/quarc-polished-footer-mobile.svg" /><img src="assets/readme/quarc-polished-footer.svg" alt="QuarcLight — From idea to implementation. The player should remain in control." width="100%" /></picture></p>

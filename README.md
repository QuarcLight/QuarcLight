<p align="center"><img src="assets/quarclight-banner.png" alt="QuarcLight" width="720"></p>

# QuarcLight

Source-available development repository for the next-generation independent Minecraft Java Edition launcher.

**Status:** pre-alpha. This repository contains a dependency-free Rust workspace and diagnostic CLI, not a runnable Minecraft launcher yet.

- `crates/quarc-core` — shared domain core; no UI or network dependencies yet.
- `crates/quarc-cli` — minimal command-line entry point and smoke tests.
- `apps/desktop` — planned desktop application boundary.
- `docs` — development, architecture and decisions.
- `.github/workflows/ci.yml` — Windows, Linux and macOS checks.

## Local checks

```sh
cargo fmt --all -- --check
cargo clippy --workspace --all-targets --locked --offline -- -D warnings
cargo test --workspace --locked --offline
cargo build --workspace --locked --offline
cargo run -p quarc-cli -- version
```

Read [CONTRIBUTING](CONTRIBUTING.md), [security policy](SECURITY.md), [architecture](docs/ARCHITECTURE.md) and [rights](RIGHTS.md). Public direction: [QuarcLight roadmap](https://github.com/QuarcLight/roadmap).

This project is independent of Mojang and Microsoft. Software is licensed under [PolyForm Noncommercial 1.0.0](LICENSE). Noncommercial forks are permitted under the license. Commercial use outside its scope requires separate permission. Official branding is separate; see [RIGHTS](RIGHTS.md) and [TRADEMARKS](TRADEMARKS.md).

# ADR 0001 — Local-first native core

Status: adopted for initial scaffold.

Choose a Rust workspace with a reusable core and a small CLI. Desktop technology remains a separate decision. This permits headless tests and avoids tying file integrity to UI state. Alternatives: monolithic desktop-first code and a mandatory cloud service. Neither is needed for initial delivery.

Consequences: typed commands, shared tests for both frontends, deliberate boundary design, and measurement of performance rather than assuming native code alone is faster. Implementation of authentication, downloader and world storage awaits dedicated decisions.

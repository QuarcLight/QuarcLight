# Architecture

The initial workspace deliberately contains only the dependency-free core and CLI. This document describes the intended boundaries, not implemented features.

| Boundary | Responsibility |
|---|---|
| Core | Typed commands, domain model, errors, transactions and invariants |
| Metadata/provider | Authorized game metadata, version and modpack catalogs; stable adapter contracts |
| Storage | Instance manifests, content-addressed cache, journals, atomic writes |
| Runtime | Java discovery, entitlement-aware launch, process lifecycle and redacted progress events |
| World Vault | Closed-world local snapshots, integrity checks, restore preview and recovery |
| Desktop | Thin responsive UI consuming the same typed Core commands as CLI |
| Distribution | Signed release artifacts, update verification, rollback and platform compatibility |

Prefer local-first processing without mandatory QuarcLight cloud accounts. Minecraft licensing and official authentication remain separate requirements. Never store session secrets in logs or embed API credentials in distributable code. Package providers are selected only after checking their access and redistribution terms.

Use explicit plan/apply boundaries for installation, migration and upgrades. Preserve original data until verification and commit. Fail closed on invalid signatures, dangerous archive paths or unknown ownership. Make tests deterministic with sample instances and fake providers.

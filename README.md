# Similaire
A catalog of almost every software that exists. This will help the users narrow down what they want to build given the existence of other ideas.

## Status

The engine is done. Once a day it collects app listings, holds back anything risky and publishes a signed catalog: [the newest one](https://github.com/Rellebruhh/Similaire/releases/latest). The first, on 2026-12-27, had 57,020 apps. The website and the MCP server are being built by contributors.

## Layout

| Path | What it holds |
|---|---|
| `schema/` | The contract: what a catalog entry and a snapshot look like |
| `policy/` | Sources, safety rules, limits, categories and takedown list, edited by pull request |
| `fixtures/` | A sample catalog to build against now, and the cases the safety gate must pass |
| `services/harvester/` | Go. Collects from 18 public indexes, APIs and launch sites, builds and checks snapshots |
| `services/engine/` | Rust. Cleans text, applies the safety rules, merges duplicates. No network code |
| `services/mcp/` | MCP server, arriving in its own pull request |
| `apps/web/` | Website, arriving in its own pull request |
| `docs/` | [Architecture](docs/ARCHITECTURE.md), [how to use the catalog](docs/CONTRACT.md), [runbook for maintainers](docs/RUNBOOK.md), plans |

## Quick start

You need Go 1.24 or newer and Rust through [rustup](https://rustup.rs). Both download the exact pinned version on first use.

```bash
make test
make lint
make check
GITHUB_TOKEN=$(gh auth token) make harvest   # the whole daily run on your machine, over an hour, publishes nothing
```

Building the website or the MCP server? Start with [docs/CONTRACT.md](docs/CONTRACT.md) and `fixtures/catalog.sample.ndjson`.

## Safety

Similaire lists software made by other people. It never hosts, downloads or runs it. Every entry has to pass automatic checks and is compared with the threat lists again every day, but no check can prove that an app is safe. See [SECURITY.md](SECURITY.md).

## License

[AGPL-3.0-only](LICENSE)

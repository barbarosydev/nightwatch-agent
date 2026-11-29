# Nightwatch

Offline AI on-call agent for edge fleets. Reads noisy station log bursts, picks the root cause with a local fine-tuned specialist in Ollama, enforces your `policy.yaml`, records every decision in an embedded ClickHouse database, and pages a human via Vonage only when needed. Raw logs never leave the machine.

- **Product site, docs & engineering blog:** https://barbarosydev.github.io/nightwatch-agent/ (source in [`site/`](site/))
- **Benchmarks & partner deep dives:** [`site/blog/`](site/blog/) (distil labs, Google DeepMind Gemma 4, ClickHouse chDB, Vonage, Aikido)

## Quickstart

```sh
# 1. Install (links `nightwatch` onto PATH, fetches ClickHouse chDB + specialist model)
curl -fsSL https://raw.githubusercontent.com/barbarosydev/nightwatch-agent/main/install.sh | sh

# 2. Check Ollama, specialist model, embedded ClickHouse, and policy
nightwatch doctor

# 3. Watch the calm built-in station simulator (also serves http://127.0.0.1:8000)
nightwatch run --simulator
```

## Local Development

```sh
# Fetch libchdb into ~/.nightwatch/lib
task setup:chdb

# Build, lint, and test
task ci

# Build 4 standalone macOS Apple Silicon per-model bundles
task package:macos

# Preview the product website, docs, and engineering blog locally
python3 -m http.server 4173 --bind 127.0.0.1 --directory site
```

See [AGENTS.md](AGENTS.md) for architecture, MCP configuration (`.mcp.json`), and safety rules.

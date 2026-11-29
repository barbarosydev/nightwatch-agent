<div align="center">

<a href="https://barbarosydev.github.io/nightwatch-agent/">
  <img src="site/assets/img/logo.svg" alt="Nightwatch logo" width="56" height="56">
</a>

# Nightwatch

**Edge incidents, fixed on the edge — open-source, 100% offline AI on-call agent.**

[![Product Website](https://img.shields.io/badge/Website-barbarosydev.github.io-0A0F1E?style=for-the-badge)](https://barbarosydev.github.io/nightwatch-agent/)
[![Demo Video](https://img.shields.io/badge/Demo_Video-Watch_on_YouTube-FF0000?style=for-the-badge&logo=youtube&logoColor=white)](https://youtu.be/U0MDC8NO8RQ)
[![Hugging Face Models](https://img.shields.io/badge/Hugging_Face-4_Round_3_GGUFs-FFD21E?style=for-the-badge&logo=huggingface&logoColor=000)](https://huggingface.co/barbarosydev/nightwatch-r3-gguf)
[![License: MIT](https://img.shields.io/badge/License-MIT-22C55E?style=for-the-badge)](LICENSE)

**`97.5%` held-out accuracy** · **`203 ms` median latency** · **`610 MB – 3.46 GB` on-device** · **`0` unsafe actions past guardrails** · **`0 B` raw logs sent**

[Product Website](https://barbarosydev.github.io/nightwatch-agent/) · [Watch Demo Video](https://youtu.be/U0MDC8NO8RQ) · [Docs & Quickstart](https://barbarosydev.github.io/nightwatch-agent/docs/quickstart.html) · [Models on Hugging Face](https://huggingface.co/barbarosydev/nightwatch-r3-gguf) · [Engineering Blog](https://barbarosydev.github.io/nightwatch-agent/blog/)

</div>

---

<p align="center">
  <a href="https://barbarosydev.github.io/nightwatch-agent/">
    <img src="site/assets/img/console-preview.png" alt="Nightwatch local console at 127.0.0.1:8000 showing live station log stream, root-cause JSON tool call, deterministic guardrail checks, and AUTO/ASK/NEVER policy lanes" width="100%">
  </a>
</p>

<p align="center">
  <em>Built-in zero-CDN local console served at <code>http://127.0.0.1:8000</code> — <a href="https://youtu.be/U0MDC8NO8RQ">watch the walkthrough video</a> or <a href="https://barbarosydev.github.io/nightwatch-agent/">explore the interactive product page</a>.</em>
</p>

## Why Nightwatch?

When a spool disk fills up at 2:14 AM on a remote depot, factory floor, or vehicle bay, conventional alerting wakes an engineer for twenty follow-on errors — while cloud AI SRE tools need internet access and ship sensitive logs (VINs, emails, internal IPs, tokens) off-site.

Nightwatch runs **directly on the machine it watches**:

- **Root cause, not the last red line:** A distilled local specialist in Ollama reads noisy 5–15 line log bursts (cascades, German syslog, JSON, CEF, prompt-injection attempts) and emits **one** structured tool call in ~200 ms.
- **Deterministic safety net:** Strict 6-tool JSON schema, lexical grounding against the log window, shell-metacharacter blocking, and zero retries. Any violation fails closed to `escalate`.
- **Three clear policy lanes (`~/.nightwatch/policy.yaml`):** `AUTO` runs routine fixes (simulated in v1.0), `ASK` holds risky actions behind a one-time Vonage Verify v2 SMS/Voice 2FA code, and `NEVER` blocks protected targets (`sshd`, `systemd`, `kernel`, `/`, `/etc`) and pages a human.
- **Embedded ClickHouse (`chDB`) audit trail:** Monthly partitioned tables, 90-day hourly `AggregatingMergeTree` rollups, SHA-256 hash-chained records (`nightwatch audit verify`), CSV exports, and read-only SQL — with no external database server.
- **Zero raw log egress:** Inference is loopback-locked (`127.0.0.1:11434`). Optional Vonage SMS/Voice paging uses fixed `<=160`-char GSM-7 templates carrying zero log text and zero PII.

```mermaid
flowchart LR
  Logs["Station Logs\n(file / journalctl / simulator)"] --> Model["Local Ollama Specialist\n(127.0.0.1 · temp=0 · ~203 ms)"]
  Model --> Guard["Deterministic Guardrails\n(schema · grounding · no shell chars)"]
  Guard --> Policy["policy.yaml Gate\nAUTO | ASK (2FA) | NEVER"]
  Policy --> CH["Embedded ClickHouse (chDB)\nSHA-256 chain · MV rollups · SQL"]
  Policy -. "Optional (0B raw logs)" .-> Vonage["Vonage Verify v2 / SMS / Voice\nstore-and-forward · <=160 chars"]
```

## Quickstart (5 Minutes, Runs Everywhere)

Requires **macOS (Apple Silicon)** or **Linux (x86_64 / arm64)** with [Ollama](https://ollama.com/) running locally.

```sh
# 1. Install `nightwatch`, embedded ClickHouse (`libchdb`), and the best model for your RAM
curl -fsSL https://raw.githubusercontent.com/barbarosydev/nightwatch-agent/main/install.sh | sh

# 2. Verify Ollama, specialist model, embedded ClickHouse, and policy
nightwatch doctor

# 3. Watch the built-in station simulator (also serves http://127.0.0.1:8000)
nightwatch run --simulator
```

Switch or add specialist tiers anytime (downloaded from Hugging Face with pinned SHA-256 verification and resumable transfers):

```sh
# Inspect published tiers vs what is installed in local Ollama
nightwatch models

# Pull a specific tier (default | balanced | small | tiny | all) without reinstalling the binary
curl -fsSL https://raw.githubusercontent.com/barbarosydev/nightwatch-agent/main/install.sh | sh -s -- --model-only --model balanced
```

## Four Distilled Models on Hugging Face

All four Round 3 text-only GGUF specialists, Ollama Modelfiles, and `SHA256SUMS.txt` are published at **[huggingface.co/barbarosydev/nightwatch-r3-gguf](https://huggingface.co/barbarosydev/nightwatch-r3-gguf)**. Even the **610 MB** `tiny` tier beats untuned **Gemma 4 12B** (`87.5%`) on our locked 40-incident held-out exam:

| Tier | Ollama Tag | Base Model | Quant | Size | RAM Rule | Held-Out Tool+Args | Median Latency |
| --- | --- | --- | --- | ---: | --- | ---: | ---: |
| **`default`** | `nightwatch-gemma4-e2b` | Gemma 4 E2B | `Q5_K_M` | 3.46 GB | ≥ 12 GB | **97.5%** | 203 ms |
| **`balanced`** | `nightwatch-qwen35-2b` | Qwen3.5 2B | `Q5_K_M` | 1.35 GB | 6–11 GB | **95.0%** | 332 ms |
| **`small`** | `nightwatch-qwen35-0.8b` | Qwen3.5 0.8B | `Q8_0` | 774 MB | 4–5 GB | **92.5%** | 208 ms |
| **`tiny`** | `nightwatch-qwen3-0.6b` | Qwen3 0.6B | `Q8_0` | 610 MB | < 4 GB | **90.0%** | 104 ms |
| *Reference* | *`gemma4:12b` (untuned)* | *Gemma 4 12B* | — | *7.36 GB* | — | *87.5%* | *378 ms* |

See the [Models Guide](https://barbarosydev.github.io/nightwatch-agent/docs/models.html) for manual `curl` + `ollama create` instructions and air-gapped installation, or read the [Benchmark Deep Dive](https://barbarosydev.github.io/nightwatch-agent/blog/benchmarks.html) and [distillation pipeline repository](https://github.com/barbarosydev/Nightwatch).

## Built With

- **[distil labs](https://barbarosydev.github.io/nightwatch-agent/blog/integrations.html#distil)** — Teacher evaluation, synthetic data expansion (`36 -> 1,513` verified rows), and distillation for all 4 specialists (`$7.28` total spend).
- **[Google DeepMind Gemma 4 & Qwen](https://barbarosydev.github.io/nightwatch-agent/blog/integrations.html#models)** — Open weights slimmed to text-only GGUF for fast local inference.
- **[ClickHouse (`chDB`)](https://barbarosydev.github.io/nightwatch-agent/blog/integrations.html#clickhouse)** — Embedded in-process OLAP engine for hash-chained audit logs, hourly rollups, and read-only SQL.
- **[Vonage](https://barbarosydev.github.io/nightwatch-agent/blog/integrations.html#vonage)** — Verify v2 2FA approval codes, zero-PII store-and-forward SMS alerts, and Voice TTS escalation.
- **[Aikido Security](https://barbarosydev.github.io/nightwatch-agent/blog/integrations.html#aikido)** — Continuous SAST, secret, and supply-chain scanning across MCP, pre-commit, and GitHub PR gates.

## Local Development

```sh
# Fetch pinned, SHA-256-verified libchdb into ~/.nightwatch/lib
task setup:chdb

# Run format, vet, gitleaks, Aikido secrets scan, race-detector tests, and pure-Go build
task ci

# Build 4 standalone air-gapped macOS Apple Silicon per-model .tar.gz bundles
task package:macos

# Preview the product website, docs, and engineering blog locally
python3 -m http.server 4173 --bind 127.0.0.1 --directory site
```

See [AGENTS.md](AGENTS.md) for architecture details, MCP configuration (`.mcp.json`), and safety rules.

# Nightwatch Agent

Offline local AI on-call agent for edge fleets, written in **Go** with embedded **ClickHouse (`chdb-go/v2`)**, local **Ollama** specialists, deterministic guardrails, PII redaction, and optional **Vonage** SMS / Verify v2 2FA / Voice escalation.

## Architecture

- **Single-turn local inference (`internal/ollama`, `internal/models`):** Loopback-only (`127.0.0.1:11434`, `temperature=0.0`, `think=false`, no proxies/redirects). Auto-detects clean `nightwatch-*` tags and local Round 3 `-r3-*` tags (`gemma4-e2b`, `qwen35-2b`, `qwen35-0.8b`, `qwen3-0.6b`). `nightwatch models` lists the 4 published Round 3 specialists hosted on Hugging Face (`barbarosydev/nightwatch-r3-gguf`) alongside local Ollama install status; `install.sh` fetches weights with pinned SHA-256 verification and supports `--model-only` and `--model all`.
- **Deterministic zero-trust guardrails (`internal/guardrails`):** Exact 6-tool schema validation, single-call enforcement, bounded lexical grounding against the log window, and shell metacharacter blocking. Any error fails closed to `escalate(...)` with zero retries.
- **Declarative YAML policy (`internal/policy`):** Re-read on every decision from `~/.nightwatch/policy.yaml` (`auto` / `ask` / `never` / `escalation`). `never` always wins; unknown targets fail closed to `NEVER`. All remediation actions are strictly **simulated**.
- **Zero raw log egress (`internal/redaction`):** Linear-time RE2 scrubbing of tokens, emails, VINs, IPv4/IPv6, usernames, and phone numbers. Raw log text never leaves the host or enters ClickHouse.
- **Embedded ClickHouse audit store (`internal/audit`):** `chdb-go/v2` backed by `~/.nightwatch/audit` (`triage` partitioned by `toYYYYMM(ts)`, 90-day hourly `AggregatingMergeTree` rollup MV, `approvals`, `outbox`, SHA-256 hash chain, read-only SQL, CSV export).
- **Vonage outbound channel (`internal/vonage`):** Off unless `VONAGE_API_KEY`, `VONAGE_API_SECRET`, and `NIGHTWATCH_ONCALL_NUMBER` are set (and `NIGHTWATCH_VONAGE != 0`). Verify v2 2FA (SMS + Voice fallback + cancel), zero-PII GSM-7 <=160-char store-and-forward SMS outbox (max 6/hr + quiet hours), and Voice API TTS on unacknowledged `BLOCK`/`CRITICAL` (with Verify voice fallback / offline mode).
- **Embedded Local Console (`internal/server`):** Served automatically at `http://127.0.0.1:8000` by `nightwatch run` (`Live`, `Approvals`, `Reports`, `SQL` with 6 ClickHouse OLAP presets). Zero CDN, strict CSP + COOP/CORP/Permissions-Policy, loopback `Host` & exact-authority same-origin CSRF checks, `/api/approvals/` rate limiting, formula-safe CSV export, text-node DOM only, plus lock-safe loopback proxy endpoints for CLI commands.
- **Product Website, Docs & Engineering Blog (`site/`):** Static, strict-CSP, zero-CDN product landing page, user documentation (`site/docs/`), and technical engineering blog (`site/blog/`), deployed to `https://barbarosydev.github.io/nightwatch-agent/` via `.github/workflows/pages.yml`. Preview locally with `python3 -m http.server 4173 --bind 127.0.0.1 --directory site`.

## Commands

Use `task` (see `Taskfile.yml`):

| Command | Purpose |
| --- | --- |
| `task setup:chdb` | Install pinned, SHA-256-verified `libchdb` (`v26.11.1`) into `.nightwatch/lib` and `~/.nightwatch/lib` |
| `task build` | Build pure-Go `./bin/nightwatch` (`CGO_ENABLED=0`, loads `libchdb.so` via `purego`) |
| `task test` | Run `go test -v -count=1 ./...` |
| `task test:race` | Run `go test -race -count=1 ./...` |
| `task lint` | `gofmt` check, `go vet ./...`, `gitleaks`, offline `aikido-local-scanner pre-commit-scan` |
| `task ci` | Full gate (`task lint` + `task test:race` + `task build`) |
| `task package:macos` | Build 4 offline macOS per-model `.tar.gz` bundles in `dist/` |

## Hard Rules

1. **Never commit or push directly on `main`** (after initial repo bootstrap); open a feature branch and PR, and never merge your own PR.
2. **Zero secrets** in code, tests, docs, logs, or audit records (`gitleaks` must pass).
3. **100% offline core.** Never add external CDNs, mandatory cloud keys, or non-loopback inference hosts. Only Vonage endpoints may receive outbound traffic, and never with raw log text or PII.
4. **Simulated actions only.** Never execute real host `systemctl`, `launchctl`, or `rm` commands.
5. **Strict UI CSP.** No inline `<script>`, no inline `style=""`, no `innerHTML` with dynamic data.

## MCP Servers (`.mcp.json`)

- `aikido` — SAST / secret / dependency scans on changed files (`@aikidosec/mcp`).
- `vonage-docs` — Live Vonage Verify v2 / SMS / Voice API documentation (read-only, zero spend).
- `clickhouse-chdb` — Read-only inspection of `~/.nightwatch/audit` via `mcp-clickhouse` in chDB mode.

## Review Checklists

- Before opening a PR: `.claude/agents/pr-verifier.md`
- After touching guardrails, redaction, policy, audit, Vonage, or UI: `.claude/agents/security-auditor.md`

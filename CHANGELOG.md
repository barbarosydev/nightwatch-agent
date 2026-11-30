# Changelog

All notable changes to Nightwatch are documented here. The format follows [Keep a Changelog](https://keepachangelog.com/en/1.1.0/), and the project uses [Semantic Versioning](https://semver.org/).

## [1.1.0] - Unreleased

### Added

- **`nightwatch models`** lists the four published Round 3 specialists on Hugging Face next to their local Ollama install and active status, with copy-paste install commands (`--json` supported). It talks to loopback Ollama only and adds no outbound HTTP to the binary.
- **Hugging Face distribution** of all four text-only GGUF specialists, Ollama Modelfiles, license notices, and `SHA256SUMS.txt` at [`barbarosydev/nightwatch-r3-gguf`](https://huggingface.co/barbarosydev/nightwatch-r3-gguf).
- **Installer model modes:** `--model-only`, `--model <default|balanced|small|tiny|all>`, and `--force`, plus resumable atomic downloads (`curl -C -` into `.part`, verify, then `mv`).
- **Installer PATH linking:** symlinks `nightwatch` into the first writable directory on `$PATH`, falling back to an idempotent shell-profile export (`NIGHTWATCH_NO_PATH_LINK=1` opts out).
- Release tarballs now bundle `install.sh`, so tarball users can fetch and register models with `./install.sh --model-only`. That step downloads the GGUF weights and Modelfiles; fully air-gapped hosts should use the offline macOS bundles built by `task package:macos`.
- **Product website, docs, and engineering blog** under `site/`, deployed to GitHub Pages: a models guide, CLI reference, policy, escalation, and reporting docs, plus deep dives on benchmarks, architecture, and integrations.
- A sixth console SQL preset (`chain`) that verifies the SHA-256 audit chain with `lagInFrame`.
- Open Graph social preview image, community health files (`CONTRIBUTING.md`, `SECURITY.md`, `CODE_OF_CONDUCT.md`, issue and PR templates), and this changelog.

### Changed

- Go toolchain upgraded from `1.24` (EOL) to `1.27.4`; CI and release workflows read the version from `go.mod`.
- `escalate` and `ignore` decisions now show **ESCALATED** / **IGNORED** in the console (instead of a green `AUTO` badge) and `ESCALATE` / `IGNORE` in `nightwatch run` output.
- The `rollups` SQL preset now shows `quantilesMerge(0.5, 0.95)` latency and `sumMapMerge` PII tallies.
- Site copy rewritten around the `AUTO` / `ASK` / `NEVER` lanes used by `policy.yaml`, the console, and the CLI.

### Security

- **Installer integrity fails closed:** every GGUF and Modelfile is now checked against a pinned SHA-256 digest (`v1.0.0` did not verify model downloads), corrupted partial downloads are deleted, and a missing digest or missing hash tool aborts the install. `doctor` preflight runs only against the managed install binary.
- **Audit store:** removed all `fmt.Sprintf` SQL construction in favour of static allowlisted prefixes and integer epoch-ms timestamps.
- **File access:** policy, PEM key, and log reads are confined with `os.OpenRoot`, with fail-closed size caps (`1 MiB` policy, `64 KiB` key). Log rotation opens the new file before closing the old one and fails loudly when a rotation is rejected (for example an external symlink).
- **Local console:** loopback `Host` validation against DNS rebinding, exact-authority `Origin` + `Sec-Fetch-Site` CSRF checks, `COOP` / `CORP` / `Permissions-Policy` headers, `/api/approvals/` rate limiting (`20/min`), generic `500` bodies, and spreadsheet-formula-safe CSV export.
- **Supply chain and CI:** every GitHub Action is pinned to a full commit SHA, workflows default to `permissions: {}`, `persist-credentials: false` on checkout, `actions/download-artifact` upgraded to `v8.0.2` (CVE-2024-42471), and pinned SHA-256-verified `gitleaks` and `chdb-core v26.11.1` downloads.

## [1.0.0] - 2026-11-29

Initial public release, built at **Big Berlin Hack** for the distil labs "Going Offline" track.

- Single pure-Go binary (`CGO_ENABLED=0`, `libchdb` loaded via `purego`) for macOS arm64 and Linux amd64/arm64.
- Loopback-only Ollama inference with four distilled Round 3 specialists and RAM-based tier selection.
- Deterministic guardrails: strict 6-tool schema, single-call enforcement, lexical grounding, shell-metacharacter blocking, and fail-closed `escalate`.
- `policy.yaml` gate with `AUTO` / `ASK` / `NEVER` lanes; all remediation handlers simulated.
- Linear-time PII redaction; raw log text never leaves the host.
- Embedded ClickHouse (`chDB`) audit store with monthly partitions, hourly rollups, a SHA-256 hash chain, read-only SQL, and CSV export.
- Optional Vonage Verify v2 2FA approvals, zero-PII store-and-forward SMS, and Voice TTS escalation.
- Zero-CDN local console at `http://127.0.0.1:8000` and a built-in station simulator.

[1.1.0]: https://github.com/barbarosydev/nightwatch-agent/compare/v1.0.0...HEAD
[1.0.0]: https://github.com/barbarosydev/nightwatch-agent/releases/tag/v1.0.0

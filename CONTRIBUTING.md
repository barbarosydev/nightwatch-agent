# Contributing to Nightwatch

Thanks for helping make Nightwatch better. This guide covers the dev loop and the rules every change has to keep. [AGENTS.md](AGENTS.md) holds the full architecture notes.

## Prerequisites

- **Go** at the version pinned in [`go.mod`](go.mod)
- **[Task](https://taskfile.dev/)** for the build and test targets in [`Taskfile.yml`](Taskfile.yml)
- **[Ollama](https://ollama.com/)** running locally, if you want to exercise real inference
- **[gitleaks](https://github.com/gitleaks/gitleaks)** for the secrets gate (optional locally, enforced in CI)

## Dev Loop

```sh
# One-time: fetch the pinned, SHA-256-verified libchdb
task setup:chdb

# Iterate
task build                      # ./bin/nightwatch (pure Go, CGO_ENABLED=0)
task test                       # go test -v -count=1 ./...
./bin/nightwatch run --simulator

# Before you push: format, vet, secrets scan, race tests, build
task ci
```

Preview the website, docs, and blog with `python3 -m http.server 4173 --bind 127.0.0.1 --directory site`.

## Hard Rules

Pull requests that break these will not be merged:

1. **100% offline core.** No external CDNs, no mandatory cloud keys, and no non-loopback inference hosts. Only Vonage endpoints may receive outbound traffic, and never with raw log text or PII.
2. **Simulated actions only.** Never execute real host `systemctl`, `launchctl`, or `rm` commands.
3. **Fail closed.** Guardrail, policy, or parsing errors must end in `escalate`, never in a looser action.
4. **Zero secrets** in code, tests, docs, logs, or audit records. `gitleaks` must pass.
5. **Strict UI CSP.** No inline `<script>`, no inline `style=""`, and no `innerHTML` with dynamic data, in both the console and `site/`.

## Pull Requests

- Branch from `main` and open a PR; nobody pushes to `main` directly.
- Use [Conventional Commits](https://www.conventionalcommits.org/) for titles, for example `feat(models): ...`, `fix(security): ...`, `docs(site): ...`.
- Add or update tests for behaviour changes, especially in `guardrails`, `policy`, `redaction`, `audit`, `vonage`, and `server`.
- Keep docs in sync: if you change a flag, preset, or default, update `README.md`, `AGENTS.md`, and the matching page in `site/docs/`.
- Add a line under **Unreleased** in [CHANGELOG.md](CHANGELOG.md).

## Reporting Bugs and Security Issues

Open a [bug report](https://github.com/barbarosydev/nightwatch-agent/issues/new/choose) for functional problems. **Do not** file security issues publicly; follow [SECURITY.md](SECURITY.md) instead.

By contributing you agree that your contributions are licensed under the [MIT License](LICENSE) and that you will follow the [Code of Conduct](CODE_OF_CONDUCT.md).

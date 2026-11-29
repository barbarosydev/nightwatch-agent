# PR Verifier Checklist (Read-Only)

Run before opening or updating any pull request:

1. **Branch & Diff Hygiene**
   - `git status -sb` is clean on a feature branch (not `main`).
   - No accidental artifacts (`*.gguf`, `*.dylib`, `.nightwatch/`, `.env`, `*.key`, `*.pem`).
2. **Quality Gate**
   - `task ci` exits `0` (`gofmt`, `go vet ./...`, `gitleaks`, `go test -race ./...`, `task build`).
   - Run Aikido MCP `scan` on changed files; record any non-zero findings before proceeding.
3. **Product Parity**
   - CLI flags, policy schema, and ClickHouse `triage` columns match `AGENTS.md` and `nightwatch-site`.
   - Zero raw log leakage in unit tests, CLI output, CSV exports, and Vonage templates.

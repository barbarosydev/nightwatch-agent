# Security Policy

Nightwatch sits next to production logs and decides what may run on a host, so security reports are taken seriously.

## Supported Versions

| Version | Supported |
| --- | --- |
| `1.1.x` | Yes |
| `1.0.x` | No, please upgrade (it predates the hardening listed in the [CHANGELOG](CHANGELOG.md)) |

## Reporting a Vulnerability

**Please do not open a public issue.** Report privately through GitHub:

1. Go to **[Security → Report a vulnerability](https://github.com/barbarosydev/nightwatch-agent/security/advisories/new)**.
2. Describe the issue, affected version (`nightwatch --version`), and steps to reproduce. A minimal log window or `policy.yaml` that triggers it helps a lot.

You will get an acknowledgement on a best-effort basis, usually within a few days. Once a fix is ready it ships in a patch release, and the advisory is published with credit to you unless you prefer to stay anonymous.

## In Scope

Issues that break one of Nightwatch's safety guarantees, for example:

- **Guardrail or policy bypass:** a model output or log window that leads to a tool call outside the 6-tool schema, an ungrounded target, or an action in a looser lane than `policy.yaml` allows.
- **Data egress:** raw log text, or PII the redactor should catch, reaching ClickHouse, Vonage, or any network destination.
- **Local console:** CSRF, DNS rebinding, XSS, or CSP bypass against `127.0.0.1:8000`.
- **Audit integrity:** forging or rewriting audit records without `nightwatch audit verify` detecting it.
- **Supply chain:** installer or release paths that accept unverified binaries, `libchdb`, Modelfiles, or GGUF weights.
- **Host safety:** anything that makes Nightwatch execute a real host command.

## Out of Scope

- Model accuracy on benign inputs (open a regular issue instead).
- Attacks that already require root on the monitored host or write access to `~/.nightwatch/`.
- Vulnerabilities in Ollama, chDB, or Vonage themselves; please report those upstream.

# Security Auditor Checklist (Read-Only)

Review after editing `guardrails`, `redaction`, `policy`, `audit`, `vonage`, `ollama`, or `server`:

1. **Offline Core & Egress**
   - Ollama client strictly rejects non-loopback hosts, HTTP redirects, and proxy env vars.
   - Vonage is the sole outbound HTTP channel, gated off unless credentials are set and `NIGHTWATCH_VONAGE != 0`.
   - Outbound SMS and Voice TTS strings come strictly from closed templates + `GuardPageText` (<=160 single-septet GSM-7 chars, 0 PII, 0 raw logs).
2. **Guardrails & Policy Fail-Closed**
   - Malformed JSON, `!= 1` tool call, unknown tools, extra args, shell metacharacters, and ungrounded IDs all fall back to `escalate`.
   - `never` targets always win over `auto`; unknown services/mounts escalate; zero real host OS remediation calls exist.
3. **ClickHouse & Audit Integrity**
   - User-supplied SQL runs strictly with `readonly=1` (no writes, no `url()`/`file()` SSRF).
   - `triage` rows never store raw logs or phone numbers; `audit verify` catches edits/deletions.
4. **Local Console CSP & XSS**
   - Strict CSP header (`default-src 'self'; script-src 'self'; style-src 'self'; connect-src 'self'; frame-ancestors 'none'`).
   - Zero `innerHTML`, zero inline scripts/styles, zero external CDNs.
5. **Secrets & Supply Chain**
   - `gitleaks detect` clean; Aikido MCP `scan` run on changed files; private keys and API secrets never logged.

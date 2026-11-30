## Summary

<!-- What does this change and why? Link related issues with "Closes #123". -->

## Checklist

- [ ] `task ci` passes locally (gofmt, vet, gitleaks, race tests, build)
- [ ] Tests added or updated for behaviour changes
- [ ] Core stays offline: no CDNs, cloud keys, or non-loopback inference hosts
- [ ] Actions stay simulated; errors still fail closed to `escalate`
- [ ] No secrets, raw logs, or PII in code, tests, docs, or fixtures
- [ ] UI changes keep strict CSP (no inline `<script>`, `style=""`, or dynamic `innerHTML`)
- [ ] Docs (`README.md`, `AGENTS.md`, `site/docs/`) and `CHANGELOG.md` updated if behaviour changed

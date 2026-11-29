#!/usr/bin/env bash
# PostToolUse hook for Write/Edit: auto-format edited .go files.
set -euo pipefail

command -v jq >/dev/null 2>&1 || exit 0
command -v gofmt >/dev/null 2>&1 || exit 0

payload="$(cat)"
file="$(jq -r '.tool_input.file_path // empty' <<<"$payload")"
if [[ -n "$file" && "$file" == *.go && -f "$file" ]]; then
  gofmt -w "$file"
fi

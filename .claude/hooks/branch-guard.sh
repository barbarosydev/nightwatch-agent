#!/usr/bin/env bash
# PreToolUse hook for Bash: block commits/pushes on main and self-merging PRs.
set -euo pipefail

command -v jq >/dev/null 2>&1 || exit 0

input="$(cat)"
cmd="$(jq -r '.tool_input.command // empty' <<<"$input")"
[[ -n "$cmd" ]] || exit 0

if grep -Eq '(^|[;&|(`[:space:]])gh[[:space:]]+pr[[:space:]]+merge([[:space:]]|$)' <<<"$cmd"; then
  echo "Blocked by .claude/hooks/branch-guard.sh: never merge your own PR." >&2
  exit 2
fi

git_sub='(^|[;&|(`[:space:]])git([[:space:]]+-[Cc][[:space:]]+[^[:space:]]+)*[[:space:]]+'
grep -Eq "${git_sub}(commit|push)([[:space:]]|$)" <<<"$cmd" || exit 0

dir="${CLAUDE_PROJECT_DIR:-.}"
branch="$(git -C "$dir" branch --show-current 2>/dev/null || true)"
if [[ "$branch" == "main" ]]; then
  echo "Blocked by .claude/hooks/branch-guard.sh: switch to a feature branch before committing or pushing." >&2
  exit 2
fi

if grep -Eq "${git_sub}push([[:space:]].*)?[[:space:]](origin[[:space:]]+)?[+]?([^[:space:]]*:)?(refs/heads/)?main([[:space:]]|$)" <<<"$cmd"; then
  echo "Blocked by .claude/hooks/branch-guard.sh: never push directly to main." >&2
  exit 2
fi
exit 0

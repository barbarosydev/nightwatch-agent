#!/usr/bin/env bash
# Offline, token-free Aikido secrets scan of staged changes (`aikido-local-scanner pre-commit-scan`).
# Warns and passes when aikido-local-scanner is not installed (gitleaks still gates CI),
# unless NIGHTWATCH_REQUIRE_AIKIDO=1. Bypass once with AIKIDO_SKIP_PRE_COMMIT=1.
set -euo pipefail

REPO_ROOT="$(cd "$(dirname "$0")/.." && pwd)"

if [[ "${AIKIDO_SKIP_PRE_COMMIT:-}" == "1" ]]; then
  echo "warn aikido secrets scan skipped (AIKIDO_SKIP_PRE_COMMIT=1)"
  exit 0
fi

scanner="$(command -v aikido-local-scanner || true)"
if [[ -z "$scanner" && -x "$HOME/.local/bin/aikido-local-scanner" ]]; then
  scanner="$HOME/.local/bin/aikido-local-scanner"
fi

if [[ -z "$scanner" ]]; then
  if [[ "${NIGHTWATCH_REQUIRE_AIKIDO:-}" == "1" ]]; then
    echo "err  aikido-local-scanner not installed" >&2
    exit 1
  fi
  echo "warn aikido-local-scanner not installed; relying on gitleaks + GitHub Aikido PR checks"
  exit 0
fi

exec "$scanner" pre-commit-scan "$REPO_ROOT"

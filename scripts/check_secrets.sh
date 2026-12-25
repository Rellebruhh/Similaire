#!/usr/bin/env bash
# Fails if anything that looks like a real secret would be committed. Any scanner error is also a failure.
set -euo pipefail
cd "$(dirname "$0")/.."

PATTERNS='BEGIN ([A-Z]+ )?PRIVATE KEY'
PATTERNS+='|gh[pousr]_[0-9A-Za-z]{36}|github_pat_[0-9A-Za-z_]{40,}'
PATTERNS+='|AIza[0-9A-Za-z_-]{35}|sk-[0-9A-Za-z_-]{20,}|eyJhbGciOi[0-9A-Za-z._-]{40,}'
PATTERNS+='|URLHAUS_AUTH_KEY[[:space:]]*[=:][[:space:]]*[0-9a-f]{20,}|files/exports/[0-9a-f]{20,}'

status=0
found=$(git grep -nIE --untracked -e "$PATTERNS" -- ':!scripts/check_secrets.sh') || status=$?
if [[ $status -gt 1 ]]; then
  echo "ERROR: secret scan did not run (git grep exit $status)." >&2
  exit 2
fi
if [[ -n "$found" ]]; then
  echo "ERROR: possible secret:" >&2
  echo "$found" >&2
  exit 1
fi
echo "Secret scan passed."

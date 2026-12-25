#!/usr/bin/env bash
# Fails if a workflow uses an action by tag or branch. Tags can be moved to malicious code; a full commit cannot.
set -euo pipefail
cd "$(dirname "$0")/.."

loose=$(grep -rnE '^[[:space:]]*(-[[:space:]]+)?uses:' .github/workflows \
  | grep -vE 'uses:[[:space:]]+(\./|[^@[:space:]]+@[0-9a-f]{40}([[:space:]]|$))' || true)
if [[ -n "$loose" ]]; then
  echo "ERROR: pin these actions to a full commit (owner/action@<40 hex> # vX.Y.Z):" >&2
  echo "$loose" >&2
  exit 1
fi
echo "All actions are pinned."

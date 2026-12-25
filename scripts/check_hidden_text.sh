#!/usr/bin/env bash
# Fails if a file contains characters a reviewer can't see. They can hide code or instructions in a pull request.
# Where one is needed, in a test for example, write it as an escape.
set -euo pipefail
cd "$(dirname "$0")/.."

HIDDEN='[\x{AD}\x{34F}\x{61C}\x{115F}\x{1160}\x{17B4}\x{17B5}\x{180B}-\x{180F}\x{200B}-\x{200F}\x{2028}-\x{202E}\x{2060}-\x{206F}'
HIDDEN+='\x{2800}\x{3164}\x{FE00}-\x{FE0E}\x{FEFF}\x{FFA0}\x{FFF0}-\x{FFFB}\x{E0000}-\x{E0FFF}]'

status=0
found=$(LC_ALL=C.UTF-8 git grep -nIP --untracked -e "$HIDDEN") || status=$?
if [[ $status -gt 1 ]]; then
  echo "ERROR: hidden text scan did not run (git grep exit $status)." >&2
  exit 2
fi
if [[ -n "$found" ]]; then
  echo "ERROR: hidden characters in:" >&2
  cut -d: -f1,2 <<<"$found" >&2
  exit 1
fi
echo "No hidden text."

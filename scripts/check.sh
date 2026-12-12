#!/usr/bin/env bash
# Run the same checks as GitHub CI, on your own machine, and show every failure.
#
# Usage:  ./scripts/check.sh            lint + security scan + tests
#         ./scripts/check.sh --fix      also let Ruff fix what it can automatically
set -uo pipefail
cd "$(dirname "${BASH_SOURCE[0]}")/.."

say() { printf '\n\033[1;34m== %s\033[0m\n' "$*"; }
FIX=0; [ "${1:-}" = "--fix" ] && FIX=1

python3 -m venv .venv || { echo "Could not create .venv. Fix: sudo apt install python3-venv" >&2; exit 1; }
# shellcheck disable=SC1091
. .venv/bin/activate
say "Installing the project and the check tools (needs internet)"
pip install -q -e ".[dev]" || { echo "Install failed. The error above is the same one CI shows." >&2; exit 1; }

failed=()
run() { local name="$1"; shift; say "$name"; if "$@"; then echo "OK: $name"; else failed+=("$name"); fi; }

[ "$FIX" -eq 1 ] && ruff check --fix src tests >/dev/null 2>&1
run "Ruff (lint)"            ruff check src tests
run "Bandit (security scan)" bandit -q -r src -ll
run "Tests"                  pytest -q
run "pip-audit (dependency vulnerabilities)" pip-audit -r requirements.txt

echo
if [ "${#failed[@]}" -eq 0 ]; then
  printf '\033[1;32m[+] All checks passed. Safe to push.\033[0m\n'
else
  printf '\033[1;31m[-] Failed: %s\033[0m\n' "${failed[*]}"
  echo "Copy the red output above and send it to me if you need help."
  exit 1
fi

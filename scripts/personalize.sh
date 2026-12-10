#!/usr/bin/env bash
# Put YOUR GitHub username and name into the project, replacing the placeholders.
#
# Usage:  ./scripts/personalize.sh <github-username> "<Your Full Name>"
# Example: ./scripts/personalize.sh janedoe "Jane Doe"
set -euo pipefail

if [ "$#" -ne 2 ]; then
  echo 'Usage: ./scripts/personalize.sh <github-username> "<Your Full Name>"' >&2
  exit 1
fi

cd "$(dirname "${BASH_SOURCE[0]}")/.."   # repository root

python3 - "$1" "$2" <<'PY'
import re
import sys
from pathlib import Path

user, name = sys.argv[1], sys.argv[2].strip()
if not re.fullmatch(r"[A-Za-z0-9](?:[A-Za-z0-9-]{0,37}[A-Za-z0-9])?", user):
    sys.exit("error: that is not a valid GitHub username (letters, digits and hyphens only)")
if not name:
    sys.exit("error: name must not be empty")

# placeholder -> (replacement, files that contain it)
jobs = [
    ("YOUR_USERNAME", user, ["README.md", "pyproject.toml", ".github/CODEOWNERS", "src/reportiq/__init__.py"]),
    ("Your Name", name, ["LICENSE", "pyproject.toml"]),
]
for placeholder, value, files in jobs:
    for file in files:
        path = Path(file)
        text = path.read_text(encoding="utf-8")
        count = text.count(placeholder)
        path.write_text(text.replace(placeholder, value), encoding="utf-8")
        print(f"  {file}: replaced {count} x {placeholder!r}")
PY

leftover="$(grep -rn "YOUR_USERNAME" README.md pyproject.toml .github/CODEOWNERS LICENSE src/reportiq/__init__.py || true)"
if [ -n "$leftover" ]; then
  echo "Some placeholders are still present:" >&2
  echo "$leftover" >&2
  exit 1
fi
echo "Done. Your username and name are set."

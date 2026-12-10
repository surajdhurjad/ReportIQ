#!/usr/bin/env bash
# ReportIQ installer (Kali Linux, Debian, Ubuntu).
#
#   sudo ./install.sh              install ReportIQ system-wide
#   sudo ./install.sh --pdf        ...and add PDF export support
#   sudo ./install.sh --uninstall  remove ReportIQ completely
#
# What it does:
#   * installs the program and its requirements into its own folder: /opt/reportiq
#   * adds the commands  reportiq  and  Reportiq  to /usr/local/bin
# Nothing is installed into the system Python, so Kali's "externally-managed-environment"
# protection is never triggered. The downloaded source folder is not needed afterwards.
#
# Advanced (rarely needed): REPORTIQ_PREFIX, REPORTIQ_BIN_DIR, REPORTIQ_VENV_ARGS, REPORTIQ_PIP_ARGS
set -euo pipefail

PREFIX="${REPORTIQ_PREFIX:-/opt/reportiq}"
BIN_DIR="${REPORTIQ_BIN_DIR:-/usr/local/bin}"
MODE="install"
WITH_PDF=0

say() { printf '\033[1;34m[*]\033[0m %s\n' "$*"; }
ok()  { printf '\033[1;32m[+]\033[0m %s\n' "$*"; }
die() { printf '\033[1;31m[-]\033[0m %s\n' "$*" >&2; exit 1; }

for arg in "$@"; do
  case "$arg" in
    --uninstall) MODE="uninstall" ;;
    --pdf) WITH_PDF=1 ;;
    -h|--help) sed -n '2,15p' "$0" | sed 's/^# \{0,1\}//'; exit 0 ;;
    *) die "Unknown option: $arg (try --help)" ;;
  esac
done

SRC="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"

# Refuse to touch dangerous locations, because we delete $PREFIX on reinstall/uninstall.
case "$PREFIX" in
  ""|"/"|"/usr"|"/usr/local"|"/opt"|"/home"|"/root"|"/etc"|"/bin"|"/var") die "Unsafe install prefix: '$PREFIX'" ;;
esac

# Re-run through sudo when we cannot write to the target folders.
parent="$(dirname "$PREFIX")"
if [ "$(id -u)" -ne 0 ] && { [ ! -w "$parent" ] || [ ! -w "$BIN_DIR" ]; }; then
  command -v sudo >/dev/null 2>&1 || die "Root rights are needed. Run:  su -c './install.sh'"
  say "Administrator rights are needed to write to $PREFIX and $BIN_DIR"
  exec sudo -E "$0" "$@"
fi

# ---- uninstall ---------------------------------------------------------------
if [ "$MODE" = "uninstall" ]; then
  say "Removing ReportIQ"
  for name in reportiq Reportiq; do
    link="$BIN_DIR/$name"
    # only remove links that really point into our own folder
    if [ -L "$link" ] && [ "$(readlink "$link")" = "$PREFIX/venv/bin/reportiq" ]; then
      rm -f "$link"
    fi
  done
  rm -rf "$PREFIX"
  ok "ReportIQ has been removed."
  exit 0
fi

# ---- install -----------------------------------------------------------------
command -v python3 >/dev/null || die "python3 not found. Install it with: sudo apt install python3"
python3 - <<'PY' || die "Python 3.10 or newer is required"
import sys
sys.exit(0 if sys.version_info >= (3, 10) else 1)
PY
python3 -c "import venv, ensurepip" 2>/dev/null \
  || die "Python venv support is missing. Fix:  sudo apt install python3-venv   then run this again"

if [ "$WITH_PDF" -eq 1 ] && [ "$(id -u)" -eq 0 ] && command -v apt-get >/dev/null 2>&1; then
  say "Installing PDF support libraries"
  apt-get install -y libpango-1.0-0 libpangoft2-1.0-0
fi

# Build from a temporary copy so the source folder stays clean and user-owned.
work="$(mktemp -d)"
trap 'rm -rf "$work"' EXIT
cp -r "$SRC/src" "$SRC/pyproject.toml" "$SRC/README.md" "$SRC/LICENSE" "$work/"
find "$work" -name '__pycache__' -type d -prune -exec rm -rf {} +

say "Creating $PREFIX"
rm -rf "$PREFIX"
mkdir -p "$PREFIX"
# shellcheck disable=SC2086  # these two variables are optional advanced overrides
python3 -m venv ${REPORTIQ_VENV_ARGS:-} "$PREFIX/venv"

target="$work"
[ "$WITH_PDF" -eq 1 ] && target="$work[pdf]"
say "Installing ReportIQ and its requirements (needs internet, takes 1-3 minutes)"
# shellcheck disable=SC2086
"$PREFIX/venv/bin/pip" install --quiet --disable-pip-version-check ${REPORTIQ_PIP_ARGS:-} "$target" \
  || die "pip failed. Check your internet connection and run the installer again"

say "Adding the commands to $BIN_DIR"
mkdir -p "$BIN_DIR"
ln -sf "$PREFIX/venv/bin/reportiq" "$BIN_DIR/reportiq"
ln -sf "$PREFIX/venv/bin/reportiq" "$BIN_DIR/Reportiq"

"$BIN_DIR/reportiq" --version || die "Installed, but the command did not start. Run: $PREFIX/venv/bin/reportiq -h"
ok "ReportIQ is installed."
echo
echo "  See it work:     reportiq --demo --open"
echo "  Learn the format: reportiq -g"
echo "  Your own report: reportiq -i engagement.yaml   then   reportiq -s engagement.yaml --open"
echo "  All options:     reportiq -h"
echo "  Remove later:    sudo ./install.sh --uninstall"

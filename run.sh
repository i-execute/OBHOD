#!/usr/bin/env bash
set -euo pipefail

ROOT="$(cd -- "$(dirname -- "${BASH_SOURCE[0]}")" && pwd)"
VENV="${OBHOD_VENV:-$ROOT/.venv}"
PYTHON_BIN="${OBHOD_PYTHON:-python3}"

if [ -e "$ROOT/.obhod-install.lock" ] || [ -L "$ROOT/.obhod-install.lock" ] || [ -f "$ROOT/venv/.obhod-runtime" ]; then
  printf '%s\n' 'This is an installed OBHOD tree; manage the runtime through the installer and systemd.' >&2
  exit 1
fi
if [ -f "$VENV/.obhod-runtime" ]; then
  printf '%s\n' 'The requested virtual environment belongs to the transactional installer.' >&2
  exit 1
fi

if [ ! -x "$VENV/bin/python" ]; then
  "$PYTHON_BIN" -c 'import sys; sys.exit(0 if sys.version_info >= (3, 13) else 1)' || { echo "Python 3.13 or newer is required" >&2; exit 1; }
  "$PYTHON_BIN" -m venv "$VENV"
  "$VENV/bin/python" -m pip install --quiet --upgrade pip
fi
"$VENV/bin/python" -c 'import sys; sys.exit(0 if sys.version_info >= (3, 13) else 1)' || { echo "the virtual environment must use Python 3.13 or newer" >&2; exit 1; }
if ! "$VENV/bin/python" -c "from telethon.tl.types import InputRichMessageHTML; import qrcode" >/dev/null 2>&1; then
  "$VENV/bin/python" -m pip install --quiet -r "$ROOT/requirements.txt"
fi

cd "$ROOT"
exec "$VENV/bin/python" -m BOT "$@"

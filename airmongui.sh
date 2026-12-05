#!/usr/bin/env bash
set -euo pipefail
cd -- "$(dirname -- "${BASH_SOURCE[0]}")"
if ! command -v python3 >/dev/null; then
  read -r -p 'Python 3 is required. Install with apt? [y/N] ' answer
  [[ "$answer" =~ ^[Yy]$ ]] || exit 1
  sudo apt-get update
  sudo apt-get install -y python3 python3-venv python3-pip
fi
exec python3 scripts/launcher.py "$@"

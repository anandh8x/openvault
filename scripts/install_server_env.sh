#!/usr/bin/env bash
# Installs uv + Python 3.12 venv and project CLI inside /home/ubuntu/openvault on a Virtax server.
set -euo pipefail
export PATH="$HOME/.local/bin:$PATH"
if ! command -v uv >/dev/null 2>&1; then
  curl -LsSf https://astral.sh/uv/install.sh | sh
  export PATH="$HOME/.local/bin:$PATH"
fi
cd /home/ubuntu/openvault
uv venv --python 3.12 .venv 2>/dev/null || uv venv .venv
uv pip install --python .venv/bin/python "virtax==0.1.26" "cryptography>=43" "zstandard>=0.23" "protobuf" "typer>=0.12" "rich>=13"
uv pip install --python .venv/bin/python --no-deps -e .
chmod +x /home/ubuntu/openvault/build/vbackup-mover
echo "Server venv and vbackup CLI ready: /home/ubuntu/openvault/.venv/bin/vbackup"

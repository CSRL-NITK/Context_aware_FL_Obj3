#!/usr/bin/env bash
set -euo pipefail

ROOT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
cd "$ROOT_DIR"

echo "=== Installing Objective 3 Deployable Security Package ==="
if ! command -v python3 >/dev/null 2>&1; then
  echo "[ERROR] python3 is required. Install Python 3.10+ and re-run."
  exit 1
fi

for cmd in tcpdump ip; do
  if ! command -v "$cmd" >/dev/null 2>&1; then
    echo "[WARN] '$cmd' not found on PATH. L2 passive ARP/DNS monitoring may require installing tcpdump / iproute2."
  fi
done

if [ ! -d ".venv" ]; then
  python3 -m venv .venv
fi
.venv/bin/pip install --upgrade pip -q
.venv/bin/pip install -r requirements.txt -q

.venv/bin/python scripts/setup_wizard.py "$@"

echo ""
echo "=== Installation & Setup Complete ==="
echo "Automated Start (all configured layers/FL nodes): ./scripts/start_all.sh"
echo "Automated Stop                                  : ./scripts/stop_all.sh"
echo "Docker (if preferred)                           : docker compose --profile hierarchical up -d"

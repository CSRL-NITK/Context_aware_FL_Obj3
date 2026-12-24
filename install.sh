#!/usr/bin/env bash
set -euo pipefail

ROOT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
cd "$ROOT_DIR"

echo "=== Installing Objective 3 Deployable Security Package ==="
if [ ! -d ".venv" ]; then
  python3 -m venv .venv
fi
.venv/bin/pip install --upgrade pip -q
.venv/bin/pip install -r requirements.txt -q

.venv/bin/python scripts/setup_wizard.py "$@"

echo ""
echo "=== Installation Complete ==="
echo "Start Detector Daemon : .venv/bin/python src/live_detector_daemon.py"
echo "Start Dashboard (:8500): .venv/bin/python src/audit/dashboard_server.py"
echo "Start FL Server       : .venv/bin/python src/federated/fl_http_server.py"

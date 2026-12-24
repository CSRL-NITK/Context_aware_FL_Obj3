#!/usr/bin/env bash
set -euo pipefail
ROOT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
cd "$ROOT_DIR"
mkdir -p data/logs
PID_FILE="data/logs/obj3_pids.txt"
: > "$PID_FILE"
PY=".venv/bin/python"
[ -x "$PY" ] || PY="python3"

start_proc() {
  local name="$1"; shift
  echo "[START] $name: $*"
  nohup "$@" > "data/logs/${name}.log" 2>&1 &
  echo "$!:$name" >> "$PID_FILE"
}

start_proc "live_detector" "$PY" src/live_detector_daemon.py
start_proc "dashboard" "$PY" src/audit/dashboard_server.py

echo "[OK] All configured Objective 3 services started. PIDs saved in $PID_FILE"
echo "Logs directory: $ROOT_DIR/data/logs"

#!/usr/bin/env bash
set -euo pipefail
ROOT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
PID_FILE="$ROOT_DIR/data/logs/obj3_pids.txt"
if [ ! -f "$PID_FILE" ]; then echo "No PID file found."; exit 0; fi
while IFS=: read -r pid name; do
  if [ -n "$pid" ] && kill -0 "$pid" 2>/dev/null; then
    echo "[STOP] $name (PID $pid)"
    kill "$pid" || true
  fi
done < "$PID_FILE"
rm -f "$PID_FILE"
echo "[OK] Stopped Objective 3 services."

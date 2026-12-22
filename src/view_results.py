#!/usr/bin/env python3
"""
Objective 3: Step 1 Terminal Results Viewer.
Provides clean terminal displays of:
1. Captured Packets (via tshark)
2. Protocol Hierarchy Breakdown
3. Ingested Sensor Telemetry Table
4. Mosquitto Broker Logs
5. Collection Manifest & SHA-256 Checksums
"""

import os
import sys
import json
import csv
import subprocess
import glob

# ANSI Color Codes for terminal
BLUE = "\033[94m"
GREEN = "\033[92m"
CYAN = "\033[96m"
YELLOW = "\033[93m"
BOLD = "\033[1m"
RESET = "\033[0m"

PROJECT_ROOT = os.path.abspath(os.path.join(os.path.dirname(__file__), ".."))
DATA_DIR = os.path.join(PROJECT_ROOT, "data")

# [Function] get_latest: handles get latest
def get_latest(pattern):
    """Execute get_latest (pattern) — handles get latest. Internal helper / entry point."""
    files = glob.glob(pattern)
    return max(files, key=os.path.getmtime) if files else None

# [Function] show_summary: handles show summary
def show_summary():
    """Execute show_summary — handles show summary. Internal helper / entry point."""
    pcap = get_latest(os.path.join(DATA_DIR, "raw", "pcap", "*.pcap"))
    telem = get_latest(os.path.join(DATA_DIR, "raw", "telemetry", "*.jsonl"))
    log = get_latest(os.path.join(DATA_DIR, "raw", "logs", "*.log"))
    manifest = os.path.join(DATA_DIR, "metadata", "collection_manifest.csv")
    checksums = os.path.join(DATA_DIR, "metadata", "checksums.txt")

    print("\n" + BOLD + "=" * 80 + RESET)
    print(f"{CYAN}{BOLD} 📊 OBJECTIVE 3: STEP 1 TESTBED RESULTS VIEWER (UBUNTU){RESET}")
    print(BOLD + "=" * 80 + RESET)

    # 1. PCAP PACKET SUMMARY
    if pcap and os.path.exists(pcap):
        print(f"\n{YELLOW}{BOLD}[1] 🌐 CAPTURED PACKETS (First 15 Packets via tshark):{RESET}")
        print(f"    File: {pcap} ({os.path.getsize(pcap)/1024.0:.1f} KB)")
        print("-" * 80)
        cmd = [
            "tshark", "-r", pcap, "-c", "15",
            "-o", 'gui.column.format:"No.","%m","Time","%t","Source","%s","Dest","%d","Protocol","%p","Length","%L","Info","%i"'
        ]
        try:
            res = subprocess.run(cmd, capture_output=True, text=True)
            # Check: if res.stdout
            if res.stdout:
                for l in res.stdout.strip().splitlines():
                    # Check: if 'MQTT' in l
                    if "MQTT" in l:
                        print(f"{GREEN}{l}{RESET}")
                    # Else-if: if 'HTTP' in l
                    elif "HTTP" in l:
                        print(f"{CYAN}{l}{RESET}")
                    # Else-if: if 'CoAP' in l
                    elif "CoAP" in l:
                        print(f"{YELLOW}{l}{RESET}")
                    else:
                        print(f"  {l}")
        except FileNotFoundError:
            print(f"  {YELLOW}[Notice] 'tshark' is not installed. Run 'sudo apt install -y tshark' to view packet dissections.{RESET}")

        # Protocol breakdown
        print(f"\n{YELLOW}{BOLD}[2] 📈 PROTOCOL BREAKDOWN HIERARCHY:{RESET}")
        print("-" * 80)
        try:
            res_phs = subprocess.run(["tshark", "-r", pcap, "-q", "-z", "io,phs"], capture_output=True, text=True)
            for line in res_phs.stdout.splitlines():
                # Check: if any((k in line.lower() for k in ['frame', 'mqtt', 'http', 'coap', 'json']))
                if any(k in line.lower() for k in ["frame", "mqtt", "http", "coap", "json"]):
                    print(f"  {BOLD}{line}{RESET}")
        except FileNotFoundError:
            print(f"  {YELLOW}[Notice] 'tshark' required for protocol hierarchy stats.{RESET}")

    # 2. INGESTED TELEMETRY
    if telem and os.path.exists(telem):
        print(f"\n{YELLOW}{BOLD}[3] 🧪 INGESTED SENSOR TELEMETRY (Sample 5 Readings):{RESET}")
        print(f"    File: {telem}")
        print("-" * 80)
        header = f"{'DEVICE ID':<18} | {'METRIC':<26} | {'VALUE':<12} | {'STAGE':<15} | {'PROTOCOL':<8}"
        print(BOLD + header + RESET)
        print("-" * 80)
        with open(telem, "r", encoding="utf-8") as f:
            for i, line in enumerate(f):
                # Check: if i >= 5
                if i >= 5:
                    break
                data = json.loads(line)
                t = data["telemetry"]
                val_str = f"{t.get('value', 'N/A')} {t.get('unit', '')}"
                row = f"{t.get('device_id', 'flood_pkt'):<18} | {t.get('metric', 'DoS_Flood'):<26} | {val_str:<12} | {t.get('stage', 'network'):<15} | {t.get('protocol', 'MQTT'):<8}"
                print(row)

    # 3. BROKER LOGS
    if log and os.path.exists(log):
        print(f"\n{YELLOW}{BOLD}[4] 📋 BROKER OPERATIONAL LOG (First 8 Events):{RESET}")
        print(f"    File: {log} ({os.path.getsize(log)} bytes)")
        print("-" * 80)
        with open(log, "r", encoding="utf-8") as f:
            for i, line in enumerate(f):
                # Check: if 1 <= i <= 8
                if 1 <= i <= 8:
                    print(f"  {line.strip()}")

    # 4. MANIFEST
    if manifest and os.path.exists(manifest):
        print(f"\n{YELLOW}{BOLD}[5] 🏷️  COLLECTION MANIFEST RECORD:{RESET}")
        print(f"    File: {manifest}")
        print("-" * 80)
        with open(manifest, "r", encoding="utf-8") as f:
            reader = csv.DictReader(f)
            for row in reader:
                print(f"  {BOLD}Collection ID:{RESET} {row['collection_id']}")
                print(f"  {BOLD}Testbed ID:   {RESET} {row['testbed_id']}")
                print(f"  {BOLD}Protocols:    {RESET} {GREEN}{row['protocols']}{RESET}")
                print(f"  {BOLD}Data Types:   {RESET} {row['data_types']}")
                print(f"  {BOLD}Start -> End: {RESET} {row['start_time']} -> {row['end_time']}")
                print(f"  {BOLD}PCAP Hash:    {RESET} {row['pcap_sha256']}")
                print(f"  {BOLD}Telem Hash:   {RESET} {row['telemetry_sha256']}")

    print(BOLD + "=" * 80 + RESET + "\n")

# Check: if __name__ == '__main__'
if __name__ == "__main__":
    show_summary()

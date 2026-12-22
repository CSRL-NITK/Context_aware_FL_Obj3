"""
Objective 3 - Step 1: Multi-Protocol Data Collection Master Orchestrator
Synchronously coordinates:
1. Packet Sniffer (tcpdump -> PCAP)
2. Application Telemetry Ingestion (MQTT -> JSONL)
3. Operational Log Harvester (Mosquitto -> LOG)
4. Multi-Protocol Emitter (Water Sensor fleet -> MQTT, CoAP, HTTP)
5. Manifest Registration & SHA-256 Checksum Generation
"""

import os
import sys
import time
import hashlib
import threading
import argparse
import subprocess
from datetime import datetime

# Adjust Python path to allow imports from root
sys.path.insert(0, os.path.abspath(os.path.join(os.path.dirname(__file__), "..", "..")))

from src.collection.packet_sniffer import PacketSniffer
from src.collection.telemetry_subscriber import TelemetrySubscriber
from src.collection.log_harvester import LogHarvester
from src.testbed_emitter.multi_proto_publisher import MultiProtocolPublisher

PROJECT_ROOT = os.path.abspath(os.path.join(os.path.dirname(__file__), "..", ".."))
MANIFEST_FILE = os.path.join(PROJECT_ROOT, "data", "metadata", "collection_manifest.csv")
CHECKSUMS_FILE = os.path.join(PROJECT_ROOT, "data", "metadata", "checksums.txt")

MANIFEST_HEADER = (
    "collection_id,testbed_id,source_id,protocols,data_types,interface,"
    "start_time,end_time,pcap_path,telemetry_path,log_path,pcap_sha256,telemetry_sha256,scenario_id,notes\n"
)

# [Function] compute_sha256: handles compute sha256
def compute_sha256(filepath: str) -> str:
    """Computes SHA-256 hash of a file."""
    # Check: if not os.path.exists(filepath)
    if not os.path.exists(filepath):
        return "FILE_NOT_FOUND"
    hasher = hashlib.sha256()
    with open(filepath, "rb") as f:
        while chunk := f.read(65536):
            hasher.update(chunk)
    return hasher.hexdigest()

# [Function] ensure_manifest_header: handles ensure manifest header
def ensure_manifest_header():
    """Execute ensure_manifest_header — handles ensure manifest header. Internal helper / entry point."""
    os.makedirs(os.path.dirname(MANIFEST_FILE), exist_ok=True)
    # Check: if not os.path.exists(MANIFEST_FILE)
    if not os.path.exists(MANIFEST_FILE):
        with open(MANIFEST_FILE, "w", encoding="utf-8") as f:
            f.write(MANIFEST_HEADER)

# [Function] run_collection_session: handles run collection session
def run_collection_session(duration_sec: int = 30, scenario_id: str = "NORMAL_BASELINE", notes: str = "Step 1 Normal Traffic Collection"):
    """Execute run_collection_session (duration_sec, scenario_id, notes) — handles run collection session. Internal helper / entry point."""
    timestamp_str = datetime.utcnow().strftime("%Y%m%d_%H%M%S")
    collection_id = f"COL_{timestamp_str}"
    testbed_id = "SMART_WATER_WSL2"
    interface = "lo"

    pcap_file = os.path.join(PROJECT_ROOT, "data", "raw", "pcap", f"traffic_{collection_id}.pcap")
    telemetry_file = os.path.join(PROJECT_ROOT, "data", "raw", "telemetry", f"telemetry_{collection_id}.jsonl")
    log_file = os.path.join(PROJECT_ROOT, "data", "raw", "logs", f"broker_{collection_id}.log")

    print("=" * 70)
    print(f"STARTING OBJECTIVE 3 DATA COLLECTION SESSION: {collection_id}")
    print(f"Scenario: {scenario_id} | Planned Duration: {duration_sec}s | Interface: {interface}")
    print("=" * 70)

    start_iso = datetime.utcnow().isoformat() + "Z"

    # 1. Initialize Harvesters
    sniffer = PacketSniffer(output_pcap=pcap_file, interface=interface)
    subscriber = TelemetrySubscriber(output_file=telemetry_file)
    log_tracker = LogHarvester(output_file=log_file)
    emitter = MultiProtocolPublisher()

    # 2. Start Collection Streams
    log_tracker.start()
    subscriber.start()
    sniffer.start()

    # 3. Start Emitter in background thread
    emitter_thread = threading.Thread(target=emitter.run_loop, kwargs={"interval_sec": 1.0}, daemon=True)
    emitter_thread.start()

    print(f"\n[RUNNING] Emitting and recording multi-protocol traffic for {duration_sec} seconds...")
    try:
        for sec in range(1, duration_sec + 1):
            time.sleep(1.0)
            # Check: if sec % 5 == 0 or sec == duration_sec
            if sec % 5 == 0 or sec == duration_sec:
                print(f"  -> Elapsed: {sec}/{duration_sec}s | Telemetry messages captured: {subscriber.message_count}")
    finally:
        # 4. Graceful Shutdown
        print("\n[STOPPING] Shutting down collection session...")
        emitter.stop()
        subscriber.stop()
        sniffer.stop()
        log_tracker.stop()

    end_iso = datetime.utcnow().isoformat() + "Z"

    # 5. Cryptographic Checksum Generation
    print("\n[INTEGRITY] Generating SHA-256 checksums...")
    pcap_hash = compute_sha256(pcap_file)
    telem_hash = compute_sha256(telemetry_file)
    log_hash = compute_sha256(log_file)

    os.makedirs(os.path.dirname(CHECKSUMS_FILE), exist_ok=True)
    with open(CHECKSUMS_FILE, "a", encoding="utf-8") as f:
        f.write(f"# Session {collection_id} - {end_iso}\n")
        f.write(f"{pcap_hash}  {os.path.basename(pcap_file)}\n")
        f.write(f"{telem_hash}  {os.path.basename(telemetry_file)}\n")
        f.write(f"{log_hash}  {os.path.basename(log_file)}\n\n")

    # 6. Manifest Registration
    ensure_manifest_header()
    rel_pcap = os.path.relpath(pcap_file, PROJECT_ROOT).replace("\\", "/")
    rel_telem = os.path.relpath(telemetry_file, PROJECT_ROOT).replace("\\", "/")
    rel_log = os.path.relpath(log_file, PROJECT_ROOT).replace("\\", "/")

    manifest_row = (
        f"{collection_id},{testbed_id},WATER_SENSORS_FLEET,MQTT;CoAP;HTTP,PCAP;TELEMETRY;LOG,{interface},"
        f"{start_iso},{end_iso},{rel_pcap},{rel_telem},{rel_log},{pcap_hash},{telem_hash},{scenario_id},{notes}\n"
    )

    with open(MANIFEST_FILE, "a", encoding="utf-8") as f:
        f.write(manifest_row)

    print(f"[MANIFEST] Session registered in: {MANIFEST_FILE}")

    # 7. Verification Summary
    print("\n" + "=" * 70)
    print("STEP 1 COLLECTION SUMMARY:")
    print(f"  - PCAP Artifact:      {pcap_file} ({os.path.getsize(pcap_file) / 1024.0:.2f} KB)")
    print(f"  - Telemetry Artifact: {telemetry_file} ({subscriber.message_count} records)")
    print(f"  - Log Artifact:       {log_file} ({os.path.getsize(log_file)} bytes)")
    print(f"  - PCAP SHA-256:       {pcap_hash}")
    print("=" * 70)

    # 8. Protocol Hierarchy Verification via tshark
    print("\n[VERIFICATION] Running tshark Protocol Hierarchy Inspection:")
    try:
        res = subprocess.run(["tshark", "-r", pcap_file, "-q", "-z", "io,phs"], capture_output=True, text=True)
        print(res.stdout)
    except Exception as e:
        print(f"tshark inspection error: {e}")

# Check: if __name__ == '__main__'
if __name__ == "__main__":
    parser = argparse.ArgumentParser(description="Objective 3 Data Collection Orchestrator")
    parser.add_argument("--duration", type=int, default=30, help="Duration in seconds (default: 30)")
    parser.add_argument("--scenario", type=str, default="NORMAL_BASELINE", help="Scenario tag")
    args = parser.parse_args()

    run_collection_session(duration_sec=args.duration, scenario_id=args.scenario)

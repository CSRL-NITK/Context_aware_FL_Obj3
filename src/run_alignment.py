"""
Execution Runner for Objective 3 Step 2: Time Alignment & Unified Schema.
Takes raw PCAPs and Telemetry JSONL, parses them into UnifiedEvent instances,
aligns them into synchronized 1-second windows, and outputs the processed datasets.
"""

import os
import sys
import glob
import argparse

PROJECT_ROOT = os.path.abspath(os.path.join(os.path.dirname(__file__), ".."))
sys.path.insert(0, PROJECT_ROOT)

from src.preprocessing.time_aligner import TimeAligner


# [Function] run_alignment_pipeline: handles run alignment pipeline
def run_alignment_pipeline(window_sec: float = 1.0, session_id: str = None):
    """CLI runner that aligns raw PCAP/telemetry/logs for a session into 1s aligned JSONL windows."""
    raw_dir = os.path.join(PROJECT_ROOT, "data", "raw")
    proc_dir = os.path.join(PROJECT_ROOT, "data", "processed")
    os.makedirs(proc_dir, exist_ok=True)

    # Check: if session_id
    if session_id:
        run_id = session_id
        latest_pcap = os.path.join(raw_dir, "pcap", f"traffic_{run_id}.pcap")
        latest_telem = os.path.join(raw_dir, "telemetry", f"telemetry_{run_id}.jsonl")
        # Check: if not os.path.exists(latest_pcap) or not os.path.exists(latest_telem)
        if not os.path.exists(latest_pcap) or not os.path.exists(latest_telem):
            print(f"[ERROR] Missing raw data for session {run_id}: {latest_pcap} / {latest_telem}")
            return
    else:
        pcap_files = glob.glob(os.path.join(raw_dir, "pcap", "*.pcap"))
        telem_files = glob.glob(os.path.join(raw_dir, "telemetry", "*.jsonl"))
        # Check: if not pcap_files or not telem_files
        if not pcap_files or not telem_files:
            print("[ERROR] Missing raw data in data/raw/pcap or data/raw/telemetry!")
            return
        latest_pcap = max(pcap_files, key=os.path.getmtime)
        latest_telem = max(telem_files, key=os.path.getmtime)
        run_id = os.path.basename(latest_pcap).replace("traffic_", "").replace(".pcap", "")

    print("=" * 80)
    print(f" STARTING OBJECTIVE 3 TIME ALIGNMENT PIPELINE (Run ID: {run_id})")
    print(f" Window Size: {window_sec}s | PCAP: {os.path.basename(latest_pcap)} | Telemetry: {os.path.basename(latest_telem)}")
    print("=" * 80)

    aligner = TimeAligner(window_size_sec=window_sec)

    print("\n[1/3] Parsing network packets into UnifiedEvent schema via tshark...")
    pcap_events = aligner.parse_network_packets(latest_pcap, run_id)
    print(f"      -> Converted {len(pcap_events)} network packet events.")

    print("\n[2/3] Parsing application telemetry into UnifiedEvent schema...")
    telem_events = aligner.parse_telemetry(latest_telem, run_id)
    print(f"      -> Converted {len(telem_events)} sensor telemetry events.")

    print("\n[3/3] Synchronizing streams and aligning into temporal windows...")
    unified_events, df_windows = aligner.align_and_window(pcap_events, telem_events, run_id)

    out_events_file = os.path.join(proc_dir, f"unified_events_{run_id}.jsonl")
    out_windows_file = os.path.join(proc_dir, f"aligned_windows_{run_id}.csv")

    with open(out_events_file, "w", encoding="utf-8") as f:
        for evt in unified_events:
            f.write(evt.to_json() + "\n")

    df_windows.to_csv(out_windows_file, index=False)

    print("\n" + "=" * 80)
    print(" TIME ALIGNMENT COMPLETED SUCCESSFULLY!")
    print(f"  - Total Unified Events:   {len(unified_events)} records ({os.path.getsize(out_events_file)/1024.0:.1f} KB)")
    print(f"  - Total Time Windows:     {len(df_windows)} windows ({window_sec}s resolution)")
    print(f"  - Aligned Event Stream:   {out_events_file}")
    print(f"  - Aligned Window Dataset: {out_windows_file}")
    print("=" * 80)

    print("\nPREVIEW OF SYNCHRONIZED TIME WINDOWS (First 5 Windows):")
    print("-" * 80)
    preview_cols = ["window_id", "packet_count", "total_bytes", "mqtt_packets", "http_packets", "coap_packets", "telemetry_count", "mean_sensor_value", "quality_flag"]
    print(df_windows[preview_cols].head(5).to_string(index=False))
    print("-" * 80 + "\n")


# Check: if __name__ == '__main__'
if __name__ == "__main__":
    parser = argparse.ArgumentParser(description="Objective 3 Time Aligner")
    parser.add_argument("--window", type=float, default=1.0, help="Sliding window size in seconds (default: 1.0)")
    parser.add_argument("--session", type=str, default=None, help="Specific collection session ID (e.g., COL_YYYYMMDD_HHMMSS)")
    args = parser.parse_args()

    run_alignment_pipeline(window_sec=args.window, session_id=args.session)

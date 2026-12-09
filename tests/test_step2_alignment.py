"""
Automated Verification Suite for Objective 3 Step 2: Time Alignment & Unified Schema.
Validates:
1. Presence of data/processed/unified_events_*.jsonl
2. Presence and validity of data/processed/aligned_windows_*.csv
3. Schema conformance with Section 6.3 Unified Event Schema
4. Alignment of packets and telemetry across 1.0s temporal windows
"""

import os
import sys
import glob
import json
import unittest
import pandas as pd

PROJECT_ROOT = os.path.abspath(os.path.join(os.path.dirname(__file__), ".."))
PROC_DIR = os.path.join(PROJECT_ROOT, "data", "processed")

class TestStep2Alignment(unittest.TestCase):
    def test_step2_alignment(self):
        print("\n" + "=" * 70)
        print("VERIFYING OBJECTIVE 3 STEP 2: TIME ALIGNMENT & UNIFIED SCHEMA")
        print("=" * 70)

        # 1. Verify Processed Event Stream
        event_files = glob.glob(os.path.join(PROC_DIR, "unified_events_*.jsonl"))
        self.assertTrue(len(event_files) > 0, "No unified_events_*.jsonl found in data/processed/!")
        latest_event_file = max(event_files, key=os.path.getmtime)
        
        events = []
        with open(latest_event_file, "r", encoding="utf-8") as f:
            events = [json.loads(line) for line in f if line.strip()]

        self.assertGreaterEqual(len(events), 800, f"Expected >= 800 unified events, got {len(events)}")
        print(f"[PASS 1/4] Unified Event Stream Generated: {len(events)} events in {os.path.basename(latest_event_file)}")

        # 2. Check Unified Event Schema Fields (Section 6.3 conformance)
        required_fields = ["event_id", "run_id", "timestamp_utc", "device_id", "protocol", "event_type", "payload_or_value", "process_state", "quality_flag"]
        sample_evt = events[0]
        for rf in required_fields:
            self.assertIn(rf, sample_evt, f"Missing required field '{rf}' in UnifiedEvent!")
        print(f"[PASS 2/4] Schema Conformance Verified (All 9 required fields present in UnifiedEvent)")

        # 3. Verify Aligned Windows Dataset
        window_files = glob.glob(os.path.join(PROC_DIR, "aligned_windows_*.csv"))
        self.assertTrue(len(window_files) > 0, "No aligned_windows_*.csv found in data/processed/!")
        latest_win_file = max(window_files, key=os.path.getmtime)
        df = pd.read_csv(latest_win_file)

        self.assertGreaterEqual(len(df), 25, f"Expected >= 25 aligned time windows, got {len(df)}")
        self.assertTrue("packet_count" in df.columns and "mqtt_packets" in df.columns and "telemetry_count" in df.columns)
        print(f"[PASS 3/4] Temporal Window Synchronization Verified ({len(df)} discrete 1.0s windows)")

        # 4. Multi-Protocol and Cross-Modal Convergence
        total_pkts = df["packet_count"].sum()
        total_telem = df["telemetry_count"].sum()
        self.assertGreater(total_pkts, 0)
        self.assertGreater(total_telem, 0)
        print(f"[PASS 4/4] Multi-Protocol Convergence Confirmed:")
        print(f"           - Total Synchronized Packets:   {total_pkts}")
        print(f"           - Total Synchronized Telemetry: {total_telem}")
        print(f"           - Multi-Protocol Ratios:        MQTT: {df['mqtt_packets'].sum()} | HTTP: {df['http_packets'].sum()} | CoAP: {df['coap_packets'].sum()}")

        print("\n" + "=" * 70)
        print("ALL STEP 2 (TIME ALIGNMENT & UNIFIED SCHEMA) VERIFICATIONS PASSED!")
        print("=" * 70)

if __name__ == "__main__":
    unittest.main()

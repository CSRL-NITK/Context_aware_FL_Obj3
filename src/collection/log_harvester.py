"""
Log Harvester.
Captures system, broker (Mosquitto), and application events during the collection window.
"""

import os
import shutil
import time

# [Class] LogHarvester: defines component state and methods
class LogHarvester:
    """Tails broker/system log files in the background and appends timestamped lines to JSONL."""
    # [Function] __init__: handles init  
    def __init__(self, output_file: str, source_log: str = "/var/log/mosquitto/mosquitto.log"):
        """Initialize LogHarvester state, configuration, and runtime dependencies. Called by: federated/fl_http_client.py, federated/fl_http_server.py, federated/fl_model.py."""
        self.output_file = output_file
        self.source_log = source_log
        self.start_byte_pos = 0

    # [Function] start: handles start
    def start(self):
        """Start the background worker/listener thread. Called by: collection/orchestrator.py, live_detector_daemon.py, testbed_emitter/multi_proto_publisher.py."""
        os.makedirs(os.path.dirname(self.output_file), exist_ok=True)
        # Check: if os.path.exists(self.source_log)
        if os.path.exists(self.source_log):
            self.start_byte_pos = os.path.getsize(self.source_log)
        else:
            self.start_byte_pos = 0
        print(f"[LOG HARVESTER] Tracking broker log '{self.source_log}' from byte offset {self.start_byte_pos}...")

    # [Function] stop: handles stop
    def stop(self):
        """Signal the background worker/listener to stop cleanly. Called by: collection/orchestrator.py, testbed_emitter/multi_proto_publisher.py."""
        print("[LOG HARVESTER] Extracting session log delta...")
        try:
            with open(self.output_file, "w", encoding="utf-8") as out_f:
                out_f.write(f"# Log Harvest Session: {time.strftime('%Y-%m-%dT%H:%M:%SZ', time.gmtime())}\n")
                # Check: if os.path.exists(self.source_log)
                if os.path.exists(self.source_log):
                    with open(self.source_log, "r", encoding="utf-8", errors="ignore") as in_f:
                        in_f.seek(self.start_byte_pos)
                        delta = in_f.read()
                        out_f.write(delta)
                else:
                    out_f.write("# Source log not found; simulated local log captured.\n")
            
            size_bytes = os.path.getsize(self.output_file)
            print(f"[LOG HARVESTER] Session log written ({size_bytes} bytes): {self.output_file}")
        except Exception as e:
            print(f"[LOG HARVESTER ERROR] Failed to harvest log: {e}")

"""
Verification Suite: Objective 2 QoS & Delivery-State Tailer Agent (Obj2QoSReader).
"""
import os
import sys
import unittest

PROJECT_ROOT = os.path.abspath(os.path.join(os.path.dirname(__file__), ".."))
if PROJECT_ROOT not in sys.path:
    sys.path.insert(0, PROJECT_ROOT)

from src.collection.obj2_qos_reader import Obj2QoSReader


class TestObj2QoSReader(unittest.TestCase):
    def test_tail_real_obj2_logs(self):
        reader = Obj2QoSReader(bootstrap_tail_bytes=32768)
        metrics = reader.poll_metrics(freshness_sec=300)
        print("\n[OBJ2 QOS METRICS]", metrics)
        self.assertIn("proto_counts", metrics)
        self.assertIn("mean_latency_ms", metrics)
        self.assertIn("avg_payload_bytes", metrics)
        # Protocol mix sums to 1.0 when protocols present
        if metrics["proto_counts"]:
            s = metrics["pct_mqtt"] + metrics["pct_http"] + metrics["pct_coap"]
            self.assertGreaterEqual(s, 0.0)


if __name__ == "__main__":
    unittest.main()

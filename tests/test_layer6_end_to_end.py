"""
End-to-End Pipeline & Layer 6 AuditStore Verification (Layers 1 -> 6).
"""
import os
import sys
import tempfile
import unittest

PROJECT_ROOT = os.path.abspath(os.path.join(os.path.dirname(__file__), ".."))
if PROJECT_ROOT not in sys.path:
    sys.path.insert(0, PROJECT_ROOT)

from src.pipeline_runner import Objective3Pipeline


class TestLayer6EndToEnd(unittest.TestCase):
    def test_full_l1_to_l6_trace_logging(self):
        with tempfile.TemporaryDirectory() as tmpdir:
            db_path = os.path.join(tmpdir, "test_audit.db")
            pipe = Objective3Pipeline(ovs_dry_run=True, omada_dry_run=True, audit_db=db_path)
            row = {
                "window_id": "WIN_E2E_01", "pkt_rate": 45.0, "byte_rate": 9000.0, "avg_pkt_size": 200.0,
                "iat_mean_ms": 20.0, "iat_std_ms": 3.0, "pct_mqtt": 0.95, "pct_http": 0.05, "pct_coap": 0.0,
                "val_ph": 10.9, "val_tds": 420.0, "ph_delta": 3.6, "tds_delta": 0.0,
                "is_out_of_bounds": 1, "process_deviation_score": 1.2,
                "cross_delay_ms": 4.0, "missing_sensor_flag": 0,
                "arp_pkt_rate": 0.0, "mac_ip_mismatch_count": 0, "dns_anomaly_rate": 0.0,
            }
            res = pipe.process_window(row, source_id="192.168.0.49", protocol="MQTT", session_id="test_e2e")
            self.assertEqual(res["layers3_4"]["fused_verdict"], "CRITICAL_FDI")
            self.assertEqual(pipe.audit.get_summary()["security_events_logged"], 1)


if __name__ == "__main__":
    unittest.main()

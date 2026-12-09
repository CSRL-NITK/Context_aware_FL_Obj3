"""
Layer 2 Verification Suite: Virtual Gateways + Engine A + Engine B + Engine C.
"""
import os
import sys
import unittest

PROJECT_ROOT = os.path.abspath(os.path.join(os.path.dirname(__file__), ".."))
if PROJECT_ROOT not in sys.path:
    sys.path.insert(0, PROJECT_ROOT)

from src.detectors.layer2_pipeline import Layer2Pipeline


class TestLayer2Agents(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.pipeline = Layer2Pipeline(use_hgb=True)

    def _base_row(self, wid="WIN_TEST_0001"):
        return {
            "window_id": wid,
            "pkt_rate": 45.0,
            "byte_rate": 9500.0,
            "avg_pkt_size": 211.0,
            "iat_mean_ms": 22.0,
            "iat_std_ms": 4.5,
            "pct_mqtt": 0.90,
            "pct_http": 0.08,
            "pct_coap": 0.02,
            "val_ph": 7.30,
            "val_tds": 420.0,
            "ph_delta": 0.02,
            "tds_delta": 1.5,
            "is_out_of_bounds": 0,
            "process_deviation_score": 0.0,
            "cross_delay_ms": 5.0,
            "missing_sensor_flag": 0,
            "arp_pkt_rate": 0.5,
            "mac_ip_mismatch_count": 0,
            "dns_anomaly_rate": 0.0,
        }

    def test_vgw_routing_and_normal(self):
        res = self.pipeline.evaluate_window(self._base_row("WIN_NORM"), source_id="192.168.0.49", protocol="MQTT")
        self.assertEqual(res["vgw_id"], "vGW-1")
        self.assertEqual(res["engine_a"]["state"], "NORMAL")
        self.assertEqual(res["engine_b"]["state"], "NORMAL")
        self.assertFalse(res["engine_b"]["is_anomaly"])
        print("\n[L2 NORMAL]", res["vgw_id"], res["engine_a"]["state"], res["engine_b"]["state"], res["engine_c"]["label"], res["engine_c"]["confidence"])

    def test_sensor_fault_vs_fdi(self):
        # 1. Sensor rail fault (pH=0.0) -> Engine A marks SENSOR_FAULT_SUSPECTED (MAINTENANCE_ALERT)
        fault_row = self._base_row("WIN_FAULT")
        fault_row["val_ph"] = 0.0
        fault_row["is_out_of_bounds"] = 1
        fault_row["process_deviation_score"] = 3.25
        res_fault = self.pipeline.evaluate_window(fault_row, source_id="192.168.0.30", protocol="MQTT")
        self.assertEqual(res_fault["vgw_id"], "vGW-2")
        self.assertEqual(res_fault["engine_a"]["state"], "SENSOR_FAULT_SUSPECTED")
        self.assertEqual(res_fault["engine_a"]["recommended_action"], "MAINTENANCE_ALERT")

        # 2. Malicious FDI (pH=10.8, delta=3.5) -> Engine A marks CRITICAL_FDI (SDN_DROP)
        fdi_row = self._base_row("WIN_FDI")
        fdi_row["val_ph"] = 10.8
        fdi_row["ph_delta"] = 3.5
        fdi_row["is_out_of_bounds"] = 1
        fdi_row["process_deviation_score"] = 1.15
        res_fdi = self.pipeline.evaluate_window(fdi_row, source_id="192.168.0.48", protocol="MQTT")
        self.assertEqual(res_fdi["engine_a"]["state"], "CRITICAL_FDI")
        self.assertEqual(res_fdi["engine_a"]["recommended_action"], "SDN_DROP")
        print("[L2 FAULT vs FDI]", res_fault["engine_a"]["state"], "vs", res_fdi["engine_a"]["state"])

    def test_l2_arp_dns_mitm_and_dos(self):
        mitm_row = self._base_row("WIN_MITM")
        mitm_row["arp_pkt_rate"] = 18.0
        mitm_row["mac_ip_mismatch_count"] = 2
        mitm_row["dns_anomaly_rate"] = 3.0
        res_mitm = self.pipeline.evaluate_window(mitm_row, source_id="192.168.0.21", protocol="ARP")
        self.assertEqual(res_mitm["vgw_id"], "vGW-3")
        self.assertEqual(res_mitm["engine_b"]["state"], "L2_DNS_MITM_DETECTED")
        self.assertIn("L2_MAC_IP_MISMATCH", res_mitm["engine_b"]["triggered_rules"])
        self.assertIn("DNS_UNSOLICITED_OR_CONFLICT", res_mitm["engine_b"]["triggered_rules"])

        dos_row = self._base_row("WIN_DOS")
        dos_row["pkt_rate"] = 2400.0
        dos_row["byte_rate"] = 520000.0
        dos_row["iat_mean_ms"] = 0.4
        res_dos = self.pipeline.evaluate_window(dos_row, source_id="192.168.0.50", protocol="MQTT")
        self.assertEqual(res_dos["engine_b"]["state"], "DOS_BURST_DETECTED")
        self.assertTrue(res_dos["engine_c"]["is_anomaly"])
        print("[L2 MITM & DOS]", res_mitm["engine_b"]["triggered_rules"], "|", res_dos["engine_b"]["state"], res_dos["engine_c"]["label"])


if __name__ == "__main__":
    unittest.main()

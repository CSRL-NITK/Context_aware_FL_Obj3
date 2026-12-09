"""
Automated Verification Suite for Objective 3 Phase 4 v2 (Detectors + Fault Disambiguation) & Phase 7 (SDN).
"""

import os
import sys
import unittest

PROJECT_ROOT = os.path.abspath(os.path.join(os.path.dirname(__file__), ".."))
sys.path.insert(0, PROJECT_ROOT)

from src.detectors.process_rules import ProcessRuleEngine
from src.actuators.sdn_controller import SDNController


class TestPhase4And7(unittest.TestCase):
    def test_process_rule_engine_and_fault_disambiguation(self):
        engine = ProcessRuleEngine()
        # 1. Normal reading
        res_norm = engine.evaluate_row({"window_id": "W1", "val_ph": 7.2, "ph_delta": 0.05, "val_tds": 350.0})
        self.assertEqual(res_norm["state"], "NORMAL")
        self.assertEqual(res_norm["recommended_action"], "ALLOW")

        # 2. Malicious FDI reading (non-rail, changing)
        res_fdi = engine.evaluate_row({"window_id": "W2", "val_ph": 2.1, "ph_delta": -5.1, "val_tds": 350.0})
        self.assertEqual(res_fdi["state"], "CRITICAL_FDI")
        self.assertEqual(res_fdi["recommended_action"], "SDN_DROP")
        self.assertIn("CRITICAL_FDI", res_fdi["triggered_rules"])

        # 3. Hardware rail fault (0.0 pH) -> should be SENSOR_FAULT_SUSPECTED, NOT SDN_DROP
        res_fault = engine.evaluate_row({"window_id": "W3", "val_ph": 0.0, "ph_delta": -7.2, "val_tds": 0.0})
        self.assertEqual(res_fault["state"], "SENSOR_FAULT_SUSPECTED")
        self.assertEqual(res_fault["recommended_action"], "MAINTENANCE_ALERT")

    def test_sdn_controller_dry_run(self):
        ctrl = SDNController(bridge="s1", dry_run=True)
        evt = ctrl.isolate_attacker("10.0.0.99", reason="TEST_FDI")
        self.assertEqual(evt["status"], "DRY_RUN")
        self.assertFalse(evt["executed"])
        self.assertIn("actions=drop", evt["command"])


if __name__ == "__main__":
    unittest.main()

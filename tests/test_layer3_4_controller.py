"""
Layers 3 & 4 Verification Suite: Alert Fusion, Trust Hysteresis & Policy Decisions.
"""
import os
import sys
import unittest

PROJECT_ROOT = os.path.abspath(os.path.join(os.path.dirname(__file__), ".."))
if PROJECT_ROOT not in sys.path:
    sys.path.insert(0, PROJECT_ROOT)

from src.controller.decision_engine import DecisionEngine


class TestLayer3And4Controller(unittest.TestCase):
    def _l2_event(self, src="192.168.0.49", a_state="NORMAL", a_fault=False, a_anom=False,
                  b_state="NORMAL", b_sev=0.0, b_anom=False, c_label="NORMAL", c_conf=0.95, c_anom=False):
        return {
            "window_id": "WIN_CTRL_TEST",
            "vgw_id": "vGW-1",
            "source_id": src,
            "engine_a": {"state": a_state, "is_fault": a_fault, "is_anomaly": a_anom},
            "engine_b": {"state": b_state, "severity": b_sev, "is_anomaly": b_anom},
            "engine_c": {"label": c_label, "confidence": c_conf, "is_anomaly": c_anom},
        }

    def test_low_conf_ml_blip_does_not_block(self):
        ctrl = DecisionEngine()
        ev = self._l2_event(src="192.168.0.49", c_label="MALFORMED_INJECTION", c_conf=0.77, c_anom=True)
        out = ctrl.decide(ev)
        self.assertEqual(out["trust_score"], 1.0)
        self.assertIn(out["decision_action"], ("ALLOW", "LOG"))
        print("\n[L3-4 LOW CONF BLIP]", out["fused_verdict"], out["fused_risk"], out["trust_score"], out["decision_action"])

    def test_sensor_fault_maintenance_only(self):
        ctrl = DecisionEngine()
        ev = self._l2_event(src="192.168.0.30", a_state="SENSOR_FAULT_SUSPECTED", a_fault=True, a_anom=True,
                            c_label="SENSOR_FAULT", c_conf=0.99, c_anom=True)
        out = ctrl.decide(ev)
        self.assertEqual(out["fused_verdict"], "MAINTENANCE_FAULT")
        self.assertEqual(out["trust_score"], 1.0)
        self.assertEqual(out["decision_action"], "MAINTENANCE_ALERT")
        print("[L3-4 FAULT]", out["fused_verdict"], out["trust_score"], out["decision_action"])

    def test_mitm_escalation_and_recovery(self):
        ctrl = DecisionEngine()
        # Single-agent L2/DNS MITM over 3 consecutive windows -> decays trust -> THROTTLE -> ISOLATE -> BLOCK
        ev_mitm = self._l2_event(src="192.168.0.48", b_state="L2_DNS_MITM_DETECTED", b_sev=0.95, b_anom=True)
        actions = []
        trusts = []
        for _ in range(3):
            out = ctrl.decide(ev_mitm)
            actions.append(out["decision_action"])
            trusts.append(out["trust_score"])
        print("[L3-4 ESCALATION]", list(zip(trusts, actions)))
        self.assertEqual(actions, ["THROTTLE", "ISOLATE", "BLOCK"])

        # Normal window starts trust recovery
        ev_norm = self._l2_event(src="192.168.0.48")
        out_rec = ctrl.decide(ev_norm)
        self.assertGreater(out_rec["trust_score"], trusts[-1])


if __name__ == "__main__":
    unittest.main()

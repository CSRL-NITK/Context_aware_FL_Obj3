"""
Layer 5 Verification Suite: PEP Enforcement + L2 Human-Intervention Gate.
"""
import os
import sys
import unittest

PROJECT_ROOT = os.path.abspath(os.path.join(os.path.dirname(__file__), ".."))
if PROJECT_ROOT not in sys.path:
    sys.path.insert(0, PROJECT_ROOT)

from src.actuators.pep_enforcer import PEPEnforcer


class TestLayer5PEP(unittest.TestCase):
    def test_pep_l2_human_gate_and_omada_reachability(self):
        pep = PEPEnforcer(bridge="br-obj3-test", ovs_dry_run=True, omada_dry_run=True)
        omada_info = pep.omada.check_controller_reachable()
        print("\n[L5 OMADA REACHABILITY]", omada_info)

        # 1. Maintenance alert (L1) -> NO network drop
        maint = pep.enforce_decision({
            "window_id": "WIN_MAINT", "vgw_id": "vGW-2", "source_id": "192.168.0.30",
            "fused_verdict": "MAINTENANCE_FAULT", "fused_risk": 0.10, "trust_score": 1.0,
            "autonomy_level": "L1", "decision_action": "MAINTENANCE_ALERT",
        })
        self.assertEqual(maint["ovs_result"]["status"], "MAINTENANCE_TICKET_ONLY")

        # 2. L2 BLOCK without human_approved -> AWAITING_L2_APPROVAL (executed=False)
        blk_wait = pep.enforce_decision({
            "window_id": "WIN_BLK_WAIT", "vgw_id": "vGW-1", "source_id": "10.0.0.99",
            "fused_verdict": "L2_DNS_MITM", "fused_risk": 0.95, "trust_score": 0.0025,
            "autonomy_level": "L2", "decision_action": "BLOCK",
        }, target_mac="AA-BB-CC-DD-EE-FF", human_approved=False)
        self.assertEqual(blk_wait["ovs_result"]["status"], "AWAITING_L2_APPROVAL")
        self.assertFalse(blk_wait["ovs_result"]["executed"])

        # 3. L2 BLOCK with human_approved=True -> proceeds to PEP (DRY_RUN)
        blk_ok = pep.enforce_decision({
            "window_id": "WIN_BLK_OK", "vgw_id": "vGW-1", "source_id": "10.0.0.99",
            "fused_verdict": "L2_DNS_MITM", "fused_risk": 0.95, "trust_score": 0.0025,
            "autonomy_level": "L2", "decision_action": "BLOCK",
        }, target_mac="AA-BB-CC-DD-EE-FF", human_approved=True)
        self.assertEqual(blk_ok["ovs_result"]["status"], "DRY_RUN")
        self.assertEqual(blk_ok["omada_result"]["status"], "DRY_RUN_SAFE")
        print("[L5 L2 GATE]", blk_wait["ovs_result"]["status"], "-> approved ->", blk_ok["ovs_result"]["status"])


if __name__ == "__main__":
    unittest.main()

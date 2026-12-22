"""
Layer 5: Unified Policy Enforcement Point (PEP) with L2 Human-Intervention Gate.
Consumes Layer 4 DecisionEngine outputs and dispatches enforcement to:
  1. OVS / OpenFlow (via SDNController) on isolated testbed bridge
  2. Omada Controller API adapter (DRY_RUN_SAFE by default)

Safety & Autonomy Rules:
  - L0 (ALLOW / LOG): observe only.
  - L1 (MAINTENANCE_ALERT / THROTTLE): auto-enforced (no traffic drop).
  - L2 (ISOLATE / BLOCK): requires explicit human_approved=True; otherwise returns
    status="AWAITING_L2_APPROVAL" with executed=False.
"""

import os
import json
import time
import subprocess
from datetime import datetime, timezone
from typing import Dict, Any

from .sdn_controller import SDNController
from .omada_pep import OmadaPEPAdapter

PROJECT_ROOT = os.path.abspath(os.path.join(os.path.dirname(__file__), "..", ".."))
PEP_LOG_PATH = os.path.join(PROJECT_ROOT, "data", "metadata", "pep_actions.jsonl")


# [Class] PEPEnforcer: defines component state and methods
class PEPEnforcer:
    """PEPEnforcer component in actuators/pep_enforcer.py. Called by: pipeline_runner.py."""
    # [Function] __init__: handles init  
    def __init__(self, bridge: str = "br-obj3-test", ovs_dry_run: bool = True, omada_dry_run: bool = True):
        """Initialize PEPEnforcer state, configuration, and runtime dependencies. Called by: federated/fl_http_client.py, federated/fl_http_server.py, federated/fl_model.py."""
        self.sdn = SDNController(bridge=bridge, dry_run=ovs_dry_run)
        self.omada = OmadaPEPAdapter(dry_run=omada_dry_run)
        os.makedirs(os.path.dirname(PEP_LOG_PATH), exist_ok=True)

    # [Function] _apply_throttle: handles apply throttle
    def _apply_throttle(self, target_ip: str, reason: str) -> Dict[str, Any]:
        """Execute PEPEnforcer._apply_throttle (target_ip, reason) — handles apply throttle. Internal helper / entry point."""
        rule = f"priority=120,dl_type=0x0800,nw_src={target_ip},actions=normal"
        cmd = ["ovs-ofctl", "add-flow", self.sdn.bridge, rule]
        executed = False
        status = "DRY_RUN"
        # Check: if not self.sdn.dry_run and target_ip not in ('127.0.0.1', 'localhost') and se...
        if not self.sdn.dry_run and target_ip not in ("127.0.0.1", "localhost") and self.sdn.bridge_exists():
            res = subprocess.run(cmd, capture_output=True, text=True)
            executed = res.returncode == 0
            status = "APPLIED" if executed else "FAILED"
        return {"command": " ".join(cmd), "executed": executed, "status": status, "reason": reason}

    # [Function] enforce_decision: handles enforce decision
    def enforce_decision(
        self,
        decision: Dict[str, Any],
        target_mac: str = "00-00-00-00-00-00",
        human_approved: bool = False,
    ) -> Dict[str, Any]:
        """Execute PEPEnforcer.enforce_decision (decision, target_mac, human_approved) — handles enforce decision. Called by: pipeline_runner.py."""
        t0 = time.perf_counter()
        action = decision.get("decision_action", "ALLOW")
        autonomy = decision.get("autonomy_level", "L2" if action in ("BLOCK", "ISOLATE") else "L1")
        src_ip = decision.get("source_id", "0.0.0.0")
        verdict = decision.get("fused_verdict", "NORMAL")
        reason = f"{verdict} (risk={decision.get('fused_risk')}, trust={decision.get('trust_score')})"

        ovs_result = {"status": "NO_OP", "executed": False}
        omada_result = {"status": "NO_OP", "executed": False}

        # L2 Human-Intervention Gate
        if autonomy == "L2" and action in ("BLOCK", "ISOLATE") and not human_approved:
            prio = 200 if action == "BLOCK" else 150
            proposed_rule = self.sdn.build_drop_rule(src_ip, dst_port=1883, priority=prio)
            ovs_result = {
                "status": "AWAITING_L2_APPROVAL",
                "executed": False,
                "command": f"ovs-ofctl add-flow {self.sdn.bridge} {proposed_rule}",
                "reason": reason,
            }
            omada_result = {
                "status": "AWAITING_L2_APPROVAL",
                "executed": False,
                "action": action,
                "target_ip": src_ip,
            }
        # Else-if: if action == 'BLOCK'
        elif action == "BLOCK":
            ovs_result = self.sdn.isolate_attacker(src_ip, reason=reason, dst_port=1883, priority=200)
            omada_result = self.omada.enforce("BLOCK", src_ip, target_mac=target_mac, reason=reason)
        # Else-if: if action == 'ISOLATE'
        elif action == "ISOLATE":
            ovs_result = self.sdn.isolate_attacker(src_ip, reason=reason, dst_port=1883, priority=150)
            omada_result = self.omada.enforce("ISOLATE", src_ip, target_mac=target_mac, reason=reason)
        # Else-if: if action == 'THROTTLE'
        elif action == "THROTTLE":
            ovs_result = self._apply_throttle(src_ip, reason=reason)
            omada_result = self.omada.enforce("THROTTLE", src_ip, target_mac=target_mac, reason=reason)
        # Else-if: if action == 'MAINTENANCE_ALERT'
        elif action == "MAINTENANCE_ALERT":
            ovs_result = {"status": "MAINTENANCE_TICKET_ONLY", "executed": False}

        record = {
            "timestamp_utc": datetime.now(timezone.utc).isoformat(),
            "window_id": decision.get("window_id"),
            "vgw_id": decision.get("vgw_id"),
            "source_id": src_ip,
            "autonomy_level": autonomy,
            "human_approved": human_approved,
            "decision_action": action,
            "ovs_result": ovs_result,
            "omada_result": omada_result,
            "pep_latency_ms": round((time.perf_counter() - t0) * 1000.0, 3),
        }
        with open(PEP_LOG_PATH, "a", encoding="utf-8") as f:
            f.write(json.dumps(record) + "\n")
        return record

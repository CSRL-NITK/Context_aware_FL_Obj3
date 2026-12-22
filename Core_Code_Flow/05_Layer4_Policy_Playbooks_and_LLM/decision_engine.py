"""
Layer 4b: Policy Decision Engine (PDP).
Takes Layer 3 AlertFusionEngine + Layer 4a TrustManager outputs, runs deterministic
policy validation, assigns Autonomy Level (L0 / L1 / L2), and emits recommended_action
to Layer 5 PEP:
  - L0 (Observe / Recommend): ALLOW, LOG
  - L1 (Auto-Execute Low-Risk / Maintenance): MAINTENANCE_ALERT, THROTTLE
  - L2 (High-Impact / Approval-Gated): ISOLATE, BLOCK
"""

from typing import Dict, Any
from src.config import CONFIG
from .fusion import AlertFusionEngine
from .trust_manager import TrustManager
from .playbook_resolver import OPAClient, PlaybookResolver


# [Class] DecisionEngine: defines component state and methods
class DecisionEngine:
    """Policy Decision Point (PDP): uses external OPA + dynamic Playbooks with built-in fallback."""
    # [Function] __init__: handles init  
    def __init__(self, opa_url: str = None, playbook_dir: str = None, playbook_url: str = None):
        """Initialize DecisionEngine state, configuration, and runtime dependencies. Called by: federated/fl_http_client.py, federated/fl_http_server.py, federated/fl_model.py."""
        self.fusion = AlertFusionEngine()
        self.trust = TrustManager()
        self.opa = OPAClient(opa_url if opa_url is not None else CONFIG.opa_url)
        self.playbooks = PlaybookResolver(
            playbook_dir if playbook_dir is not None else CONFIG.playbook_dir,
            playbook_url if playbook_url is not None else CONFIG.playbook_url,
        )

    # [Function] decide: handles decide
    def decide(self, l2_event: Dict[str, Any], domain: str = "generic", protocol: str = "MQTT") -> Dict[str, Any]:
        """Runs Layer 3 fusion + Layer 4a trust update and assigns autonomy level & action."""
        # Layer 3: Correlate Engine A, Engine B, and Engine C into a single verdict and risk score
        fused = self.fusion.fuse(l2_event)
        # Layer 4a: Update device trust score based on fused risk and verdict
        trust_score = self.trust.update(fused)
        verdict = fused["fused_verdict"]
        risk = fused["fused_risk"]
        agreeing = fused["agreeing_agents"]

        # 1. Try External OPA Policy Server first (if configured & reachable)
        opa_res = self.opa.evaluate({
            "source_id": fused["source_id"],
            "vgw_id": fused["vgw_id"],
            "domain": domain,
            "protocol": protocol,
            "fused_verdict": verdict,
            "fused_risk": risk,
            "trust_score": trust_score,
            "agreeing_agents": agreeing,
        })
        # Check: if opa_res
        if opa_res:
            action = opa_res["decision_action"]
            autonomy = opa_res["autonomy_level"]
            policy_check = opa_res["policy_check"]
            rec_action = opa_res["recommended_action"]
            policy_source = "OPA_EXTERNAL"
        else:
            policy_source = "LOCAL_FALLBACK"
            # Layer 4b Built-in Policy Fallback: Maintenance -> L2 Block -> L2 Isolate -> L1 Throttle -> L0 Log/Allow
            if verdict == "MAINTENANCE_FAULT":
                action = "MAINTENANCE_ALERT"
                autonomy = "L1"
                policy_check = "PASSED_FAULT_NO_DROP"
                rec_action = "MAINTENANCE_TICKET"
            # Else-if: if trust_score < 0.3 or (risk >= 0.9 and agreeing >= 2)
            elif trust_score < 0.30 or (risk >= 0.90 and agreeing >= 2):
                action = "BLOCK"
                autonomy = "L2"
                policy_check = "PASSED_L2_APPROVAL_GATE"
                rec_action = "SDN_DROP_BLOCK"
            # Else-if: if trust_score < 0.55
            elif trust_score < 0.55:
                action = "ISOLATE"
                autonomy = "L2"
                policy_check = "PASSED_L2_APPROVAL_GATE"
                rec_action = "SDN_QUARANTINE_ISOLATE"
            # Else-if: if trust_score < 0.8
            elif trust_score < 0.80:
                action = "THROTTLE"
                autonomy = "L1"
                policy_check = "PASSED_L1_AUTO_ENFORCE"
                rec_action = "SDN_RATE_LIMIT"
            # Else-if: if risk >= 0.3
            elif risk >= 0.30:
                action = "LOG"
                autonomy = "L0"
                policy_check = "PASSED_L0_OBSERVE"
                rec_action = "LOG_ONLY"
            else:
                action = "ALLOW"
                autonomy = "L0"
                policy_check = "PASSED_L0_ALLOW"
                rec_action = "ALLOW_TRAFFIC"

        # 2. Search External Playbooks for domain/protocol-specific recommended action
        pb_match = self.playbooks.resolve(verdict=verdict, risk=risk, domain=domain, protocol=protocol)
        # Check: if pb_match and pb_match.get('recommended_action')
        if pb_match and pb_match.get("recommended_action"):
            rec_action = pb_match["recommended_action"]

        return {
            "window_id": fused["window_id"],
            "vgw_id": fused["vgw_id"],
            "source_id": fused["source_id"],
            "fused_verdict": verdict,
            "fused_risk": risk,
            "agreeing_agents": agreeing,
            "triggered_agents": fused["triggered_agents"],
            "incident_chain_id": fused.get("incident_chain_id", "NONE"),
            "chain_length": fused.get("chain_length", 0),
            "chain_stages": fused.get("chain_stages", []),
            "trust_score": trust_score,
            "autonomy_level": autonomy,
            "policy_check": policy_check,
            "policy_source": policy_source,
            "playbook_id": pb_match["playbook_id"] if pb_match else "NONE",
            "playbook_steps": pb_match["steps"] if pb_match else [],
            "recommended_action": rec_action,
            "decision_action": action,
            "details": fused["details"],
        }

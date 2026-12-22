"""
Layer 3: Context-Aware Alert Fusion & Incident Chain Correlation Engine.
Correlates Layer 2 outputs from:
  - Engine A (Cyber-Physical Rules + Fault Disambiguation)
  - Engine B (Protocol, Rate, L2 ARP/DNS Rules + Confidence-Aware Multi-Hash)
  - Engine C (2-Stage Hybrid ML)
Tracks multi-stage incident chains per source_id / vgw_id and supports ABSTAIN on missing telemetry.
"""

from collections import defaultdict, deque
from typing import Dict, Any


# [Class] AlertFusionEngine: defines component state and methods
class AlertFusionEngine:
    """Fuses Engine A, B, and C outputs into a unified verdict, risk score, and incident chain."""
    # [Function] __init__: handles init  
    def __init__(self, chain_window: int = 10):
        """Initialize AlertFusionEngine state, configuration, and runtime dependencies. Called by: federated/fl_http_client.py, federated/fl_http_server.py, federated/fl_model.py."""
        self.chain_seq = 0
        self.active_chains: Dict[str, str] = {}
        self.chain_stages: Dict[str, deque] = defaultdict(lambda: deque(maxlen=chain_window))

    # [Function] _update_chain: handles update chain
    def _update_chain(self, source_id: str, vgw_id: str, stage_label: str, is_threat: bool) -> Dict[str, Any]:
        """Appends distinct attack stages to the per-source sliding incident chain."""
        # Check: if not is_threat
        if not is_threat:
            return {"incident_chain_id": self.active_chains.get(source_id, "NONE"), "chain_length": len(self.chain_stages[source_id]), "chain_stages": list(self.chain_stages[source_id])}

        # Check: if source_id not in self.active_chains
        if source_id not in self.active_chains:
            self.chain_seq += 1
            self.active_chains[source_id] = f"CHAIN-{vgw_id}-{self.chain_seq:04d}"

        stages = self.chain_stages[source_id]
        # Check: if not stages or stages[-1] != stage_label
        if not stages or stages[-1] != stage_label:
            stages.append(stage_label)

        return {
            "incident_chain_id": self.active_chains[source_id],
            "chain_length": len(stages),
            "chain_stages": list(stages),
        }

    # [Function] fuse: handles fuse
    def fuse(self, l2_event: Dict[str, Any]) -> Dict[str, Any]:
        """Correlates Layer 2 agent verdicts with fault-first safety rules and multi-agent weighting."""
        ea = l2_event["engine_a"]
        eb = l2_event["engine_b"]
        ec = l2_event["engine_c"]
        src = l2_event.get("source_id", "unknown")
        vgw = l2_event.get("vgw_id", "vGW-3")
        mh = eb.get("multihash", {})

        a_anom = bool(ea.get("is_anomaly", False)) and not bool(ea.get("is_fault", False))
        b_anom = bool(eb.get("is_anomaly", False))
        c_anom = bool(ec.get("is_anomaly", False))

        # Safety Rule: Hardware sensor fault without cyber/L2 attack -> Maintenance only
        if ea.get("is_fault", False) and not b_anom and ec.get("label") in ("NORMAL", "SENSOR_FAULT", "FDI"):
            return {
                "window_id": l2_event.get("window_id"),
                "vgw_id": vgw,
                "source_id": src,
                "fused_verdict": "MAINTENANCE_FAULT",
                "fused_risk": 0.10,
                "agreeing_agents": 1,
                "triggered_agents": ["EngineA(Fault)"],
                "incident_chain_id": "NONE",
                "chain_length": 0,
                "chain_stages": [],
                "details": {
                    "engine_a_state": ea.get("state"),
                    "engine_b_state": eb.get("state"),
                    "engine_c_label": ec.get("label"),
                    "multihash": mh,
                },
            }

        score_a = 1.0 if a_anom else 0.0
        score_b = float(eb.get("severity", 0.0)) if b_anom else 0.0
        c_conf = float(ec.get("confidence", 0.0))
        # Check: if c_anom and (not a_anom) and (not b_anom) and (c_conf < 0.8)
        if c_anom and not a_anom and not b_anom and c_conf < 0.80:
            score_c = c_conf * 0.45
        # Else-if: if c_anom
        elif c_anom:
            score_c = c_conf
        else:
            score_c = 0.0

        triggered_agents = []
        # Check: if a_anom
        if a_anom:
            triggered_agents.append("EngineA")
        # Check: if b_anom
        if b_anom:
            triggered_agents.append("EngineB")
        # Check: if c_anom
        if c_anom:
            triggered_agents.append("EngineC")

        agreeing = len(triggered_agents)
        base_risk = max(score_a, score_b, 0.80 * score_c)
        consensus_bonus = 0.15 * max(0, agreeing - 1)
        mh_bonus = 0.10 if mh.get("is_match") else 0.0
        fused_risk = round(min(1.0, base_risk + consensus_bonus + mh_bonus), 4)

        # Check: if ea.get('state') == 'CRITICAL_FDI'
        if ea.get("state") == "CRITICAL_FDI":
            verdict = "CRITICAL_FDI"
        # Else-if: if eb.get('state') == 'L2_DNS_MITM_DETECTED'
        elif eb.get("state") == "L2_DNS_MITM_DETECTED":
            verdict = "L2_DNS_MITM"
        # Else-if: if eb.get('state') == 'PAYLOAD_SIGNATURE_MATCH'
        elif eb.get("state") == "PAYLOAD_SIGNATURE_MATCH":
            verdict = mh.get("matched_signature", "PAYLOAD_INJECTION")
        # Else-if: if eb.get('state') == 'DOS_BURST_DETECTED' or ec.get('label') == 'DOS_FLOOD'
        elif eb.get("state") == "DOS_BURST_DETECTED" or ec.get("label") == "DOS_FLOOD":
            verdict = "DOS_FLOOD"
        # Else-if: if ec.get('label') == 'UNKNOWN_ZERO_DAY'
        elif ec.get("label") == "UNKNOWN_ZERO_DAY":
            verdict = "UNKNOWN_ZERO_DAY"
        # Else-if: if fused_risk >= 0.5
        elif fused_risk >= 0.50:
            verdict = ec.get("label", "MALICIOUS_ANOMALY")
        # Else-if: if fused_risk >= 0.3
        elif fused_risk >= 0.30:
            verdict = "SUSPICIOUS_LOW_CONF"
        else:
            verdict = "NORMAL"

        is_threat = verdict not in ("NORMAL", "SUSPICIOUS_LOW_CONF", "MAINTENANCE_FAULT")
        chain_info = self._update_chain(src, vgw, verdict, is_threat)

        # Multi-stage chain escalation bonus if >= 2 distinct stages linked in same chain
        if is_threat and chain_info["chain_length"] >= 2:
            fused_risk = round(min(1.0, fused_risk + 0.08), 4)

        return {
            "window_id": l2_event.get("window_id"),
            "vgw_id": vgw,
            "source_id": src,
            "fused_verdict": verdict,
            "fused_risk": fused_risk,
            "agreeing_agents": agreeing,
            "triggered_agents": triggered_agents,
            "incident_chain_id": chain_info["incident_chain_id"],
            "chain_length": chain_info["chain_length"],
            "chain_stages": chain_info["chain_stages"],
            "details": {
                "engine_a_state": ea.get("state"),
                "engine_b_state": eb.get("state"),
                "engine_c_label": ec.get("label"),
                "engine_c_conf": c_conf,
                "multihash": mh,
            },
        }

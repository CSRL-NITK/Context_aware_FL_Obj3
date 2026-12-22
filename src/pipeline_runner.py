"""
End-to-End Objective 3 Pipeline Runner (Layer 1 -> Layer 2 -> Layers 3-4 -> Layer 5 -> Layer 6 AuditStore).
"""

from typing import Dict, Any, Optional
from src.detectors.layer2_pipeline import Layer2Pipeline
from src.controller.decision_engine import DecisionEngine
from src.actuators.pep_enforcer import PEPEnforcer
from src.audit.audit_store import AuditStore


# [Class] Objective3Pipeline: defines component state and methods
class Objective3Pipeline:
    """Orchestrates a single 1s telemetry window across Layers 2 -> 3/4 -> 5 -> 6."""
    # [Function] __init__: handles init  
    def __init__(
        self,
        use_hgb: bool = True,
        bridge: str = "br-obj3-test",
        ovs_dry_run: bool = True,
        omada_dry_run: bool = True,
        audit_db: Optional[str] = None,
    ):
        # Layer 2: Multi-agent detection (vGW routing + Engine A physics + Engine B protocol/Multi-Hash + Engine C ML)
        """Initialize Objective3Pipeline state, configuration, and runtime dependencies. Called by: federated/fl_http_client.py, federated/fl_http_server.py, federated/fl_model.py."""
        self.layer2 = Layer2Pipeline(use_hgb=use_hgb)
        # Layers 3-4: Alert fusion, incident chain tracking, trust scoring, and L0/L1/L2 policy decision
        self.controller = DecisionEngine()
        # Layer 5: Policy Enforcement Point (OVS OpenFlow + Omada Controller, gated by L2 approval)
        self.pep = PEPEnforcer(bridge=bridge, ovs_dry_run=ovs_dry_run, omada_dry_run=omada_dry_run)
        # Layer 6: Persistent audit store (SQLite + JSONL + PostgreSQL sync)
        self.audit = AuditStore(db_path=audit_db) if audit_db else AuditStore()

    # [Function] process_window: handles process window
    def process_window(
        self,
        l1_row: Dict[str, Any],
        source_id: str = "192.168.0.21",
        protocol: str = "MQTT",
        payload_sample: Optional[str] = None,
        target_mac: str = "00-00-00-00-00-00",
        session_id: str = "default",
        human_approved: bool = False,
        domain: str = "generic",
    ) -> Dict[str, Any]:
        # Step 1 (Layer 2): Run Engines A, B, and C on the incoming 19-feature window
        """Execute Objective3Pipeline.process_window (l1_row, source_id, protocol, payload_sample, target_mac) — handles process window. Called by: live_detector_daemon.py."""
        l2_event = self.layer2.evaluate_window(
            l1_row, source_id=source_id, protocol=protocol, payload_sample=payload_sample
        )
        # Step 2 (Layers 3-4): Fuse engine verdicts, update source trust, and pick L0/L1/L2 action
        decision = self.controller.decide(l2_event, domain=domain, protocol=protocol)
        # Step 3 (Layer 5): Enforce or queue action at OVS / Omada (L2 requires human_approved=True)
        pep_rec = self.pep.enforce_decision(decision, target_mac=target_mac, human_approved=human_approved)
        # Step 4 (Layer 6): Record complete per-layer audit trail for Grafana & Analyst Dashboard
        self.audit.log_security_event(
            decision=decision,
            pep_record=pep_rec,
            layer1_row=l1_row,
            layer2_event=l2_event,
            session_id=session_id,
        )
        return {
            "session_id": session_id,
            "layer1": l1_row,
            "layer2": l2_event,
            "layers3_4": decision,
            "layer5": pep_rec,
        }

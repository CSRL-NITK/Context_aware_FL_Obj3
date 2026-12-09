"""
End-to-End Objective 3 Pipeline Runner (Layer 1 -> Layer 2 -> Layers 3-4 -> Layer 5 -> Layer 6 AuditStore).
"""

from typing import Dict, Any, Optional
from src.detectors.layer2_pipeline import Layer2Pipeline
from src.controller.decision_engine import DecisionEngine
from src.actuators.pep_enforcer import PEPEnforcer
from src.audit.audit_store import AuditStore


class Objective3Pipeline:
    def __init__(
        self,
        use_hgb: bool = True,
        bridge: str = "br-obj3-test",
        ovs_dry_run: bool = True,
        omada_dry_run: bool = True,
        audit_db: Optional[str] = None,
    ):
        self.layer2 = Layer2Pipeline(use_hgb=use_hgb)
        self.controller = DecisionEngine()
        self.pep = PEPEnforcer(bridge=bridge, ovs_dry_run=ovs_dry_run, omada_dry_run=omada_dry_run)
        self.audit = AuditStore(db_path=audit_db) if audit_db else AuditStore()

    def process_window(
        self,
        l1_row: Dict[str, Any],
        source_id: str = "192.168.0.21",
        protocol: str = "MQTT",
        payload_sample: Optional[str] = None,
        target_mac: str = "00-00-00-00-00-00",
        session_id: str = "default",
        human_approved: bool = False,
    ) -> Dict[str, Any]:
        l2_event = self.layer2.evaluate_window(
            l1_row, source_id=source_id, protocol=protocol, payload_sample=payload_sample
        )
        decision = self.controller.decide(l2_event)
        pep_rec = self.pep.enforce_decision(decision, target_mac=target_mac, human_approved=human_approved)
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

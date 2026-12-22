"""
Objective 3: Unified Event Schema
Directly implements Section 6.3 of the implementation specification.
Provides a canonical representation for multi-modal IoT/IIoT evidence:
Network packets, application telemetry, and system logs.
"""

from dataclasses import dataclass, asdict
from typing import Optional, Any, Dict
import json

@dataclass
# [Class] UnifiedEvent: defines component state and methods
class UnifiedEvent:
    """Canonical schema normalizing PCAP packets, MQTT/Kafka telemetry, and broker logs."""
    event_id: str                      # Unique event identifier (e.g., EVT_COL001_00001)
    run_id: str                        # Experiment collection session ID
    timestamp_utc: float               # Normalized epoch timestamp (seconds)
    device_id: str                     # Stable device ID from registry (e.g. ph_sensor_01)
    protocol: str                      # Protocol name (MQTT, CoAP, HTTP, TCP, etc.)
    source_endpoint: str               # IP:Port source
    dest_endpoint: str                 # IP:Port destination
    event_type: str                    # 'telemetry', 'network_packet', 'broker_log'
    resource_id: str                   # Canonical metric (e.g. HydrogenIonConcentration)
    payload_or_value: Any              # Numeric sensor reading or packet summary
    unit: str                          # Unit of measurement (pH, C, NTU, mg/L, bytes)
    process_state: str                 # Physical process stage (neutralization, filtration, etc.)
    quality_flag: str = "VALID"        # VALID, DELAYED, DUPLICATE, MISSING
    raw_reference: Optional[str] = None # Reference to original PCAP frame # or log line

    # [Function] to_dict: handles to dict
    def to_dict(self) -> Dict[str, Any]:
        """Execute UnifiedEvent.to_dict — handles to dict. Called by: detectors/layer2_pipeline.py, detectors/process_rules.py, eval_agent_ablation.py, features/assemble_master_dataset.py."""
        return asdict(self)

    # [Function] to_json: handles to json
    def to_json(self) -> str:
        """Execute UnifiedEvent.to_json — handles to json. Called by: run_alignment.py."""
        return json.dumps(self.to_dict())

    @classmethod
    # [Function] from_dict: handles from dict
    def from_dict(cls, data: Dict[str, Any]) -> 'UnifiedEvent':
        """Execute UnifiedEvent.from_dict (cls, data) — handles from dict. Internal helper / entry point."""
        return cls(**data)

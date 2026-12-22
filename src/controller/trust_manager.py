"""
Layer 4a: Per-Device Dynamic Trust Manager.
Tracks trust_score in [0.0, 1.0] per source_id with hysteresis:
  - Sensor faults do NOT penalize trust.
  - Sustained high-risk detections decay trust rapidly.
  - Clean normal windows slowly restore trust.
"""

from typing import Dict


# [Class] TrustManager: defines component state and methods
class TrustManager:
    """Maintains per-device trust scores in [0.0, 1.0] to drive L0/L1/L2 autonomy."""
    # [Function] __init__: handles init  
    def __init__(self, initial_trust: float = 1.0, recovery_step: float = 0.04):
        """Initialize TrustManager state, configuration, and runtime dependencies. Called by: federated/fl_http_client.py, federated/fl_http_server.py, federated/fl_model.py."""
        self.initial_trust = initial_trust
        self.recovery_step = recovery_step
        self.scores: Dict[str, float] = {}

    # [Function] get_trust: handles get trust
    def get_trust(self, source_id: str) -> float:
        """Returns the current trust score for source_id (defaults to initial_trust=1.0)."""
        return self.scores.get(source_id, self.initial_trust)

    # [Function] update: handles update
    def update(self, fusion_result: Dict) -> float:
        """Updates trust with hysteresis: faults do not penalize; threats decay; normal windows slowly recover."""
        src = fusion_result.get("source_id", "unknown")
        verdict = fusion_result.get("fused_verdict", "NORMAL")
        risk = float(fusion_result.get("fused_risk", 0.0))

        curr = self.get_trust(src)
        # Hardware faults should trigger maintenance, not punitive network blocking
        if verdict == "MAINTENANCE_FAULT":
            new_score = curr
        # Else-if: if risk >= 0.75
        elif risk >= 0.75:
            new_score = curr - (0.35 * risk)
        # Else-if: if risk >= 0.45
        elif risk >= 0.45:
            new_score = curr - (0.15 * risk)
        # Else-if: if risk < 0.35
        elif risk < 0.35:
            new_score = curr + self.recovery_step
        else:
            new_score = curr

        new_score = round(max(0.0, min(1.0, new_score)), 4)
        self.scores[src] = new_score
        return new_score

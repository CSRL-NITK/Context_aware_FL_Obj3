"""
Layer 4a: Per-Device Dynamic Trust Manager.
Tracks trust_score in [0.0, 1.0] per source_id with hysteresis:
  - Sensor faults do NOT penalize trust.
  - Sustained high-risk detections decay trust rapidly.
  - Clean normal windows slowly restore trust.
"""

from typing import Dict


class TrustManager:
    def __init__(self, initial_trust: float = 1.0, recovery_step: float = 0.04):
        self.initial_trust = initial_trust
        self.recovery_step = recovery_step
        self.scores: Dict[str, float] = {}

    def get_trust(self, source_id: str) -> float:
        return self.scores.get(source_id, self.initial_trust)

    def update(self, fusion_result: Dict) -> float:
        src = fusion_result.get("source_id", "unknown")
        verdict = fusion_result.get("fused_verdict", "NORMAL")
        risk = float(fusion_result.get("fused_risk", 0.0))

        curr = self.get_trust(src)
        if verdict == "MAINTENANCE_FAULT":
            new_score = curr
        elif risk >= 0.75:
            new_score = curr - (0.35 * risk)
        elif risk >= 0.45:
            new_score = curr - (0.15 * risk)
        elif risk < 0.35:
            new_score = curr + self.recovery_step
        else:
            new_score = curr

        new_score = round(max(0.0, min(1.0, new_score)), 4)
        self.scores[src] = new_score
        return new_score

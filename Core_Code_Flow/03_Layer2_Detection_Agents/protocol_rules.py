"""
Layer 2 - Engine B: Protocol, Flow Rate & L2/DNS Rule Agent.
Evaluates deterministic cyber/network rules on each 1.0s feature window,
including Layer 1's 3 L2 ARP & DNS integrity features:
  - arp_pkt_rate
  - mac_ip_mismatch_count
  - dns_anomaly_rate

Supports dynamic node-aware auto-calibration: whenever active sensor
environments/nodes are added or removed, Engine B automatically scales
and recalibrates pkt_rate, byte_rate, and arp_rate thresholds using
node-count budgets + EWMA of clean baseline traffic.
"""

from typing import Dict, Any, List, Optional


# [Class] ProtocolRuleEngine: defines component state and methods
class ProtocolRuleEngine:
    """Engine B: Evaluates L2 ARP/DNS integrity and auto-calibrated volumetric DoS thresholds."""
    # [Function] __init__: handles init  
    def __init__(
        self,
        arp_rate_threshold: float = 20.0,
        pkt_rate_dos_threshold: float = 1000.0,
        byte_rate_dos_threshold: float = 250000.0,
        auto_calibrate: bool = True,
        base_pkt_overhead: float = 400.0,
        per_node_pkt_budget: float = 350.0,
        base_byte_overhead: float = 200000.0,
        per_node_byte_budget: float = 180000.0,
        base_arp_overhead: float = 20.0,
        per_node_arp_budget: float = 12.0,
    ):
        """Initialize ProtocolRuleEngine state, configuration, and runtime dependencies. Called by: federated/fl_http_client.py, federated/fl_http_server.py, federated/fl_model.py."""
        self.auto_calibrate = auto_calibrate
        self.base_pkt_overhead = base_pkt_overhead
        self.per_node_pkt_budget = per_node_pkt_budget
        self.base_byte_overhead = base_byte_overhead
        self.per_node_byte_budget = per_node_byte_budget
        self.base_arp_overhead = base_arp_overhead
        self.per_node_arp_budget = per_node_arp_budget

        self.arp_rate_threshold = arp_rate_threshold
        self.pkt_rate_dos_threshold = pkt_rate_dos_threshold
        self.byte_rate_dos_threshold = byte_rate_dos_threshold

        self.active_node_count: Optional[int] = None
        self.warmup_remaining: int = 0
        self.ewma_pkt_rate: Optional[float] = None
        self.ewma_byte_rate: Optional[float] = None
        self.ewma_arp_rate: Optional[float] = None
        self.last_recalibration_reason: str = "INIT"

    # [Function] _compute_floors: handles compute floors
    def _compute_floors(self, n_nodes: int):
        """Computes minimum safe pkt/byte/ARP thresholds scaled by active node count."""
        n = max(1, int(n_nodes))
        return (
            self.base_pkt_overhead + self.per_node_pkt_budget * n,
            self.base_byte_overhead + self.per_node_byte_budget * n,
            self.base_arp_overhead + self.per_node_arp_budget * n,
        )

    # [Function] _recalibrate: handles recalibrate
    def _recalibrate(
        self,
        n_nodes: int,
        pkt_rate: float,
        byte_rate: float,
        arp_rate: float,
        mac_mismatch: int,
        dns_anom_rate: float,
        iat_mean_ms: float,
    ) -> bool:
        """Execute ProtocolRuleEngine._recalibrate (n_nodes, pkt_rate, byte_rate, arp_rate, mac_mismatch) — handles recalibrate. Internal helper / entry point."""
        n = max(1, int(n_nodes))
        recalibrated = False

        # Check: if self.active_node_count is None
        if self.active_node_count is None:
            self.active_node_count = n
            self.warmup_remaining = 3
            self.last_recalibration_reason = f"INITIAL_NODES_{n}"
            recalibrated = True
        # Else-if: if n != self.active_node_count
        elif n != self.active_node_count:
            ratio = float(n) / float(max(1, self.active_node_count))
            # Check: if self.ewma_pkt_rate is not None
            if self.ewma_pkt_rate is not None:
                self.ewma_pkt_rate *= ratio
            # Check: if self.ewma_byte_rate is not None
            if self.ewma_byte_rate is not None:
                self.ewma_byte_rate *= ratio
            # Check: if self.ewma_arp_rate is not None
            if self.ewma_arp_rate is not None:
                self.ewma_arp_rate *= ratio
            self.last_recalibration_reason = f"NODE_COUNT_{self.active_node_count}->{n}"
            self.active_node_count = n
            self.warmup_remaining = 3
            recalibrated = True

        floor_pkt, floor_byte, floor_arp = self._compute_floors(n)

        # Current thresholds before updating EWMA with this sample
        cur_pkt_thresh = max(floor_pkt, (self.ewma_pkt_rate or 0.0) * 2.5)
        cur_byte_thresh = max(floor_byte, (self.ewma_byte_rate or 0.0) * 2.5)
        cur_arp_thresh = max(floor_arp, (self.ewma_arp_rate or 0.0) * 2.5)

        # Only adapt EWMA on clean windows (never absorb L2 spoofing or extreme floods)
        is_clean_l2 = (mac_mismatch == 0 and dns_anom_rate == 0.0)
        not_microburst = not (pkt_rate > 200.0 and 0.0 < iat_mean_ms < 2.0)
        # Check: if self.warmup_remaining > 0
        if self.warmup_remaining > 0:
            within_bounds = (pkt_rate < cur_pkt_thresh * 3.0 and byte_rate < cur_byte_thresh * 3.0 and arp_rate < cur_arp_thresh * 3.0)
            alpha = 0.35
        else:
            within_bounds = (pkt_rate < cur_pkt_thresh and byte_rate < cur_byte_thresh and arp_rate < cur_arp_thresh)
            alpha = 0.05

        # Check: if is_clean_l2 and not_microburst and within_bounds
        if is_clean_l2 and not_microburst and within_bounds:
            # Check: if self.ewma_pkt_rate is None
            if self.ewma_pkt_rate is None:
                self.ewma_pkt_rate = pkt_rate
                self.ewma_byte_rate = byte_rate
                self.ewma_arp_rate = arp_rate
            else:
                self.ewma_pkt_rate = (1.0 - alpha) * self.ewma_pkt_rate + alpha * pkt_rate
                self.ewma_byte_rate = (1.0 - alpha) * self.ewma_byte_rate + alpha * byte_rate
                self.ewma_arp_rate = (1.0 - alpha) * self.ewma_arp_rate + alpha * arp_rate
            # Check: if self.warmup_remaining > 0
            if self.warmup_remaining > 0:
                self.warmup_remaining -= 1

        self.pkt_rate_dos_threshold = round(max(floor_pkt, (self.ewma_pkt_rate or 0.0) * 2.5), 2)
        self.byte_rate_dos_threshold = round(max(floor_byte, (self.ewma_byte_rate or 0.0) * 2.5), 2)
        self.arp_rate_threshold = round(max(floor_arp, (self.ewma_arp_rate or 0.0) * 2.5), 2)
        return recalibrated

    # [Function] evaluate_row: handles evaluate row
    def evaluate_row(self, row: Dict[str, Any]) -> Dict[str, Any]:
        """Auto-calibrates thresholds if enabled, then checks ARP, DNS, and volumetric DoS rules."""
        triggered: List[str] = []
        severity = 0.0

        arp_rate = float(row.get("arp_pkt_rate", 0.0))
        mac_mismatch = int(row.get("mac_ip_mismatch_count", 0))
        dns_anom_rate = float(row.get("dns_anomaly_rate", 0.0))
        pkt_rate = float(row.get("pkt_rate", 0.0))
        byte_rate = float(row.get("byte_rate", 0.0))
        iat_mean_ms = float(row.get("iat_mean_ms", 0.0))

        recalibrated = False
        # Check: if self.auto_calibrate and 'active_node_count' in row
        if self.auto_calibrate and "active_node_count" in row:
            recalibrated = self._recalibrate(
                n_nodes=int(row.get("active_node_count", 1)),
                pkt_rate=pkt_rate,
                byte_rate=byte_rate,
                arp_rate=arp_rate,
                mac_mismatch=mac_mismatch,
                dns_anom_rate=dns_anom_rate,
                iat_mean_ms=iat_mean_ms,
            )

        # 1. L2 ARP Spoofing / MITM Rules
        if mac_mismatch >= 1:
            triggered.append("L2_MAC_IP_MISMATCH")
            severity = max(severity, 0.95)
        # Check: if arp_rate >= self.arp_rate_threshold
        if arp_rate >= self.arp_rate_threshold:
            triggered.append("L2_ARP_FLOOD")
            severity = max(severity, 0.85)

        # 2. DNS MITM / Unsolicited Response Rules
        if dns_anom_rate > 0.0:
            triggered.append("DNS_UNSOLICITED_OR_CONFLICT")
            severity = max(severity, 0.90)

        # 3. Volumetric DoS / Rate Rules
        if pkt_rate >= self.pkt_rate_dos_threshold or byte_rate >= self.byte_rate_dos_threshold:
            triggered.append("VOLUMETRIC_DOS_BURST")
            severity = max(severity, 0.90)
        # Check: if pkt_rate > 200.0 and 0.0 < iat_mean_ms < 2.0
        if pkt_rate > 200.0 and 0.0 < iat_mean_ms < 2.0:
            triggered.append("MICROBURST_LOW_IAT")
            severity = max(severity, 0.75)

        # Check: if 'L2_MAC_IP_MISMATCH' in triggered or 'DNS_UNSOLICITED_OR_CONFLICT' in trigg...
        if "L2_MAC_IP_MISMATCH" in triggered or "DNS_UNSOLICITED_OR_CONFLICT" in triggered or "L2_ARP_FLOOD" in triggered:
            state = "L2_DNS_MITM_DETECTED"
        # Else-if: if 'VOLUMETRIC_DOS_BURST' in triggered or 'MICROBURST_LOW_IAT' in triggered
        elif "VOLUMETRIC_DOS_BURST" in triggered or "MICROBURST_LOW_IAT" in triggered:
            state = "DOS_BURST_DETECTED"
        else:
            state = "NORMAL"

        return {
            "window_id": row.get("window_id"),
            "state": state,
            "is_anomaly": len(triggered) > 0,
            "severity": round(severity, 4),
            "triggered_rules": triggered,
            "calibration": {
                "auto_calibrate": self.auto_calibrate,
                "active_node_count": self.active_node_count,
                "pkt_rate_threshold": self.pkt_rate_dos_threshold,
                "byte_rate_threshold": self.byte_rate_dos_threshold,
                "arp_rate_threshold": self.arp_rate_threshold,
                "ewma_pkt_rate": round(self.ewma_pkt_rate, 2) if self.ewma_pkt_rate is not None else None,
                "ewma_byte_rate": round(self.ewma_byte_rate, 2) if self.ewma_byte_rate is not None else None,
                "ewma_arp_rate": round(self.ewma_arp_rate, 2) if self.ewma_arp_rate is not None else None,
                "recalibrated": recalibrated,
                "reason": self.last_recalibration_reason,
            },
        }

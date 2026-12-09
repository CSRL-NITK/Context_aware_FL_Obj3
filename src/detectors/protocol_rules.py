"""
Layer 2 - Engine B: Protocol, Flow Rate & L2/DNS Rule Agent.
Evaluates deterministic cyber/network rules on each 1.0s feature window,
including Layer 1's 3 L2 ARP & DNS integrity features:
  - arp_pkt_rate
  - mac_ip_mismatch_count
  - dns_anomaly_rate
"""

from typing import Dict, Any, List


class ProtocolRuleEngine:
    def __init__(
        self,
        arp_rate_threshold: float = 10.0,
        pkt_rate_dos_threshold: float = 1000.0,
        byte_rate_dos_threshold: float = 250000.0,
    ):
        self.arp_rate_threshold = arp_rate_threshold
        self.pkt_rate_dos_threshold = pkt_rate_dos_threshold
        self.byte_rate_dos_threshold = byte_rate_dos_threshold

    def evaluate_row(self, row: Dict[str, Any]) -> Dict[str, Any]:
        triggered: List[str] = []
        severity = 0.0

        arp_rate = float(row.get("arp_pkt_rate", 0.0))
        mac_mismatch = int(row.get("mac_ip_mismatch_count", 0))
        dns_anom_rate = float(row.get("dns_anomaly_rate", 0.0))
        pkt_rate = float(row.get("pkt_rate", 0.0))
        byte_rate = float(row.get("byte_rate", 0.0))
        iat_mean_ms = float(row.get("iat_mean_ms", 0.0))

        # 1. L2 ARP Spoofing / MITM Rules
        if mac_mismatch >= 1:
            triggered.append("L2_MAC_IP_MISMATCH")
            severity = max(severity, 0.95)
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
        if pkt_rate > 200.0 and 0.0 < iat_mean_ms < 2.0:
            triggered.append("MICROBURST_LOW_IAT")
            severity = max(severity, 0.75)

        if "L2_MAC_IP_MISMATCH" in triggered or "DNS_UNSOLICITED_OR_CONFLICT" in triggered or "L2_ARP_FLOOD" in triggered:
            state = "L2_DNS_MITM_DETECTED"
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
        }

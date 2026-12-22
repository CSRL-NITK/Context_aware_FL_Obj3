"""
Time Alignment & Cross-Modal Preprocessing Engine (Layer 1).
Directly implements Section 6.4 of the implementation specification plus
L2 ARP spoofing and DNS anomaly tracking.
Aligns raw PCAP packet streams with application telemetry records into synchronized temporal windows.
"""

import json
from typing import List, Dict, Any, Tuple
from collections import defaultdict
import pandas as pd
import numpy as np

from .event_schema import UnifiedEvent
from .pcap_parser import PcapParser


# [Class] TimeAligner: defines component state and methods
class TimeAligner:
    """Aligns cyber packet events and physical sensor readings into fixed 1.0s windows."""
    # [Function] __init__: handles init  
    def __init__(self, window_size_sec: float = 1.0):
        """Initialize TimeAligner state, configuration, and runtime dependencies. Called by: federated/fl_http_client.py, federated/fl_http_server.py, federated/fl_model.py."""
        self.window_size = window_size_sec

    # [Function] parse_telemetry: handles parse telemetry
    def parse_telemetry(self, telemetry_path: str, run_id: str) -> List[UnifiedEvent]:
        """Converts raw JSONL telemetry records into UnifiedEvent schema."""
        events = []
        with open(telemetry_path, "r", encoding="utf-8") as f:
            for idx, line in enumerate(f):
                # Check: if not line.strip()
                if not line.strip():
                    continue
                record = json.loads(line)
                t = record.get("telemetry", {})

                evt = UnifiedEvent(
                    event_id=f"EVT_{run_id}_TELEM_{idx+1:05d}",
                    run_id=run_id,
                    timestamp_utc=float(t.get("timestamp", record.get("ingest_timestamp", 0.0))),
                    device_id=t.get("device_id") or t.get("sensor_id", "unknown_device"),
                    protocol=t.get("protocol", "MQTT"),
                    source_endpoint="127.0.0.1",
                    dest_endpoint="127.0.0.1:1883",
                    event_type="telemetry",
                    resource_id=t.get("metric", "UnknownMetric"),
                    payload_or_value=float(t.get("value", 0.0)),
                    unit=t.get("unit", ""),
                    process_state=t.get("stage", "general"),
                    quality_flag="VALID",
                    raw_reference=f"line_{idx+1}",
                )
                events.append(evt)
        return events

    # [Function] parse_network_packets: handles parse network packets
    def parse_network_packets(self, pcap_path: str, run_id: str) -> List[UnifiedEvent]:
        """Converts raw PCAP packets (including ARP and DNS metadata) into UnifiedEvent schema."""
        parser = PcapParser(pcap_path)
        packets = parser.parse_packets()
        events = []

        for p in packets:
            dest_p = p["dst_port"]
            src_p = p["src_port"]
            dev_id = "network_gateway"
            # Check: if dest_p == '1883' or src_p == '1883'
            if dest_p == "1883" or src_p == "1883":
                stage = "neutralization_or_mineralization"
            # Else-if: if dest_p == '5683' or src_p == '5683'
            elif dest_p == "5683" or src_p == "5683":
                stage = "intake_storage"
            # Else-if: if dest_p in ('8000', '8081', '8090') or src_p in ('8000', '8081', '8090')
            elif dest_p in ("8000", "8081", "8090") or src_p in ("8000", "8081", "8090"):
                stage = "filtration"
            else:
                stage = "general_network"

            raw_ref = f"frame_{p['frame_number']}"
            # Check: if p['protocol'] in ('ARP', 'DNS')
            if p["protocol"] in ("ARP", "DNS"):
                meta = {
                    "frame": p["frame_number"],
                    "arp_src_mac": p.get("arp_src_mac", ""),
                    "arp_src_ip": p.get("arp_src_ip", ""),
                    "dns_is_response": p.get("dns_is_response", False),
                    "dns_id": p.get("dns_id", ""),
                    "dns_qry_name": p.get("dns_qry_name", ""),
                    "dns_a": p.get("dns_a", ""),
                }
                raw_ref = json.dumps(meta)

            evt = UnifiedEvent(
                event_id=f"EVT_{run_id}_PKT_{p['frame_number']:05d}",
                run_id=run_id,
                timestamp_utc=p["timestamp_epoch"],
                device_id=dev_id,
                protocol=p["protocol"],
                source_endpoint=f"{p['src_ip']}:{p['src_port']}",
                dest_endpoint=f"{p['dst_ip']}:{p['dst_port']}",
                event_type="network_packet",
                resource_id="PacketTransmission",
                payload_or_value=p["frame_len"],
                unit="bytes",
                process_state=stage,
                quality_flag="VALID",
                raw_reference=raw_ref,
            )
            events.append(evt)
        return events

    @staticmethod
    # [Function] _parse_meta: handles parse meta
    def _parse_meta(raw_ref: Any) -> Dict[str, Any]:
        """Execute TimeAligner._parse_meta (raw_ref) — handles parse meta. Internal helper / entry point."""
        # Check: if isinstance(raw_ref, str) and raw_ref.startswith('{')
        if isinstance(raw_ref, str) and raw_ref.startswith("{"):
            try:
                return json.loads(raw_ref)
            except Exception:
                return {}
        return {}

    # [Function] align_and_window: handles align and window
    def align_and_window(
        self,
        pcap_events: List[UnifiedEvent],
        telemetry_events: List[UnifiedEvent],
        run_id: str,
    ) -> Tuple[List[UnifiedEvent], pd.DataFrame]:
        """
        Merges multi-modal event streams and groups them into synchronized time windows.
        Tracks L2 ARP IP->MAC conflicts and DNS response anomalies across windows.
        """
        all_events = pcap_events + telemetry_events
        all_events.sort(key=lambda x: x.timestamp_utc)

        # Check: if not all_events
        if not all_events:
            return [], pd.DataFrame()

        t_start = all_events[0].timestamp_utc
        t_end = all_events[-1].timestamp_utc

        ip_mac_history: Dict[str, set] = defaultdict(set)
        seen_dns_queries: set = set()
        dns_answers_history: Dict[str, set] = defaultdict(set)

        window_records = []
        curr_t = t_start
        window_idx = 0

        while curr_t <= t_end:
            win_start = curr_t
            win_end = curr_t + self.window_size

            w_events = [e for e in all_events if win_start <= e.timestamp_utc < win_end]
            w_pkts = [e for e in w_events if e.event_type == "network_packet"]
            w_telem = [e for e in w_events if e.event_type == "telemetry"]

            pkt_count = len(w_pkts)
            total_bytes = sum(int(e.payload_or_value) for e in w_pkts) if w_pkts else 0
            avg_pkt_size = (total_bytes / pkt_count) if pkt_count > 0 else 0.0

            proto_counts = defaultdict(int)
            mac_ip_mismatch_count = 0
            dns_anomaly_count = 0

            for p in w_pkts:
                proto_counts[p.protocol] += 1
                meta = self._parse_meta(p.raw_reference)

                # Check: if p.protocol == 'ARP'
                if p.protocol == "ARP":
                    arp_ip = meta.get("arp_src_ip", "")
                    arp_mac = meta.get("arp_src_mac", "")
                    # Check: if arp_ip and arp_mac and (arp_ip != '0.0.0.0')
                    if arp_ip and arp_mac and arp_ip != "0.0.0.0":
                        # Check: if ip_mac_history[arp_ip] and arp_mac not in ip_mac_history[arp_ip]
                        if ip_mac_history[arp_ip] and arp_mac not in ip_mac_history[arp_ip]:
                            mac_ip_mismatch_count += 1
                        ip_mac_history[arp_ip].add(arp_mac)

                # Else-if: if p.protocol == 'DNS'
                elif p.protocol == "DNS":
                    dns_id = meta.get("dns_id", "")
                    qry = meta.get("dns_qry_name", "")
                    is_resp = bool(meta.get("dns_is_response", False))
                    dns_a = meta.get("dns_a", "")
                    # Check: if not is_resp
                    if not is_resp:
                        # Check: if dns_id or qry
                        if dns_id or qry:
                            seen_dns_queries.add((dns_id, qry))
                    else:
                        unsolicited = (dns_id, qry) not in seen_dns_queries
                        conflicting = bool(qry and dns_a and dns_answers_history[qry] and dns_a not in dns_answers_history[qry])
                        # Check: if unsolicited or conflicting
                        if unsolicited or conflicting:
                            dns_anomaly_count += 1
                        # Check: if qry and dns_a
                        if qry and dns_a:
                            dns_answers_history[qry].add(dns_a)

            sensor_vals = [float(e.payload_or_value) for e in w_telem]
            mean_sensor_val = float(np.mean(sensor_vals)) if sensor_vals else np.nan
            devices_present = list(set(e.device_id for e in w_telem))

            quality = "VALID"
            # Check: if pkt_count > 0 and len(w_telem) == 0
            if pkt_count > 0 and len(w_telem) == 0:
                quality = "NETWORK_ONLY"
            # Else-if: if pkt_count == 0 and len(w_telem) > 0
            elif pkt_count == 0 and len(w_telem) > 0:
                quality = "TELEMETRY_ONLY"

            window_records.append({
                "window_id": f"WIN_{run_id}_{window_idx:04d}",
                "window_start_utc": round(win_start, 3),
                "window_end_utc": round(win_end, 3),
                "packet_count": pkt_count,
                "total_bytes": total_bytes,
                "avg_packet_size": round(avg_pkt_size, 1),
                "mqtt_packets": proto_counts["MQTT"],
                "http_packets": proto_counts["HTTP"],
                "coap_packets": proto_counts["CoAP"],
                "arp_packets": proto_counts["ARP"],
                "dns_packets": proto_counts["DNS"],
                "mac_ip_mismatch_count": mac_ip_mismatch_count,
                "dns_anomaly_count": dns_anomaly_count,
                "telemetry_count": len(w_telem),
                "mean_sensor_value": round(mean_sensor_val, 2) if not np.isnan(mean_sensor_val) else None,
                "devices_active": ";".join(devices_present) if devices_present else "none",
                "quality_flag": quality,
            })

            curr_t = win_end
            window_idx += 1

        df_windows = pd.DataFrame(window_records)
        return all_events, df_windows

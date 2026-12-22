"""
PCAP Packet Parser (Layer 1).
Extracts structured network flow, L2 ARP, and DNS records from raw PCAP traces using tshark.
"""

import subprocess
import csv
import io
import os
from typing import List, Dict, Any


class PcapParser:
    """Parses captured PCAP files via Scapy/dpkt into UnifiedEvent records."""
    def __init__(self, pcap_path: str):
        """Initialize PcapParser state, configuration, and runtime dependencies. Called by: federated/fl_http_client.py, federated/fl_http_server.py, federated/fl_model.py."""
        self.pcap_path = pcap_path

    def parse_packets(self) -> List[Dict[str, Any]]:
        """Extracts frame, epoch time, endpoints, protocol, length, ARP, and DNS fields."""
        if not os.path.exists(self.pcap_path):
            raise FileNotFoundError(f"PCAP file not found: {self.pcap_path}")

        fields = [
            "-e", "frame.number",
            "-e", "frame.time_epoch",
            "-e", "eth.src",
            "-e", "ip.src",
            "-e", "ip.dst",
            "-e", "tcp.srcport",
            "-e", "tcp.dstport",
            "-e", "udp.srcport",
            "-e", "udp.dstport",
            "-e", "_ws.col.Protocol",
            "-e", "frame.len",
            "-e", "arp.opcode",
            "-e", "arp.src.hw_mac",
            "-e", "arp.src.proto_ipv4",
            "-e", "arp.dst.proto_ipv4",
            "-e", "dns.flags.response",
            "-e", "dns.id",
            "-e", "dns.qry.name",
            "-e", "dns.a",
            "-e", "_ws.col.Info",
        ]

        cmd = [
            "tshark", "-r", self.pcap_path,
            "-T", "fields",
            "-E", "separator=\t",
            "-E", "quote=d",
            "-E", "header=y",
        ] + fields

        res = subprocess.run(cmd, capture_output=True, text=True)
        if res.returncode != 0:
            raise RuntimeError(f"tshark parsing failed: {res.stderr}")

        packets = []
        reader = csv.DictReader(io.StringIO(res.stdout), delimiter="\t")
        for row in reader:
            src_port = row.get("tcp.srcport") or row.get("udp.srcport") or "0"
            dst_port = row.get("tcp.dstport") or row.get("udp.dstport") or "0"
            raw_proto = (row.get("_ws.col.Protocol") or "UNKNOWN").upper()
            arp_opcode = (row.get("arp.opcode") or "").strip()
            dns_qry = (row.get("dns.qry.name") or "").strip()
            dns_id = (row.get("dns.id") or "").strip()

            if arp_opcode or "ARP" in raw_proto:
                norm_proto = "ARP"
            elif dns_qry or dns_id or "53" in (src_port, dst_port) or "DNS" in raw_proto:
                norm_proto = "DNS"
            elif "1883" in (src_port, dst_port) or "MQTT" in raw_proto:
                norm_proto = "MQTT"
            elif any(p in (src_port, dst_port) for p in ("8000", "8081", "8090")) or "HTTP" in raw_proto:
                norm_proto = "HTTP"
            elif "5683" in (src_port, dst_port) or "COAP" in raw_proto:
                norm_proto = "CoAP"
            elif "TCP" in raw_proto:
                norm_proto = "TCP"
            elif "UDP" in raw_proto:
                norm_proto = "UDP"
            else:
                norm_proto = raw_proto

            src_ip = row.get("ip.src") or row.get("arp.src.proto_ipv4") or "0.0.0.0"
            dst_ip = row.get("ip.dst") or row.get("arp.dst.proto_ipv4") or "0.0.0.0"

            packets.append({
                "frame_number": int(row.get("frame.number", 0)),
                "timestamp_epoch": float(row.get("frame.time_epoch", 0.0)),
                "eth_src": (row.get("eth.src") or "").lower(),
                "src_ip": src_ip,
                "dst_ip": dst_ip,
                "src_port": src_port,
                "dst_port": dst_port,
                "protocol": norm_proto,
                "frame_len": int(row.get("frame.len", 0)),
                "arp_opcode": arp_opcode,
                "arp_src_mac": (row.get("arp.src.hw_mac") or "").lower(),
                "arp_src_ip": (row.get("arp.src.proto_ipv4") or "").strip(),
                "dns_is_response": (row.get("dns.flags.response") or "").strip().lower() in ("1", "true"),
                "dns_id": dns_id,
                "dns_qry_name": dns_qry.lower(),
                "dns_a": (row.get("dns.a") or "").strip(),
                "info": row.get("_ws.col.Info") or "",
            })

        return packets

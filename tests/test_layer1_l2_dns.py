"""
Layer 1 Verification Suite: L2 ARP Spoofing & DNS Anomaly Feature Extraction + Live Capture Check.
"""
import os
import sys
import json
import tempfile
import unittest
from scapy.all import Ether, ARP, IP, UDP, DNS, DNSQR, DNSRR, wrpcap

PROJECT_ROOT = os.path.abspath(os.path.join(os.path.dirname(__file__), ".."))
if PROJECT_ROOT not in sys.path:
    sys.path.insert(0, PROJECT_ROOT)

from src.preprocessing.time_aligner import TimeAligner
from src.features.feature_extractor import FeatureExtractor


class TestLayer1L2Dns(unittest.TestCase):
    def test_arp_spoof_and_dns_anomaly_extraction(self):
        run_id = "TEST_L1_L2DNS"
        with tempfile.TemporaryDirectory() as tmpdir:
            proc_dir = os.path.join(tmpdir, "processed")
            os.makedirs(proc_dir, exist_ok=True)
            pcap_path = os.path.join(tmpdir, "test_l1.pcap")
            telem_path = os.path.join(tmpdir, "test_telem.jsonl")

            t0 = 1700000000.0
            pkts = []
            # Window 0: Normal ARP for 192.168.0.10 + matched DNS query/response
            p1 = Ether(src="dc:62:79:b7:40:30", dst="ff:ff:ff:ff:ff:ff") / ARP(
                op=2, hwsrc="dc:62:79:b7:40:30", psrc="192.168.0.10", pdst="192.168.0.21"
            )
            p1.time = t0 + 0.1
            pkts.append(p1)

            q1 = Ether(src="84:69:93:78:88:3f", dst="dc:62:79:b7:40:30") / IP(
                src="192.168.0.21", dst="192.168.0.10"
            ) / UDP(sport=40001, dport=53) / DNS(id=0x1234, qr=0, qd=DNSQR(qname="broker.csrl.local"))
            q1.time = t0 + 0.2
            pkts.append(q1)

            r1 = Ether(src="dc:62:79:b7:40:30", dst="84:69:93:78:88:3f") / IP(
                src="192.168.0.10", dst="192.168.0.21"
            ) / UDP(sport=53, dport=40001) / DNS(
                id=0x1234, qr=1, qd=DNSQR(qname="broker.csrl.local"),
                an=DNSRR(rrname="broker.csrl.local", rdata="192.168.0.21")
            )
            r1.time = t0 + 0.3
            pkts.append(r1)

            # Window 1: ARP spoof (rogue MAC claiming 192.168.0.10) + unsolicited DNS response
            for i in range(4):
                ps = Ether(src="aa:bb:cc:dd:ee:ff", dst="ff:ff:ff:ff:ff:ff") / ARP(
                    op=2, hwsrc="aa:bb:cc:dd:ee:ff", psrc="192.168.0.10", pdst="192.168.0.21"
                )
                ps.time = t0 + 1.1 + i * 0.05
                pkts.append(ps)

            ru = Ether(src="aa:bb:cc:dd:ee:ff", dst="84:69:93:78:88:3f") / IP(
                src="192.168.0.10", dst="192.168.0.21"
            ) / UDP(sport=53, dport=40002) / DNS(
                id=0x9999, qr=1, qd=DNSQR(qname="broker.csrl.local"),
                an=DNSRR(rrname="broker.csrl.local", rdata="192.168.0.99")
            )
            ru.time = t0 + 1.4
            pkts.append(ru)

            wrpcap(pcap_path, pkts)

            with open(telem_path, "w", encoding="utf-8") as f:
                for offset in (0.25, 1.25):
                    f.write(json.dumps({
                        "telemetry": {
                            "timestamp": t0 + offset,
                            "device_id": "ph_sensor_01",
                            "protocol": "MQTT",
                            "metric": "pH",
                            "value": 7.32,
                            "unit": "pH",
                            "stage": "neutralization",
                        }
                    }) + "\n")

            aligner = TimeAligner(window_size_sec=1.0)
            p_evts = aligner.parse_network_packets(pcap_path, run_id)
            t_evts = aligner.parse_telemetry(telem_path, run_id)
            all_evts, df_win = aligner.align_and_window(p_evts, t_evts, run_id)

            with open(os.path.join(proc_dir, f"unified_events_{run_id}.jsonl"), "w", encoding="utf-8") as f:
                for e in all_evts:
                    f.write(e.to_json() + "\n")
            df_win.to_csv(os.path.join(proc_dir, f"aligned_windows_{run_id}.csv"), index=False)

            extractor = FeatureExtractor(run_id, tmpdir, label=6)
            df_feat = extractor.extract_features()

            print("\n[LAYER 1 TEST MATRIX]\n", df_feat[["window_id", "pkt_rate", "arp_pkt_rate", "mac_ip_mismatch_count", "dns_anomaly_rate", "val_ph"]].to_string())

            self.assertEqual(len(df_feat), 2)
            self.assertEqual(df_feat.shape[1], 22)
            # Window 0: normal
            self.assertEqual(df_feat.loc[0, "mac_ip_mismatch_count"], 0)
            self.assertEqual(df_feat.loc[0, "dns_anomaly_rate"], 0.0)
            # Window 1: spoofed ARP (1 new conflicting MAC for 192.168.0.10) + unsolicited DNS
            self.assertEqual(df_feat.loc[1, "arp_pkt_rate"], 4.0)
            self.assertEqual(df_feat.loc[1, "mac_ip_mismatch_count"], 1)
            self.assertEqual(df_feat.loc[1, "dns_anomaly_rate"], 1.0)


if __name__ == "__main__":
    unittest.main()

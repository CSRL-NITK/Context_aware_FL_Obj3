# Layer 1 — Capture & 19-Feature Extraction Test Report

**Date:** 2026-12-07  
**Host Tested:** `192.168.0.21` (`cse-dept-HP`)  
**Status:** PASS (5/5 unit tests + live `eno1` passive capture verified)

---

## 1. Automated Unit & Integration Suite
* **Command:** `cd /home/cse-dept/objective3_security && python3 -m unittest discover tests/ -v`
* **Result:** **Ran 5 tests in 1.733s — OK**

| Test Case | Scope Verified | Result |
|---|---|---|
| `test_layer1_l2_dns` | Scapy PCAP generation -> `PcapParser` -> `TimeAligner` -> `FeatureExtractor` (22-col matrix, ARP spoof & unsolicited DNS detection) | **PASS** |
| `test_step2_alignment` | `439,766` unified events, `181` windows (`MQTT: 351,769 \| HTTP: 4,209 \| CoAP: 360`) | **PASS** |
| `test_feature_matrix` | `181 windows`, zero NaNs/Infs, protocol mix sums to `1.0`, normal pH mean `7.35`, mean pkt rate `1968.7 pkts/s` | **PASS** |
| `test_process_rule_engine_and_fault_disambiguation` | Engine A baseline regression check | **PASS** |
| `test_sdn_controller_dry_run` | PEP dry-run baseline regression check | **PASS** |

---

## 2. Calculated Values Observed in `test_layer1_l2_dns`
A 2-window synthetic PCAP + telemetry test (`TEST_L1_L2DNS`) compared normal L2/DNS traffic (Window 0) against an ARP-spoofing + unsolicited-DNS-spoofing burst (Window 1):

| Window ID | Scenario | `pkt_rate` | `arp_pkt_rate` | `mac_ip_mismatch_count` | `dns_anomaly_rate` | `val_ph` | Columns |
|---|---|---|---|---|---|---|---|
| `WIN_TEST_L1_L2DNS_0000` | Normal ARP (`dc:62:79:b7:40:30` for `192.168.0.10`) + matched DNS query/response (`0x1234`) | `3.0` | `1.0` | `0` | `0.0` | `7.32` | `22` |
| `WIN_TEST_L1_L2DNS_0001` | 4× spoofed ARP replies (`aa:bb:cc:dd:ee:ff` claiming `192.168.0.10`) + unsolicited DNS response (`0x9999` -> `192.168.0.99`) | `5.0` | `4.0` | `1` | `1.0` | `7.32` | `22` |

---

## 3. Live Passive Capture Probe (`eno1` on `192.168.0.21`)
* **Command:** `sudo timeout 3 tcpdump -i eno1 -nn -s 0 -w /tmp/layer1_live_probe.pcap arp or port 53 or tcp port 1883 or tcp port 8081 or tcp port 8090 or tcp port 9092`
* **Observed Output:**
  * Capture file size: `1.5K`
  * Packets dissected by `tshark`: **`23 ARP`** packets captured passively in 3 seconds across Switch `192.168.0.11` Port 8 with zero network disruption.


## 4. Objective 2 QoS Tailer (`test_obj2_qos_reader.py`) & Integrated Obj1+Obj2 Daemon
* **Command:** `cd /home/cse-dept/objective3_security && python3 -m unittest tests/test_obj2_qos_reader.py -v`
* **Result:** `Ran 1 test in 0.001s — OK`
* **Observed Objective 2 Metrics from `~/objective2_qos_phase1/logs/`:** `proto_counts={'COAP': 50, 'MQTT': 0, 'HTTP': 0}`, `mean_latency_ms=8.45`, `std_latency_ms=3.559`, `avg_payload_bytes=845.4`, `attempt_count=25`, `failure_count=0`, `domain_stats={'hydroponics': {'count': 5, 'failures': 0}}`.

# Layer 1 — Data Plane, Passive Capture & 19-Feature Extraction (Design)

## 1. Overview & Role in Architecture
Layer 1 sits at the bottom of `Architecture_BW.png` (**Data Plane & Feature Extraction**). It passively ingests multi-protocol network packets and water-quality telemetry, aligns them into synchronized `1.0 s` temporal windows, and outputs a clean **19-feature numerical vector** (plus metadata and label) for Layer 2 Virtual Gateways and Detection Agents.

## 2. Where It Runs & Hardware Mapping
* **Tap / Mirroring Switch:** `192.168.0.11` (`SG3210XHP-M2 v3.0`, Switch 1) — interconnects `192.168.0.21` (Port 8) and `192.168.0.30` (Port 1), and mirrors LAN/IoT traffic when SPAN is enabled.
* **Capture & Feature Extraction Host:** `192.168.0.21` (`cse-dept-HP`, Ubuntu `24.04.5 LTS`, NIC `eno1` for live LAN/SPAN traffic, `lo` for isolated testbed traffic).
* **Code Location (`/home/cse-dept/objective3_security/`):**
  * `src/collection/packet_sniffer.py` (`PacketSniffer`)
  * `src/preprocessing/event_schema.py` (`UnifiedEvent`)
  * `src/preprocessing/pcap_parser.py` (`PcapParser`)
  * `src/preprocessing/time_aligner.py` (`TimeAligner`)
  * `src/features/feature_extractor.py` (`FeatureExtractor`)

## 3. Technologies Used
* **`tcpdump` + Berkeley Packet Filter (BPF):** Zero-drop passive packet capture to `.pcap`.
* **`tshark` (Wireshark CLI dissector):** Field-level extraction across L2 (`Ethernet`/`ARP`), L3/L4 (`IP`/`TCP`/`UDP`), and L7 (`MQTT`, `HTTP`, `CoAP`, `DNS`).
* **Python `3.12.3`, `pandas 3.0.6`, `numpy 1.26.4`:** Cross-modal time alignment and rolling/windowed feature calculation.
* **`scapy 2.5.0`:** Synthetic PCAP generation for deterministic ARP-spoofing and DNS-anomaly verification.

## 4. Inputs, Processing Steps & Outputs

### 4.1 Passive Capture (`src/collection/packet_sniffer.py`)
* **Input:** Live interface (`eno1` or `lo`) with expanded `DEFAULT_BPF`:
  ```text
  arp or port 53 or tcp port 1883 or udp port 5683 or tcp port 8000 or tcp port 8081 or tcp port 8090 or tcp port 9092
  ```
* **Output:** Raw `.pcap` capture file (`-nn -s 0`).

### 4.2 PCAP Dissection & Unified Event Schema (`pcap_parser.py` + `time_aligner.py`)
* **Inputs:** Raw `.pcap` file + raw `.jsonl` telemetry stream (`pH`, `TDS`, etc.).
* **`tshark` Extracted Fields:** `frame.number`, `frame.time_epoch`, `eth.src`, `ip.src`, `ip.dst`, `tcp.srcport`, `tcp.dstport`, `udp.srcport`, `udp.dstport`, `_ws.col.Protocol`, `frame.len`, `arp.opcode`, `arp.src.hw_mac`, `arp.src.proto_ipv4`, `arp.dst.proto_ipv4`, `dns.flags.response`, `dns.id`, `dns.qry.name`, `dns.a`, `_ws.col.Info`.
* **Normalized Protocols:** `ARP`, `DNS`, `MQTT` (`1883`), `HTTP` (`8000`/`8081`/`8090`), `CoAP` (`5683`), `TCP`, `UDP`.
* **Intermediate Outputs:**
  1. `unified_events_<run_id>.jsonl` — Chronologically sorted `UnifiedEvent` records (preserving ARP/DNS metadata JSON in `raw_reference`).
  2. `aligned_windows_<run_id>.csv` — `1.0 s` windows containing packet counts, byte totals, protocol counts (`mqtt_packets`, `http_packets`, `coap_packets`, `arp_packets`, `dns_packets`), `mac_ip_mismatch_count`, `dns_anomaly_count`, `telemetry_count`, `mean_sensor_value`, and `quality_flag` (`VALID`, `NETWORK_ONLY`, `TELEMETRY_ONLY`).

### 4.3 Calculated Feature Vector (19 ML Features + 3 Metadata/Label Columns = 22 Columns)
Output file: `feature_matrix_<run_id>.csv`.

| Group | Feature Name | Formula / Calculation |
|---|---|---|
| **Metadata** | `window_id`, `window_start_utc` | `WIN_<run_id>_<idx>`, window start epoch (s) |
| **1. Flow Dynamics** | `pkt_rate` | `packet_count / duration` (pkts/s) |
| | `byte_rate` | `total_bytes / duration` (bytes/s) |
| | `avg_pkt_size` | `total_bytes / packet_count` (bytes) |
| | `iat_mean_ms` | Mean inter-arrival time of window packets (ms) |
| | `iat_std_ms` | Std. dev. of inter-arrival time in window (ms) |
| **2. Protocol Mix** | `pct_mqtt` | `mqtt_packets / max(1, mqtt + http + coap)` |
| | `pct_http` | `http_packets / max(1, mqtt + http + coap)` |
| | `pct_coap` | `coap_packets / max(1, mqtt + http + coap)` |
| **3. Physical Process** | `val_ph` | Window mean of `ph_sensor*` readings (or carry-forward / `7.35`) |
| | `val_tds` | Window mean of `tds_sensor*` readings (or carry-forward / `420.0`) |
| | `ph_delta` | `curr_ph - prev_ph` |
| | `tds_delta` | `curr_tds - prev_tds` |
| | `is_out_of_bounds` | `1` if `val_ph` not in `[6.5, 8.5]` or `val_tds` not in `[100, 1200]`, else `0` |
| | `process_deviation_score` | `max(0, 6.5-pH, pH-8.5)/2.0 + max(0, 100-TDS, TDS-1200)/1100.0` |
| **4. Cross-Source Timing** | `cross_delay_ms` | `|mean(pkt_times) - mean(telem_times)| * 1000.0` |
| **5. Data Quality** | `missing_sensor_flag` | `1` if `telemetry_count == 0`, else `0` |
| **6. L2 ARP & DNS Integrity** | `arp_pkt_rate` | `arp_packets / duration` (ARP pkts/s; spikes during ARP spoofing) |
| | `mac_ip_mismatch_count` | Count of new conflicting `arp.src.hw_mac` claims for an IP already bound to another MAC in `ip_mac_history` |
| | `dns_anomaly_rate` | `dns_anomaly_count / duration`, where a DNS response is anomalous if `(dns.id, dns.qry.name)` had no prior query (unsolicited) or `dns.a` conflicts with prior answers |
| **Target** | `label` | Session label (`0` = Normal, attack class ID otherwise) |


## 5. Live Objective 1 (Kafka) & Objective 2 (QoS Tailer) Input Integration
* **Objective 1 Input (`127.0.0.1:9092`, topic `city.telemetry.semantic`):** `src/live_detector_daemon.py` consumes normalized semantic observations (`station_id`, `domain`, `field_name`, `value`, `timestamp`, `protocol`).
* **Objective 2 Input (`src/collection/obj2_qos_reader.py` -> `Obj2QoSReader`):** Incrementally tails `/home/cse-dept/objective2_qos_phase1/logs/delivery_events/delivery_events.jsonl` and `/home/cse-dept/objective2_qos_phase1/logs/delivery_state_updates.jsonl` (tracking inode + byte offsets) to extract real `pct_mqtt`/`pct_http`/`pct_coap`, `mean_latency_ms`, `std_latency_ms`, `avg_payload_bytes`, `failure_count`, and `eno1` interface `pkt_rate`/`byte_rate` deltas.
* **Strict Freshness Gate:** Both Objective 1 and Objective 2 streams enforce a 5-minute freshness window (`FRESHNESS_SECONDS = 300`); stale/idle streams emit `ABSTAIN_STALE_OBJ1_OBJ2` (`ABSTAIN`) until live data resumes.

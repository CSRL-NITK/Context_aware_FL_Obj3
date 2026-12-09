# Objective 3: Complete Top-to-Bottom Architecture & Implementation Guide

**Version:** Final Aligned Production Build (`2026-12-08`)  
**Target Environment:** CSRL Smart Water & IIoT Lab Network (`192.168.0.0/24`)  
**Main Server / Centralized Controller:** `cse-dept-HP` (`192.168.0.21`, Ubuntu `24.04.5 LTS`, Intel i7-12700 20 CPUs, 31 GiB RAM)  
**Physical Edge Gateway (`vGW-1` / FL Client):** `hydro-vision-01` (`192.168.0.30`, Raspberry Pi `aarch64`, 7.9 GiB RAM)  
**Network Infrastructure:** TP-Link Omada Controller `Omada Controller_32FE9A` `v5.15.20.19` (`192.168.0.25:8043`), `ER8411 v1.0` Gateway (`192.168.0.10`), 2× `SG3210XHP-M2 v3.0` Managed Switches (`192.168.0.11`, `192.168.0.15`), 6× `EAP225-Outdoor v3.0` APs (`192.168.0.12, .18, .19, .20` connected; `.41, .42` disconnected).

---

## 1. Executive Overview: What Objective 3 Solves and How It Works

Modern Internet of Things (IoT) and Industrial IoT (IIoT) testbeds—such as automated hydroponics, water distribution networks, and air-quality stations—do not use a single communication protocol. Microcontrollers (`Arduino Nano 33 IoT`, `ESP32-S3`, `Raspberry Pi`) communicate over heterogeneous protocols including **MQTT** (`1883`), **CoAP** (`5683`), **HTTP/REST** (`8000`/`8081`), **oneM2M** (`8081`), **OPC-UA** (`8090`), **AMQP**, and **ThingsBoard** (`8080`), while sharing a flat Layer-2 LAN (`192.168.0.0/24`).

Traditional Intrusion Detection Systems (IDS) fail in this environment for three fundamental reasons:
1. **Protocol Isolation:** Inspecting only TCP/HTTP packets misses attacks that cross protocol boundaries (e.g., an attacker compromising an MQTT sensor to inject fake pH readings that propagate through OPC-UA/oneM2M into a Digital Twin).
2. **Lack of Physical Context (Self-Inflicted DoS):** When a physical pH probe breaks and outputs `0.0`, a purely statistical IDS treats the out-of-range number as an attack and blocks the sensor on the network—turning a hardware maintenance issue into a network outage.
3. **Blind Spots in Flow-Only ML:** Standard 16-feature network flow vectors cannot see Layer-2 ARP spoofing, DNS spoofing, or mutated application payloads.

**Objective 3** solves all three problems using a **six-layer, cross-protocol, cyber-physical security architecture** paired with **privacy-preserving Federated Learning (`FedAvg` and `FedProx + Top-k`)**:
* **Inputs:** Consumes **Objective 1** semantic telemetry (`Apache Kafka 127.0.0.1:9092`, topic `city.telemetry.semantic`), **Objective 2** QoS and delivery-state telemetry (`~/objective2_qos_phase1/logs/`), and **Layer 1** passive network/L2 acquisition (`tcpdump`, `tshark`, `/proc/net/arp`).
* **Processing:** Routes telemetry through **Virtual Gateways (`vGW-1..3`)** and **three parallel Detection Agents** (Physics, Protocol/L2/Multi-Hash, and 2-Stage Hybrid ML), correlates multi-stage **Incident Chains**, maintains per-device **Dynamic Trust Scores**, validates **`L0`/`L1`/`L2` Autonomy Policies** (with explicit human analyst approval required for `L2` drops), and enforces **SDN OpenFlow** rules via Open vSwitch (`OVS 3.3.9`) / ONOS (`2.7.0`) and a safe `DRY_RUN_SAFE` **Omada PEP Adapter**.

---

## 2. Physical Hardware & Network Mapping (`Stage 0`)

Before any software runs, every component of the architecture is mapped deterministically to real lab hardware (`Stage0_Baseline_Design.md`):

| Hardware / Host | IP Address & Port | Switch / Port | Role in Objective 3 |
|---|---|---|---|
| **Main Compute, SDN & FL Server (`cse-dept-HP`)** | `192.168.0.21` | Switch 1 (`192.168.0.11`) Port 8 | Runs Layers 1–6, `live_detector_daemon.py`, `dashboard_server.py` (`:8500`), `dt_grafana` (`:3005`), PostgreSQL (`:5432`), Kafka (`:9092`), ONOS (`:8181`), OVS `3.3.9`, FL Server (`:8765`/`:8766`), and virtual FL clients `vGW-2`, `vGW-3`. |
| **Physical Edge Gateway (`hydro-vision-01`)** | `192.168.0.30` | Switch 1 (`192.168.0.11`) Port 1 | Raspberry Pi (`aarch64`, Debian, `7.9 GiB` RAM, `PyTorch 2.15.0+cu132`). Runs physical FL Client `vGW-1` (`fl_http_client.py`), communicating with `192.168.0.21` across Switch `.11` (`0.488 ms` avg RTT, `0%` packet loss). |
| **Managed L2 Tap Switch (`SG3210XHP-M2 v3.0`)** | `192.168.0.11` | Core Switch 1 | Interconnects `.21` and `.30`; supports 1:N Port Mirroring (SPAN) on free ports (`2, 4, 5, 6, 9, 10`) for passive Layer 1 capture without touching production traffic. |
| **Omada Controller (`DESKTOP-14KAR06`)** | `192.168.0.25:8043` | Switch 2 (`192.168.0.15`) Port 7 | `Omada Controller_32FE9A` (`v5.15.20.19`). Manages `ER8411` (`.10`), switches (`.11`, `.15`), and APs. Queried read-only; targeted by `OmadaPEPAdapter` strictly in `DRY_RUN_SAFE` mode during development. |
| **Omada Gateway (`ER8411 v1.0`)** | `192.168.0.10` | WAN4 `10.100.13.210` | Closed TP-Link hardware router for `192.168.0.0/24` (does not run Python/FL). |
| **Field IoT / Sensor Nodes** | `192.168.0.16–.53` | Via `EAP225-Outdoor` APs | `arduino-*`, `esp32s3-*`, `wiz_755430`. Monitored passively via Objective 1, Objective 2, and Layer 1 (no ML/FL code runs on microcontrollers). |

### Strict Safety Boundaries
1. **Zero Production Disruption:** Attacks and live OpenFlow `actions=drop` rules are never launched against live `192.168.0.0/24` lab devices.
2. **Omada Guard:** `OmadaPEPAdapter` defaults to `omada_dry_run=True` (`DRY_RUN_SAFE`).
3. **Isolated Testbed Enforcement:** Live OpenFlow enforcement tests run exclusively on an isolated zero-uplink OVS bridge (`br-obj3-test`) or loopback (`lo` / `127.0.0.1`).

---

## 3. End-to-End Architecture Flow (Top-to-Bottom by Layer)

### 3.1 Upstream Inputs: Objective 1 + Objective 2

Objective 3 does **not** query ThingsBoard or Digital Twin databases directly for live detection. Instead, it strictly consumes the two upstream research objectives running on `192.168.0.21`:

1. **Objective 1 — Semantic Interoperability Layer (`Apache Kafka 127.0.0.1:9092`, topic `city.telemetry.semantic`):**
   * *Source Process:* `~/semantic-interoperability-kg/pipeline/kafka_streaming_worker.py`.
   * *What It Supplies:* Standardized JSON observations containing `observation_id`, `source_id`, `station_id` (e.g., `air_quality_iaq5`, `hydroponics`), `domain`, `field_name`, `concept_uri` (SAREF/SOSA ontology URI), `unit`, `value`, `timestamp`, and `protocol`.
   * *How Objective 3 Consumes It:* `src/live_detector_daemon.py` uses `kafka-python-ng 2.2.3` (`consumer.poll(timeout_ms=1000, max_records=2000)` across all partitions) to dynamically discover every active `station_id` and track its live values and broker append timestamp (`msg.timestamp / 1000.0`).

2. **Objective 2 — Cross-Protocol QoS & Delivery-State Layer (`~/objective2_qos_phase1/logs/`):**
   * *Files Tailed:*
     1. `/home/cse-dept/objective2_qos_phase1/logs/delivery_events/delivery_events.jsonl`
     2. `/home/cse-dept/objective2_qos_phase1/logs/delivery_state_updates.jsonl`
   * *How Objective 3 Consumes It:* `src/collection/obj2_qos_reader.py` (`Obj2QoSReader`) tails both JSONL logs incrementally by tracking file inode and byte offset (handling log rotation cleanly). It extracts real transport protocol counts (`MQTT`, `HTTP`, `COAP`, `AMQP`, `OPCUA`), delivery `latency_ms`, `payload_size_bytes`, `failure_rate` / `consecutive_failures`, and `eno1` interface counter deltas (`rx_packets_total`, `rx_bytes_total`).

3. **Freshness & Dynamic Lifecycle Rule (`FRESHNESS_SECONDS = 300`):**
   * Both Objective 1 and Objective 2 streams are checked against a 5-minute freshness threshold. Whenever a new `station_id` sends fresh data, `live_detector_daemon.py` automatically registers it in `data/audit/semantic_stations.json` and spawns a 3D card on the Layer 6 Dashboard. When a station goes silent for `> 300 s`, it is automatically pruned so offline testbeds never clutter the live view.

---

### 3.2 Layer 1: Passive Capture, Time Alignment & 19-Feature Extraction

* **Location:** `192.168.0.21` (`/home/cse-dept/objective3_security/src/collection/`, `src/preprocessing/`, `src/features/`).
* **Technologies:** `tcpdump`, `tshark`, `scapy 2.5.0`, `pandas 3.0.6`, `numpy 1.26.4`, `/proc/net/arp`.

#### Step 1A — Passive Packet Capture (`src/collection/packet_sniffer.py`)
`PacketSniffer` wraps `tcpdump -nn -s 0` with an expanded Berkeley Packet Filter (`DEFAULT_BPF`):
```text
arp or port 53 or tcp port 1883 or udp port 5683 or tcp port 8000 or tcp port 8081 or tcp port 8090 or tcp port 9092
```
This captures L2 ARP, DNS (`53`), MQTT (`1883`), CoAP (`5683`), HTTP/OM2M (`8000`/`8081`), OPC-UA (`8090`), and Kafka (`9092`) traffic without injecting any packets.

#### Step 1B — PCAP Dissection & Unified Event Schema (`pcap_parser.py` + `event_schema.py` + `time_aligner.py`)
* `PcapParser` invokes `tshark -T fields` to extract `frame.number`, `frame.time_epoch`, `eth.src`, `ip.src`, `ip.dst`, `tcp/udp` ports, `_ws.col.Protocol`, `frame.len`, ARP fields (`arp.opcode`, `arp.src.hw_mac`, `arp.src.proto_ipv4`, `arp.dst.proto_ipv4`), and DNS fields (`dns.flags.response`, `dns.id`, `dns.qry.name`, `dns.a`).
* `TimeAligner` converts both PCAP packets and JSONL telemetry into the canonical `UnifiedEvent` dataclass (`event_id`, `run_id`, `timestamp_utc`, `device_id`, `protocol`, `source_endpoint`, `dest_endpoint`, `event_type`, `resource_id`, `payload_or_value`, `unit`, `process_state`, `quality_flag`, `raw_reference`) and groups them into discrete **`1.0 s` synchronized temporal windows** (`aligned_windows_<run_id>.csv`).
* During windowing, `TimeAligner` maintains session-wide `ip_mac_history` and `seen_dns_queries` / `dns_answers_history` to count:
  * **`mac_ip_mismatch_count`:** Number of new conflicting `arp.src.hw_mac` claims for an IP already bound to another MAC.
  * **`dns_anomaly_count`:** Number of DNS responses whose `(dns.id, dns.qry.name)` had no prior query (unsolicited DNS spoofing) or whose `dns.a` conflicts with prior resolved IPs.

#### Step 1C — Feature Engineering (`src/features/feature_extractor.py`)
Produces a **22-column** feature matrix (`window_id`, `window_start_utc`, **19 ML/rule features**, `label`):

| Group | Features | Calculation / Formula |
|---|---|---|
| **1. Flow Dynamics (5)** | `pkt_rate`, `byte_rate`, `avg_pkt_size`, `iat_mean_ms`, `iat_std_ms` | Window packet/byte rates (`count / duration`), mean packet size, mean & std. dev. of packet inter-arrival times (ms). |
| **2. Protocol Mix (3)** | `pct_mqtt`, `pct_http`, `pct_coap` | Fraction of protocol packets in the window (`sum = 1.0`). |
| **3. Physical Process (6)** | `val_ph`, `val_tds`, `ph_delta`, `tds_delta`, `is_out_of_bounds`, `process_deviation_score` | Mean `pH` & `TDS`, 1-second rate of change (`curr - prev`), binary bound flag (`pH not in [6.5, 8.5]` or `TDS not in [100, 1200]`), and normalized overshoot `max(0, 6.5-pH, pH-8.5)/2.0 + max(0, 100-TDS, TDS-1200)/1100.0`. |
| **4. Cross-Source Timing (1)** | `cross_delay_ms` | `|mean(pkt_times) - mean(telem_times)| * 1000.0` (or Objective 2 `mean_latency_ms`). |
| **5. Data Quality (1)** | `missing_sensor_flag` | `1` if `telemetry_count == 0`, else `0`. |
| **6. L2 ARP & DNS Integrity (3)** | `arp_pkt_rate`, `mac_ip_mismatch_count`, `dns_anomaly_rate` | `arp_packets / duration`, IP-MAC conflict count, `dns_anomaly_count / duration`. |

---

### 3.3 Layer 2: Virtual Gateways (`vGW`) & 3 Parallel Detection Agents

* **Location:** `192.168.0.21` (`/home/cse-dept/objective3_security/src/detectors/`).
* **Unified Orchestrator:** `Layer2Pipeline` (`src/detectors/layer2_pipeline.py`).

#### Virtual Gateway Router (`vgw_router.py`)
Assigns every incoming event to its logical zone:
* **`vGW-1` (Field Wi-Fi / Air / Water Sensors):** `192.168.0.16, .23, .47, .48, .49, .50, .51, .53`, `CoAP`, `air_quality` domains.
* **`vGW-2` (Edge Compute / Hydroponics / OPC-UA):** `192.168.0.30` (`hydro-vision-01`), `opcua_bridge`, `om2m`, `hydroponics` domain.
* **`vGW-3` (Core Brokers & Infrastructure):** `192.168.0.21`, `.10`, `.11`, `.25`.

#### Agent 1 — Engine A: Cyber-Physical Process & Fault Disambiguation (`process_rules.py`)
Evaluates `val_ph`, `ph_delta`, `val_tds`, `missing_sensor_flag`, `pkt_rate`, and a 5-window `ph_history` rolling standard deviation:
1. **Hardware Fault Detection (`SENSOR_FAULT_SUSPECTED` $\rightarrow$ `MAINTENANCE_ALERT`, NO SDN drop):**
   * `SENSOR_RAIL_FAULT`: `val_ph <= 0.1` or `val_ph >= 13.9` or `val_tds <= 1.0`
   * `SENSOR_STUCK_AT`: `rolling_std < 1e-4` while `val_ph` is outside `[6.5, 8.5]`
   * `SENSOR_MISSING_TELEMETRY`: `missing_sensor_flag == 1` and `pkt_rate < 150.0`
2. **Cyber-Physical Attack Detection (`CRITICAL_FDI` $\rightarrow$ `SDN_DROP`):**
   * `CRITICAL_FDI`: `val_ph < 6.5` or `val_ph > 8.5`
   * `RATE_OF_CHANGE_VIOLATION`: `|ph_delta| > 1.5`
   * `TDS_CONTAMINATION`: `val_tds < 100.0` or `val_tds > 1200.0`

#### Agent 2 — Engine B: Protocol/L2 Rules + Confidence-Aware Multi-Hash (`protocol_rules.py` + `multihash_similarity.py`)
* **Deterministic Network & L2/DNS Rules:**
  * `L2_MAC_IP_MISMATCH`: `mac_ip_mismatch_count >= 1` (severity `0.95`)
  * `L2_ARP_FLOOD`: `arp_pkt_rate >= 10.0` (severity `0.85`)
  * `DNS_UNSOLICITED_OR_CONFLICT`: `dns_anomaly_rate > 0.0` (severity `0.90`)
  * `VOLUMETRIC_DOS_BURST`: `pkt_rate >= 1000.0` or `byte_rate >= 250000.0` (severity `0.90`)
  * `MICROBURST_LOW_IAT`: `pkt_rate > 200.0` and `0.0 < iat_mean_ms < 2.0` (severity `0.75`)
* **Confidence-Aware Multi-Hash Similarity (`ConfidenceAwareMultiHash`):**
  Computes three fuzzy-hash digests over application payloads with empirical minimum-length validity gates:
  * **CTPH (6-byte context-shingled BLAKE2b):** valid for `payload_bytes >= 16` (weight `0.30`).
  * **Nilsimsa-style 64-bucket trigram digest:** valid for `payload_bytes >= 24` (weight `0.35`).
  * **TLSH-style 32-bucket quartile digest:** valid for `payload_bytes >= 50` (weight `0.35`).
  * For tiny payloads (`< 16` bytes, e.g., `"7.32"`), `valid_hashes = 0`, `hash_confidence = 0.0`, and it outputs `NONE_ABSTAIN_SHORT_PAYLOAD`. Otherwise weights are normalized over valid hashes ($\sum_h w_h = 1.0$) and fused as $S(i,j) = \sum_h w_h \cdot s_h(i,j)$; if `fused_similarity >= 0.55`, it flags `PAYLOAD_SIGNATURE_MATCH` against known `MALFORMED_INJECTION` / `MALWARE_BACKDOOR_SHELL` signatures.

#### Agent 3 — Engine C: 2-Stage Hierarchical Hybrid ML (`ml_anomaly.py`)
Slices the 16 standardized ML features (`scaler.joblib`) and runs:
1. **Stage 1 (Zero-Day Gatekeeper):** `IsolationForest` (`isolation_forest.joblib`, trained strictly on `NORMAL` windows; returns `1` inlier or `-1` outlier).
2. **Stage 2 (9-Class Attribution):** `HistGradientBoostingClassifier` (live default, `0.0043 ms/row`) or `RandomForestClassifier` (`0.0149 ms/row`).
3. **Zero-Day Escalation Gate:** If Stage 1 flags `-1` and Stage 2 max probability `< 0.80` (or predicts `NORMAL` with `< 0.90`), Engine C outputs `UNKNOWN_ZERO_DAY`.

---

### 3.4 Layers 3 & 4: Controller Intelligence (Fusion, Incident Chains, Trust & Policy PDP)

* **Location:** `192.168.0.21` (`/home/cse-dept/objective3_security/src/controller/`).

#### Layer 3 — Context-Aware Alert Fusion & Incident Chain Correlation (`fusion.py` -> `AlertFusionEngine`)
1. **Fault Safety Override:** If Engine A reports `is_fault=True` (`SENSOR_FAULT_SUSPECTED`) while Engine B is normal and Engine C is in `{"NORMAL", "SENSOR_FAULT", "FDI"}`, Layer 3 overrides to `fused_verdict = "MAINTENANCE_FAULT"` with `fused_risk = 0.10`.
2. **Weighted Risk Fusion:**
   * `score_a = 1.0` if `CRITICAL_FDI`, else `0.0`; `score_b = engine_b.severity`; `score_c = 0.45 * conf` if Engine C is the sole alerting agent with `conf < 0.80` (suppressing isolated low-confidence ML blips!), else `conf`.
   * `fused_risk = min(1.0, max(score_a, score_b, 0.80 * score_c) + 0.15 * max(0, agreeing_agents - 1) + mh_bonus)`, where `mh_bonus = 0.10` on a Multi-Hash match.
3. **Incident Chain Correlation (`_update_chain`):** Links consecutive threat stages from the same `(source_id, vgw_id)` within a 10-event sliding window under a persistent `incident_chain_id` (e.g., `CHAIN-vGW-1-0001`: `['L2_DNS_MITM', 'MALWARE_BACKDOOR_SHELL']`), adding a `+0.08` escalation bonus when `chain_length >= 2`.

#### Layer 4a — Dynamic Trust Manager (`trust_manager.py` -> `TrustManager`)
Tracks `trust_score` $\in [0.0, 1.0]$ per `source_id` (initialized at `1.0`):
* `MAINTENANCE_FAULT`: `delta = 0.0` (hardware faults never penalize trust).
* `fused_risk >= 0.75`: `trust = trust - 0.35 * fused_risk`.
* `0.45 <= fused_risk < 0.75`: `trust = trust - 0.15 * fused_risk`.
* `fused_risk < 0.35`: `trust = trust + 0.04` (gradual recovery).

#### Layer 4b — Policy Decision Point (`decision_engine.py` -> `DecisionEngine`)
Validates policy and assigns explicit **`L0` / `L1` / `L2` Autonomy Levels** and `recommended_action` for Layer 5:

| Condition | `decision_action` | `autonomy_level` | `policy_check` | `recommended_action` |
|---|---|---|---|---|
| `MAINTENANCE_FAULT` | `MAINTENANCE_ALERT` | **`L1`** | `PASSED_FAULT_NO_DROP` | `MAINTENANCE_TICKET` |
| `trust < 0.30` or (`risk >= 0.90` & `agreeing >= 2`) | `BLOCK` | **`L2`** | `PASSED_L2_APPROVAL_GATE` | `SDN_DROP_BLOCK` |
| `0.30 <= trust < 0.55` | `ISOLATE` | **`L2`** | `PASSED_L2_APPROVAL_GATE` | `SDN_QUARANTINE_ISOLATE` |
| `0.55 <= trust < 0.80` | `THROTTLE` | **`L1`** | `PASSED_L1_AUTO_ENFORCE` | `SDN_RATE_LIMIT` |
| `risk >= 0.30` | `LOG` | **`L0`** | `PASSED_L0_OBSERVE` | `LOG_ONLY` |
| Otherwise | `ALLOW` | **`L0`** | `PASSED_L0_ALLOW` | `ALLOW_TRAFFIC` |

---

### 3.5 Layer 5: Policy Enforcement Point (`PEP`) & Human-Approval Gate

* **Location:** `192.168.0.21` (`/home/cse-dept/objective3_security/src/actuators/`).
* **Modules:** `sdn_controller.py` (`SDNController`), `omada_pep.py` (`OmadaPEPAdapter`), `pep_enforcer.py` (`PEPEnforcer`).

1. **`L2` Human-Intervention Gate:** In `PEPEnforcer.enforce_decision(..., human_approved=False)`, any **`L2`** (`BLOCK` or `ISOLATE`) decision **cannot** automatically drop traffic. Without `human_approved=True`, it returns `status = "AWAITING_L2_APPROVAL"` (`executed = False`) while staging the proposed OpenFlow command.
2. **OVS / OpenFlow Plane (`SDNController`):** Once approved (or for `L1` `THROTTLE`), when `ovs_dry_run=False` and the isolated bridge (`br-obj3-test`) exists (and target is not `127.0.0.1`), `ovs-ofctl add-flow` injects OpenFlow rules (`priority=200,dl_type=0x0800,nw_proto=6,tp_dst=1883,nw_src=<IP>,actions=drop`) in `~37.1 ms`.
3. **Omada Hardware Plane (`OmadaPEPAdapter`):** Validates reachability to `https://192.168.0.25:8043/api/info` and formats Omada v2 API payloads (`cmd/clients/block`, `ratelimit`) locked in `DRY_RUN_SAFE` mode.

---

### 3.6 Layer 6 & Right Column: Audit Store, Dashboard, Grafana & Federated Learning

#### Audit Store (`src/audit/audit_store.py`)
Persists every event to SQLite (`data/audit/objective3_audit.db`), JSONL (`data/audit/security_events.jsonl`), and PostgreSQL (`Digital_twin_dev_11`: `obj3_security_events`, `obj3_fl_rounds`) across three tables:
* `security_events`: indexed Layer 1–5 summary + `autonomy_level`, `policy_check`, `recommended_action`, and full JSON blobs (`layer1_json`, `layer2_json`, `layer3_4_json`, `layer5_json`).
* `fl_rounds`: `round_num`, `algorithm`, `mu`, `topk_ratio`, `bytes_dense`, `bytes_sparse`, `compression_ratio`, `global_accuracy`, `global_macro_f1`.
* `analyst_feedback`: `window_id`, `system_verdict`, `analyst_label` (`APPROVE_L2_ACTION`, `CONFIRM_ATTACK`, `CONFIRM_FAULT`, `FALSE_POSITIVE`, `ABSTAIN_REVIEW`), `note`.

#### Layer 6 Operations Dashboard (`192.168.0.21:8500`) & Grafana (`192.168.0.21:3005`)
`src/audit/dashboard_server.py` serves a clean three-section web UI:
1. **Applications Health (Hero Section):** Hover-reactive 3D status models dynamically created/removed from Objective 1 (`city.telemetry.semantic`) + Objective 2, displaying strictly `NORMAL`, `FAULT`, `ATTACK`, or `ABSTAIN`.
2. **Expanded Grafana Panel (`62vh` full-width `?kiosk`):** Displays Stat Panels, Risk/Trust Time Series, FL Rounds Table, and **Panel 7** (`Layer 4 Policy Checks, L0/L1/L2 Autonomy & Layer 5 PEP Actions`).
3. **Analyst Feedback Panel:** Submits analyst labels (`POST /api/feedback`); selecting `APPROVE_L2_ACTION` updates `pep_status` to `L2_APPROVED_BY_ANALYST` in SQLite and PostgreSQL.

#### Federated Learning Plane (`src/federated/fl_http_server.py` & `fl_http_client.py`)
Runs real multi-host `FedAvg` and `FedProx + Top-k` across Switch `192.168.0.11` using `WaterAnomalyMLP` (`16 -> 32 -> 16 -> 9`):
* **FL Server:** `192.168.0.21:8765` / `:8766` (`FLCoordinator`), holding the global model and evaluating on the `9,620`-sample held-out test split.
* **FL Clients (3× `9,619` non-overlapping local samples):** Physical Edge Pi **`vGW-1@hydro-vision-01` (`192.168.0.30`)** + Virtual Gateways **`vGW-2`, `vGW-3` (`192.168.0.21`)**.
* **`FedProx` ($\mu=0.05$) + `Top-k` (`25%`) Sparsification:** Clients add proximal loss $\frac{\mu}{2}\sum\|w - w^{(t)}\|_2^2$ to prevent non-IID drift and transmit only the top `25%` largest weight deltas `(idx, val)`, reducing wire bytes from `14,700` to `7,368 B/round` (`2.0x` compression, `75%` fewer parameters).

---

## 4. Datasets, Verified Metrics & Automated Test Summary

### Unified Dataset (`master_dataset_v5.csv`: `38,477` rows × `19` cols, `9` classes)
Built from **Isolated Loopback Water Testbed** (`lo`), **MQTTset** (`mqttset.zip`), **Edge-IIoTset** (`Edge-IIoTset.zip`), **BATADAL**, **CIC-IoT2023 MITM** (`MITM-ArpSpoofing.pcap`), and **Sensor Fault Disambiguation** (`580` windows).

| Model | Accuracy | Macro-F1 | ROC-AUC | FPR / FNR | Notes |
|---|---|---|---|---|---|
| **Random Forest** | `0.9731` | `0.9661` | `0.9982` | `0.0214 / 0.0024` | `0.0149 ms/row`; `1.00` F1 on `SENSOR_FAULT` |
| **HistGradientBoosting** *(live)* | `0.9715` | `0.9644` | `0.9989` | `0.0229 / 0.0044` | `0.0043 ms/row`; `1.00` F1 on `SENSOR_FAULT` |
| **`FedAvg` (3 rounds)** | `0.9170` | `0.9099` | — | — | `14,700 B/round` across `.30` + `.21` |
| **`FedProx` ($\mu=0.05$) + `Top-k` (`25%`)** | `0.7880` | `0.7145` | — | — | `7,368 B/round` (`2.0x` compression) |

### End-to-End Automated Verification
`python3 -m unittest discover tests/` on `192.168.0.21` passes **`16/16` tests (`5.962 s`)**, covering Layer 1 ARP/DNS extraction, Objective 2 QoS tailing, Layer 2 Agents + Multi-Hash, Layers 3–4 Fusion/Incident Chains/Trust/`L0–L2` Policy Checks, Layer 5 `AWAITING_L2_APPROVAL` Gate + OVS/Omada PEP, and Layer 6 AuditStore end-to-end logging.

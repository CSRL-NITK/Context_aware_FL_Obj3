# Layer 2 — Virtual Gateways & 3 Detection Agents (Design)

## 1. Overview & Role in Architecture
Layer 2 (`Architecture_BW.png`: **Edge / Virtual Gateways & 3 Detection Agents**) consumes the synchronized `1.0 s` 19-feature windows produced by Layer 1, routes each event to its assigned **Virtual Gateway (`vGW-1`, `vGW-2`, `vGW-3`)**, and runs three independent detection agents in parallel:
1. **Engine A (`ProcessRuleEngine`):** Cyber-physical water-chemistry & fault disambiguation agent.
2. **Engine B (`ProtocolRuleEngine`):** Deterministic protocol, flow-rate, and L2 ARP/DNS rule agent.
3. **Engine C (`ml_anomaly` / `Layer2Pipeline`):** 2-Stage Hierarchical Hybrid ML detector (`IsolationForest` zero-day gatekeeper + `HistGradientBoosting` / `RandomForest` 9-class classifier).

## 2. Where It Runs & Hardware Mapping
* **Host:** `192.168.0.21` (`cse-dept-HP`, Ubuntu `24.04.5 LTS`)
* **Code Location (`/home/cse-dept/objective3_security/src/detectors/`):**
  * `vgw_router.py` (`VirtualGatewayRouter`)
  * `process_rules.py` (`ProcessRuleEngine` — Engine A v2)
  * `protocol_rules.py` (`ProtocolRuleEngine` — Engine B)
  * `ml_anomaly.py` (`CLASS_NAMES`, `predict_hybrid` — Engine C v2)
  * `layer2_pipeline.py` (`Layer2Pipeline` — unified Layer 2 runner)
* **Saved Model Artifacts (`/home/cse-dept/objective3_security/data/models/`):**
  * `scaler.joblib`, `isolation_forest.joblib`, `hist_gradient_boosting.joblib`, `random_forest.joblib`

## 3. Virtual Gateway (`vGW`) Zone Mapping (`vgw_router.py`)
| Virtual Gateway | Assigned CSRL Devices / IPs / Protocols | Paired FL Client (Option B) |
|---|---|---|
| **`vGW-1` (Field Wi-Fi Sensors)** | `192.168.0.16, .23, .47, .48, .49, .50, .51, .53` (Arduinos, ESP32-S3s, `wiz_755430`, `ph_sensor*`, `tds_sensor*`, `CoAP`) | Physical Edge Pi `192.168.0.30` (`hydro-vision-01`) |
| **`vGW-2` (Edge Compute / Bridges)** | `192.168.0.30` (`hydro-vision-01`), `opcua_bridge`, `om2m` | Virtual Gateway Client 2 on `192.168.0.21` |
| **`vGW-3` (Core Brokers & Infra)** | `192.168.0.21` (`cse-dept-HP` Kafka/MQTT/Ontop), `192.168.0.10`, `192.168.0.11`, `192.168.0.25` | Virtual Gateway Client 3 on `192.168.0.21` |

## 4. Agent Specifications, Inputs, Thresholds & Outputs

### 4.1 Engine A (`ProcessRuleEngine`)
* **Inputs:** `val_ph`, `ph_delta`, `val_tds`, `missing_sensor_flag`, `pkt_rate` (with 5-window `ph_history`).
* **Thresholds & Rules:**
  * **Hardware Faults (`SENSOR_FAULT_SUSPECTED` $\rightarrow$ `MAINTENANCE_ALERT`, NO SDN drop):**
    * `SENSOR_RAIL_FAULT`: `val_ph <= 0.1` or `val_ph >= 13.9` or `val_tds <= 1.0`
    * `SENSOR_STUCK_AT`: `rolling_std < 1e-4` while `val_ph` outside `[6.5, 8.5]`
    * `SENSOR_MISSING_TELEMETRY`: `missing_sensor_flag == 1` and `pkt_rate < 150.0`
  * **FDI Attacks (`CRITICAL_FDI` $\rightarrow$ `SDN_DROP`):**
    * `CRITICAL_FDI`: `val_ph < 6.5` or `val_ph > 8.5`
    * `RATE_OF_CHANGE_VIOLATION`: `|ph_delta| > 1.5`
    * `TDS_CONTAMINATION`: `val_tds < 100.0` or `val_tds > 1200.0`

### 4.2 Engine B (`ProtocolRuleEngine`)
* **Inputs:** `arp_pkt_rate`, `mac_ip_mismatch_count`, `dns_anomaly_rate`, `pkt_rate`, `byte_rate`, `iat_mean_ms`.
* **Thresholds & Rules:**
  * `L2_MAC_IP_MISMATCH`: `mac_ip_mismatch_count >= 1` (severity `0.95`)
  * `L2_ARP_FLOOD`: `arp_pkt_rate >= 10.0` (severity `0.85`)
  * `DNS_UNSOLICITED_OR_CONFLICT`: `dns_anomaly_rate > 0.0` (severity `0.90`)
  * `VOLUMETRIC_DOS_BURST`: `pkt_rate >= 1000.0` or `byte_rate >= 250000.0` (severity `0.90`)
  * `MICROBURST_LOW_IAT`: `pkt_rate > 200.0` and `0.0 < iat_mean_ms < 2.0` (severity `0.75`)
* **Outputs:** `state` (`NORMAL`, `L2_DNS_MITM_DETECTED`, `DOS_BURST_DETECTED`), `is_anomaly`, `severity`, `triggered_rules`.

### 4.3 Engine C (`ml_anomaly` via `Layer2Pipeline`)
* **Inputs:** 16 baseline numerical features sliced from Layer 1's 19-feature vector, standardized via `scaler.joblib`.
* **Stage 1 (Zero-Day Gatekeeper):** `IsolationForest` (`1` = inlier, `-1` = outlier).
* **Stage 2 (9-Class Classifier):** `HistGradientBoostingClassifier` (default, `0.0079 ms/row`) or `RandomForestClassifier` across classes `0..8` (`NORMAL`, `FDI`, `DOS_FLOOD`, `MALFORMED_INJECTION`, `BRUTEFORCE`, `RECON_SCAN`, `MITM`, `MALWARE_BACKDOOR`, `SENSOR_FAULT`).
* **Confidence Gate:** If `IsolationForest == -1` and `max_prob < 0.80` (or `pred_cls == 0` with `max_prob < 0.90`), outputs `UNKNOWN_ZERO_DAY`.

## 5. Unified Layer 2 Output Schema (Input to Layer 3)
```json
{
  "window_id": "WIN_...",
  "vgw_id": "vGW-1 | vGW-2 | vGW-3",
  "source_id": "192.168.0.x",
  "engine_a": {"state": "...", "recommended_action": "...", "is_fault": false, "triggered_rules": []},
  "engine_b": {"state": "...", "is_anomaly": false, "severity": 0.0, "triggered_rules": []},
  "engine_c": {"label": "...", "confidence": 0.99, "iso_outlier": false, "is_anomaly": false, "model": "..."}
}
```


## 6. Confidence-Aware Multi-Hash Similarity Engine (`src/detectors/multihash_similarity.py`)
* **Where Implemented:** **Layer 2** (`Layer2Pipeline` inside Engine B / Application Content plane).
* **Algorithms & Minimum-Length Validity Gates:**
  * **CTPH (ssdeep-style 6-byte context shingle digest):** valid for `payload_bytes >= 16` (weight `0.30`).
  * **Nilsimsa-style 64-bucket trigram digest:** valid for `payload_bytes >= 24` (weight `0.35`).
  * **TLSH-style 32-bucket quartile digest:** valid for `payload_bytes >= 50` (weight `0.35`).
* **Confidence-Aware Normalization:** If `valid_hashes == 0` (e.g., `"7.32"` = `4` bytes), outputs `hash_confidence = 0.0` and `NONE_ABSTAIN_SHORT_PAYLOAD` to prevent false positives. Otherwise normalizes weights over valid hashes ($\sum_h w_h = 1.0$) and flags `PAYLOAD_SIGNATURE_MATCH` when `fused_similarity >= 0.55`.

# Objective 3 — ML/FL Models, Datasets, Performance & Limitations Report

**Date:** 2026-12-08  
**Server:** `192.168.0.21` (`cse-dept-HP`, Python `3.12.3`, `scikit-learn 1.9.1`, `torch 2.15.0+cpu`) + `192.168.0.30` (`hydro-vision-01`, `torch 2.15.0+cu132`)  
**Master Dataset:** `/home/cse-dept/objective3_security/data/processed/master_dataset_v5.csv` (`38,477` rows × `19` columns)

---

## 1. Datasets Used & How Each Contributes to Objective 3

To cover cyber, physical, and cross-protocol IoT/IIoT threats across water and sensor testbeds, five complementary datasets plus a hardware-fault disambiguation set were unified into **`master_dataset_v5.csv`**:

| # | Dataset & Local / Server Files | What It Provides | How It Is Useful in Objective 3 |
|---|---|---|---|
| **1** | **Isolated Loopback Water Testbed** (`127.0.0.1:1883` / `lo`) | Synchronized `MQTT`/`HTTP`/`CoAP` packets + water `pH`/`TDS` telemetry (`Normal`: `301`, `FDI`: `181`, `DoS`: `181` windows) | Calibrates the baseline cyber-physical timing (`cross_delay_ms`), protocol mix, and normal water chemistry (`pH ≈ 7.35`). |
| **2** | **MQTTset** (`mqttset.zip`) | IoT MQTT protocol attacks & normal broker traffic | Teaches `DOS_FLOOD`, `MALFORMED_INJECTION`, and `BRUTEFORCE` behaviors on `1883` MQTT brokers. |
| **3** | **Edge-IIoTset** (`Edge-IIoTset.zip`) | Multi-protocol Industrial IoT attacks (`SQLi`, `XSS`, `Upload`, `Backdoor`, `Port Scan`, `MITM`, `Brute-force`) | Broadens generalization across non-MQTT IIoT protocols (`HTTP`, `TCP`, `UDP`) and provides `RECON_SCAN` & `MALWARE_BACKDOOR` classes. |
| **4** | **BATADAL** (`training_dataset_1.csv.zip`, `training_dataset_2.csv`, `test_dataset.csv`) | Cyber-physical water distribution SCADA hydraulic/sensor time series | Supplies realistic physical `FDI` (False Data Injection) vs `NORMAL` water-network process dynamics. |
| **5** | **CIC-IoT2023 MITM** (`MITM-ArpSpoofing.pcap`, `MITM-ArpSpoofing1.pcap`) | Real L2 ARP-spoofing PCAP traces | Supplies real `MITM` network timing/flow signatures for flat L2 IoT LANs. |
| **6** | **Sensor Fault Disambiguation Set** (`580` windows) | Rail faults (`pH <= 0.1` or `>= 13.9`), stuck-at out-of-bounds, and missing-telemetry faults | Prevents false SDN blocking of broken hardware by separating `SENSOR_FAULT` (`MAINTENANCE_ALERT`) from `FDI` (`SDN_DROP`). |

### Dataset Split & Class Distribution (`master_dataset_v5.csv`)
* **Total Windows:** `38,477` (`Train: 28,857` [75%], `Held-Out Test: 9,620` [25%], stratified split, `random_state=42`).
* **16 Model Features (`StandardScaler`):**
  * *Flow (5):* `pkt_rate`, `byte_rate`, `avg_pkt_size`, `iat_mean_ms`, `iat_std_ms`
  * *Protocol Mix (3):* `pct_mqtt`, `pct_http`, `pct_coap`
  * *Physical Process (6):* `val_ph`, `val_tds`, `ph_delta`, `tds_delta`, `is_out_of_bounds`, `process_deviation_score`
  * *Cross-Source & Quality (2):* `cross_delay_ms`, `missing_sensor_flag`
  *(Layer 1 also computes 3 additional L2/DNS integrity features — `arp_pkt_rate`, `mac_ip_mismatch_count`, `dns_anomaly_rate` — consumed directly by Layer 2 Engine B.)*

| Class ID & Name | Total Support | Held-Out Test Support |
|---|---|---|
| `0` `NORMAL` | `8,210` | `2,053` |
| `1` `FDI` | `1,080` | `270` |
| `2` `DOS_FLOOD` | `577` | `144` |
| `3` `MALFORMED_INJECTION` | `2,498` | `625` |
| `4` `BRUTEFORCE` | `2,845` | `711` |
| `5` `RECON_SCAN` | `10,971` | `2,743` |
| `6` `MITM` | `1,013` | `253` |
| `7` `MALWARE_BACKDOOR` | `10,703` | `2,676` |
| `8` `SENSOR_FAULT` | `580` | `145` |

---

## 2. Models Trained & Verified Performance (`N = 9,620` Held-Out Test Set)

### 2.1 Centralized Supervised + Zero-Day Hybrid Models (Layer 2 Engine C)
Engine C uses a **2-Stage Hierarchical Hybrid** design:
1. **Stage 1 (Zero-Day Gatekeeper):** `IsolationForest` (`isolation_forest.joblib`, trained strictly on `NORMAL` windows) flags out-of-distribution zero-day behavior (`-1`).
2. **Stage 2 (9-Class Attribution):** `RandomForestClassifier` (`random_forest.joblib`) and `HistGradientBoostingClassifier` (`hist_gradient_boosting.joblib`). If Stage 1 flags an outlier and Stage 2 confidence `< 0.80` (or `NORMAL` with `< 0.90`), it escalates to `UNKNOWN_ZERO_DAY`.

| Model | Accuracy | Macro-F1 | ROC-AUC (OvR) | PR-AUC (Macro) | Binary FPR | Binary FNR | Latency / Row |
|---|---|---|---|---|---|---|---|
| **Random Forest** | **`0.9731`** | **`0.9661`** | `0.9982` | **`0.9884`** | **`0.0214`** | **`0.0024`** | `0.0149 ms` |
| **HistGradientBoosting** *(live default)* | `0.9715` | `0.9644` | **`0.9989`** | `0.9867` | `0.0229` | `0.0044` | **`0.0043 ms`** |

#### Per-Class Precision / Recall / F1 (`N = 9,620`)
| Class | Support | Random Forest (Prec / Rec / F1) | HistGradientBoosting (Prec / Rec / F1) |
|---|---|---|---|
| `0 NORMAL` | `2,053` | `0.99 / 0.98 / 0.98` | `0.98 / 0.98 / 0.98` |
| `1 FDI` | `270` | `1.00 / 0.99 / 0.99` | `1.00 / 0.99 / 0.99` |
| `2 DOS_FLOOD` | `144` | `0.99 / 0.97 / 0.98` | `1.00 / 0.97 / 0.98` |
| `3 MALFORMED_INJECTION` | `625` | `0.84 / 0.94 / 0.89` | `0.87 / 0.90 / 0.88` |
| `4 BRUTEFORCE` | `711` | `0.98 / 0.99 / 0.99` | `0.99 / 0.98 / 0.99` |
| `5 RECON_SCAN` | `2,743` | `0.98 / 0.97 / 0.98` | `0.97 / 0.98 / 0.98` |
| `6 MITM` | `253` | `0.91 / 0.89 / 0.90` | `0.97 / 0.83 / 0.90` |
| `7 MALWARE_BACKDOOR` | `2,676` | `0.99 / 0.98 / 0.98` | `0.98 / 0.98 / 0.98` |
| `8 SENSOR_FAULT` | `145` | `1.00 / 1.00 / 1.00` | `1.00 / 1.00 / 1.00` |

### 2.2 Federated Learning Models (`WaterAnomalyMLP`: `16 -> 32 -> 16 -> 9`)
Trained live across **3 distributed gateways** (`vGW-1@hydro-vision-01` `192.168.0.30`, `vGW-2@cse-dept-HP`, `vGW-3@cse-dept-HP`, `9,619` non-overlapping local samples each = `28,857` total, `4` local epochs/round, `3` global rounds) without sharing raw data:

| FL Algorithm | Bytes / Round (Sparse / Dense) | Compression | Global Test Accuracy | Global Macro-F1 |
|---|---|---|---|---|
| **`FedAvg` (Dense)** (`federated_global_mlp_live.pt`) | `14,700 / 14,700` | `1.0×` | **`0.9170`** | **`0.9099`** |
| **`FedProx` ($\mu=0.05$) + `Top-k` (`25%`)** (`federated_global_mlp_fedprox_topk.pt`) | **`7,368 / 14,700`** | **`2.0×`** (`75%` fewer params) | `0.7880` | `0.7145` |

---

## 3. Problems Solved & What the Models Can Detect
1. **Multi-Attack Cross-Protocol Detection:** Classifies `FDI`, `DOS_FLOOD`, `MALFORMED_INJECTION`, `BRUTEFORCE`, `RECON_SCAN`, `MITM`, `MALWARE_BACKDOOR`, plus `UNKNOWN_ZERO_DAY` via `IsolationForest` gating.
2. **Fault vs. Attack Disambiguation:** Achieves `1.00` Precision / `1.00` Recall / `1.00` F1 on `SENSOR_FAULT`, preventing self-inflicted DoS blocks on broken sensors.
3. **Real-Time Edge/Controller Speed:** `HistGradientBoosting` scores at `0.0043 ms/row` (`~232,000` windows/sec), easily handling all 9 CSRL testbeds simultaneously.
4. **Privacy-Preserving Cross-Gateway Learning:** `FedAvg` and `FedProx + Top-k` train a shared global 9-class model across Raspberry Pi (`192.168.0.30`) and Server (`192.168.0.21`) without centralizing gateway traffic.

---

## 4. Known Limitations & Architectural Mitigations
1. **Flow-Only 16-Feature Blind Spot on L2 ARP/DNS & Payload Content:**
   * *Limitation:* The 16-feature vector used by saved `RF`/`HGB`/`MLP` models does not directly include L2 ARP headers, DNS anomalies, or raw payload bytes — which is why `MITM` recall (`0.83–0.89`) and `MALFORMED_INJECTION` precision (`0.84–0.87`) are the lowest among the 9 classes.
   * *Mitigation Already Built:* Layer 1 extracts `arp_pkt_rate`, `mac_ip_mismatch_count`, and `dns_anomaly_rate`, while Layer 2 **Engine B** runs deterministic L2/DNS rules + **Confidence-Aware Multi-Hash (`CTPH`, `Nilsimsa`, `TLSH-Q`)** to catch ARP/DNS MITM and mutated injection payloads directly.
2. **Domain Specialization of Physical Bounds:**
   * *Limitation:* The 16-feature ML models were trained with water-quality physical columns (`val_ph`, `val_tds`). Non-water testbeds (Outdoor/Indoor Air Quality, Solar) rely primarily on Engine B (network/L2/payload) and ML flow/protocol features until domain-specific air/solar physics features are added.
3. **FL `FedProx + Top-k` 3-Round Convergence Trade-Off (FL Trilemma):**
   * *Limitation:* At `3` rounds with aggressive `25%` `Top-k` sparsification and `mu=0.05`, accuracy is `0.7880` vs `0.9170` for dense `FedAvg` (a classic FL communication-vs-utility trade-off; more rounds `8–10` or `Top-50%` closes the gap).
4. **Single-Window Low-Confidence ML Blips:**
   * *Limitation:* Unusual benign low-rate packets can occasionally trigger a moderate-confidence ML label (e.g., `0.77`).
   * *Mitigation Already Built:* Layer 3 Fusion discounts isolated low-confidence ML alerts (`0.45×`) and Layer 4 Trust Hysteresis requires sustained/corroborated risk before escalating to `THROTTLE` / `ISOLATE` / `BLOCK`.

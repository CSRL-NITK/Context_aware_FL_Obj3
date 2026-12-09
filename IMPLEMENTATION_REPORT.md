# Objective 3: Intelligent Cross-Protocol Security & Anomaly Detection Framework — Implementation & Results Report

**Target Server:** `cse-dept@192.168.0.21` (`/home/cse-dept/objective3_security/`)  
**Network Isolation:** All data collection and simulated attacks (`attack_emitter.py`) were executed strictly on the local loopback interface (`lo` / `127.0.0.1:1883`) without touching any external or original networks.

---

## 1. What Was Implemented

### A. Pipeline & Attack Generation Infrastructure
1. **`src/preprocessing/time_aligner.py`**: Updated `TimeAligner.parse_telemetry` to resolve `device_id` with fallback to `sensor_id` (`t.get("device_id") or t.get("sensor_id", "unknown_device")`) so attack payloads are properly attributed.
2. **`src/run_alignment.py`**: Added `--session <SESSION_ID>` CLI flag (defaults to latest PCAP/telemetry if omitted).
3. **`src/features/feature_extractor.py` & `src/run_features.py`**: Added `--session <SESSION_ID>` and `--label <int>` CLI flags (`0 = Normal`, `1 = FDI`, `2 = DoS`) to dynamically tag extracted feature matrices instead of hardcoding `label = 0`.
4. **`src/testbed_emitter/attack_emitter.py`**: Implemented `run_fdi_attack` (injecting malicious pH readings on `testbed/water/ph_sensor_01`) and `run_dos_attack` (volumetric MQTT publish flood on `testbed/water/flood`) using `paho-mqtt` `CallbackAPIVersion.VERSION2` on `127.0.0.1:1883`.
5. **`src/features/assemble_master_dataset.py`**: Implemented `assemble()` to concatenate all `data/processed/feature_matrix_*.csv` files into `data/processed/master_dataset.csv`.
6. **`src/view_results.py`**: Updated telemetry display to gracefully handle non-sensor flood packets (`t.get(...)`).

### B. Phase 4: Anomaly Detection Engines
1. **Engine A — Cyber-Physical Process Rule Engine (`src/detectors/process_rules.py`)**:
   - `ProcessRuleEngine` evaluates deterministic domain-invariant rules per 1.0s window:
     - `CRITICAL_FDI`: `val_ph < 6.5` or `val_ph > 8.5`
     - `RATE_OF_CHANGE_VIOLATION`: `abs(ph_delta) > 1.5`
     - `TDS_CONTAMINATION`: `val_tds > 1200` or `val_tds < 100`
2. **Engine C — Supervised & Unsupervised ML Detectors (`src/detectors/ml_anomaly.py`)**:
   - Trains and evaluates three models on 16 numerical features (`75% / 25%` stratified split: `520` train / `174` test) and persists artifacts to `data/models/`:
     - **Isolation Forest** (unsupervised, fit strictly on `label == 0`) -> `data/models/isolation_forest.joblib`
     - **Random Forest** (supervised multi-class `0/1/2`) -> `data/models/random_forest.joblib`
     - **HistGradientBoosting** (supervised multi-class `0/1/2`) -> `data/models/hist_gradient_boosting.joblib`
     - Plus `scaler.joblib`, `feature_columns.json`, and `metrics.json`.

### C. Phase 7: SDN Security Interface (Reactive Actuation)
- **`src/actuators/sdn_controller.py`**: Implements `SDNController.isolate_attacker()` to generate OpenFlow drop rules:
  ```text
  ovs-ofctl add-flow s1 priority=100,dl_type=0x0800,nw_proto=6,tp_dst=1883,nw_src=<ATTACKER_IP>,actions=drop
  ```
- Includes safety guards (`dry_run=True` default, localhost exclusion, and `ovs-vsctl br-exists s1` check) and logs every action to `data/metadata/sdn_actions.jsonl`.

### D. Phase 9: Federated Learning (`FedAvg`)
- **`src/federated/fl_model.py`**: `WaterAnomalyMLP` PyTorch neural network (`input_dim -> 32 -> 16 -> 3`).
- **`src/federated/fl_client.py`**: `EdgeStationClient` trains locally on an edge water station's data shard and returns only model parameter weights.
- **`src/federated/fl_server.py`**: `run_federated_simulation()` orchestrates `fedavg()` across 3 simulated edge stations (`station_intake`, `station_filtration`, `station_distribution`) for 10 rounds, saving `data/models/federated_global_mlp.pt` and `data/models/federated_history.json`.

### E. Verification Tests
- **`tests/test_step3_features.py`**: Updated to evaluate normal baseline bounds on `label == 0` rows when attack matrices are present.
- **`tests/test_step4_detectors.py`**: Added unit tests for `ProcessRuleEngine` (Normal, FDI, TDS rules) and `SDNController` (dry-run OpenFlow rule generation & latency).

---

## 2. Dataset Collection Summary

| Session ID | Scenario | Duration | Interface | Windows | Label | PCAP SHA-256 (prefix) |
| :--- | :--- | :---: | :---: | :---: | :---: | :--- |
| `COL_20261126_091521` | `NORMAL_BASELINE` | 30s | `lo` | 31 | `0` | `b8ce00e8732a4a53...` |
| `COL_20261130_111140` | `NORMAL` | 300s | `lo` | 301 | `0` | `ec1a226291f30d67...` |
| `COL_20261130_111656` | `ATTACK_FDI` (`pH=2.1`) | 180s | `lo` | 181 | `1` | `84f09cc5fe3673a4...` |
| `COL_20261130_112020` | `ATTACK_DOS` (`83,068` pkts) | 180s | `lo` | 181 | `2` | `de20b985ad1ece04...` |

**Assembled Master Dataset (`data/processed/master_dataset.csv`):**
- **Total Shape:** `694` rows × `19` columns (`16` numerical features + `window_id`, `window_start_utc`, `label`)
- **Class Distribution:** `0` (Normal): `332` | `1` (FDI): `181` | `2` (DoS): `181`

---

## 3. Experimental Results

### A. Engine A: Cyber-Physical Process Rule Engine (`process_rules.py`)
Evaluated across all `694` windows in `master_dataset.csv`:
- **Windows Flagged:** `176` (`25.36%`)
  - `CRITICAL_FDI`: `175`
  - `RATE_OF_CHANGE_VIOLATION`: `2`
  - `TDS_CONTAMINATION`: `0`
- **FDI (`label=1`) Rule Recall:** **97.24%**
- **Normal (`label=0`) False Positive Rate (FPR):** **0.00%**

### B. Engine C: ML Anomaly Detection (`ml_anomaly.py`)
Evaluated on `174` held-out test windows (`83` Normal, `46` FDI, `45` DoS):

| Model | Type | Accuracy | Precision | Recall | F1-Score | FPR |
| :--- | :--- | :---: | :---: | :---: | :---: | :---: |
| **Isolation Forest** | Unsupervised (Normal-only fit) | — | `0.9775` | `0.9560` | `0.9667` | `0.0241` |
| **Random Forest** | Supervised Multi-Class | `0.9655` | `0.9660` (wt) | `0.9655` (wt) | `0.9656` (wt) | `0.0482` |
| **HistGradientBoosting** | Supervised Multi-Class | **`0.9770`** | **`0.9770`** (wt) | **`0.9770`** (wt) | **`0.9770`** (wt) | **`0.0241`** |

- **Isolation Forest Confusion Matrix (0=Normal, 1=Attack):** `[[81, 2], [4, 87]]`
- **Random Forest Confusion Matrix (0=Normal, 1=FDI, 2=DoS):** `[[79, 1, 3], [1, 45, 0], [1, 0, 44]]`
- **HistGradientBoosting Confusion Matrix (0=Normal, 1=FDI, 2=DoS):** `[[81, 1, 1], [1, 45, 0], [1, 0, 44]]`

### C. Phase 7: SDN Reactive Actuation (`sdn_controller.py`)
- Dry-run test (`isolate_attacker("10.0.0.99", reason="CRITICAL_FDI (pH=2.1)")`):
  - **Status:** `DRY_RUN`
  - **Command:** `ovs-ofctl add-flow s1 priority=100,dl_type=0x0800,nw_proto=6,tp_dst=1883,nw_src=10.0.0.99,actions=drop`
  - **Execution Latency:** `0.002 ms`

### D. Phase 9: Federated Learning (`fl_server.py`)
3 edge stations, 10 rounds of `FedAvg` (`5` local epochs/round):
- **Round 01:** Avg Loss `0.9341` | Global Test Acc `0.9368` | Weighted F1 `0.9359`
- **Round 06 (Peak):** Avg Loss `0.1804` | Global Test Acc **`0.9885`** | Weighted F1 **`0.9885`**
- **Round 10 (Final):** Avg Loss `0.0090` | Global Test Acc **`0.9770`** | Weighted F1 **`0.9770`**

### E. Unit Test & Dashboard Verification
- `python3 -m unittest discover tests/`: **Ran 4 tests in 1.533s — OK** (`test_step2_alignment.py`, `test_step3_features.py`, `test_step4_detectors.py`).
- `python3 src/view_results.py`: Exited with code `0`.

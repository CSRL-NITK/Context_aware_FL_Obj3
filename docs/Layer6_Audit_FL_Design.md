# Layer 6 & Right Column — Audit Store & Option B Federated Learning (Design)

## 1. Overview & Role in Architecture
Layer 6 (`Architecture_BW.png`: **Audit & Data Store**) and the Right Column (**Federated Learning: FL Server + FL Clients**) provide persistent security/FL audit logging and privacy-preserving distributed model training across your real lab hardware using **Option B (Hybrid Multi-Host `FedAvg`)**:
* **FL Server (`192.168.0.21:8765`):** Centralized Controller (`cse-dept-HP`) coordinates global `WaterAnomalyMLP` (`16 -> 32 -> 16 -> 9`) rounds, aggregates client weights via weighted `FedAvg`, evaluates global accuracy/macro-F1 on the held-out test split, and logs every round to `AuditStore`.
* **Physical Edge FL Client 1 (`192.168.0.30` — `hydro-vision-01`, `vGW-1`):** Raspberry Pi (`aarch64`) wired to Switch `192.168.0.11` Port 1, training locally on its `9,619`-sample partition (`vgw1.npz`) and sending only model weight updates over HTTP+JSON across Switch `.11` to `.21:8765`.
* **Virtual Gateway FL Clients 2 & 3 (`192.168.0.21` — `vGW-2`, `vGW-3`):** Independent client processes on `.21`, each training locally on its own `9,619`-sample partition (`vgw2.npz`, `vgw3.npz`).

## 2. Where Files Live & Technologies Used
* **On `192.168.0.21` (`/home/cse-dept/objective3_security/`):**
  * `src/audit/audit_store.py` (`AuditStore` — SQLite + JSONL)
  * `src/federated/fl_http_server.py` (`FLCoordinator` + `ThreadingHTTPServer`, `torch 2.15.0+cpu`)
  * `src/federated/fl_http_client.py` (`WaterAnomalyMLP` HTTP client)
  * `data/fl_partitions/vgw1.npz`, `vgw2.npz`, `vgw3.npz` (non-overlapping 3-way split of the 75% `master_dataset_v5.csv` training set)
  * `data/audit/objective3_audit.db` & `data/audit/security_events.jsonl`
  * `data/models/federated_global_mlp_live.pt`
* **On `192.168.0.30` (`hydro-vision-01`):**
  * `/home/hydroponics/obj3_fl_venv/` (`Python 3.13.5`, `torch 2.15.0+cu132`, `numpy`, `requests`)
  * `/home/hydroponics/objective3_fl_client/fl_http_client.py`
  * `/home/hydroponics/objective3_fl_client/vgw1.npz`

## 3. Inputs, Protocol & Outputs
* **FL Server Endpoints (`http://192.168.0.21:8765`):**
  * `GET /status` $\rightarrow$ current round, max rounds, and round history.
  * `GET /global_model` $\rightarrow$ `round`, `input_dim=16`, `num_classes=9`, `scaler_mean`, `scaler_scale`, and JSON `state_dict`.
  * `POST /submit_update` $\rightarrow$ receives `{client_id, host, round, num_samples, local_loss, local_acc, state_dict}` and triggers weighted `FedAvg` once `3/3` clients submit.
* **AuditStore Tables (`objective3_audit.db`):**
  * `security_events`: `timestamp_utc`, `window_id`, `vgw_id`, `source_id`, `fused_verdict`, `fused_risk`, `trust_score`, `decision_action`, `pep_status`.
  * `fl_rounds`: `timestamp_utc`, `round_num`, `clients_json`, `total_samples`, `global_accuracy`, `global_macro_f1`.


## 4. `FedProx` ($\mu$) + `Top-k` Sparsification Upgrade (`fl_http_server.py` & `fl_http_client.py`)
* **Proximal Regularization (`FedProx`):** Each client (`192.168.0.30` and `.21`) adds $\frac{\mu}{2}\sum \|w - w^{(t)}\|_2^2$ (`mu = 0.05`) during local epochs so non-IID gateway models do not drift from the global model.
* **`Top-k` Sparsification:** Each client transmits only the top `25%` (`topk = 0.25`) largest weight deltas $\Delta w = w_{\text{local}} - w^{(t)}$ as `(idx, val)` pairs, reducing communication overhead and logging `bytes_dense` vs `bytes_sparse` per round.

## 5. Layer 6 Operations Dashboard & Unified Pipeline Runner
* **Dashboard URL:** `http://192.168.0.21:8500/` (`src/audit/dashboard_server.py`)
* **3 Clean Layer-6 Panels (matching `Architecture_BW.png`):**
  1. **Applications Health (3D Status Models):** Isometric CSS-3D reactive models (hover-only rotation/glow animation, zero click clutter) showing strictly **`NORMAL`**, **`FAULT`**, **`ATTACK`**, or **`ABSTAIN`** per zone (`Water Intake & Field Sensors`, `Neutralization & pH/TDS`, `Edge Vision & OPC-UA (Pi .30)`, `Core Broker & Digital Twin`).
  2. **Grafana Telemetry & Security Dashboard:** Embedded live `dt_grafana` (`http://192.168.0.21:3005/`) iframe + direct open button.
  3. **Analyst Feedback Panel:** Persists analyst labels (`CONFIRM_ATTACK`, `CONFIRM_FAULT`, `FALSE_POSITIVE`, `ABSTAIN_REVIEW`) and notes to `analyst_feedback` in `data/audit/objective3_audit.db`.
* **Pipeline Runner:** `src/pipeline_runner.py` (`Objective3Pipeline`) logs full JSON traces (`layer1_json`, `layer2_json`, `layer3_4_json`, `layer5_json`) per `session_id` into `data/audit/objective3_audit.db` for offline/attack-test analysis.

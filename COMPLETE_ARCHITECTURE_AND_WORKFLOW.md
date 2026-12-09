# Objective 3: Intelligent Cross-Protocol Security & Anomaly Detection Framework
**Complete Unified Architecture & Workflow Specification (Aligned Edition)**

---

## 1. Objective & Core Contribution
Objective 3 provides an **agentic, federated, edge-aware security layer** across three planes (**Physical**, **Network**, **Application**) for heterogeneous IoT/IIoT systems (`MQTT`, `CoAP`, `HTTP/REST`, `OPC UA`, `oneM2M`).

It integrates:
1. **Cross-protocol semantic & bridging context** from **Objective 1** (canonical concepts, units, device/resource identity) and **Objective 2** (protocol translation path, gateway/interface, QoS/latency).
2. **Confidence-aware multi-hash similarity fusion** (`TLSH`, `ssdeep`, `Nilsimsa` with low-volume validity/confidence metadata).
3. **3-layer edge detection agents** (`Physical`, `Network` `1D-CNN int8`, `Application`) with **Fault vs. Attack disambiguation**.
4. **Trust-weighted, sparsified Federated Learning** (`FedAvg`, `FedProx`, `Krum`/trimmed-mean) across real (`Setup A`) and scaled (`Setup B`) gateways, tracking the **FL Trilemma** (privacy, bytes/round, detection utility).
5. **Policy-constrained Agentic Decision & Reversible Enforcement** (`Correlation Agent` → `Fusion Agent` with `Abstain` → `SecurityAgent PDP` via LangGraph + read-only LLM explainer → `Enforcement PEP` with `L0/L1/L2` approval, OpenFlow/nftables, verification, and rollback).

---

## 2. End-to-End 7-Stage Architecture & Workflow

### Stage 0 — Sources & Inputs
- **Sensor Nodes**: ESP32, Arduino Nano 33 (pH, TDS, temperature, level, flow, actuator state; optional signed readings).
- **Middleware (`192.168.0.21`)**: Mosquitto (MQTT), aiocoap (CoAP), FastAPI (HTTP/REST), Eclipse Milo (OPC UA), ACME/Mobius (oneM2M), Docker networks with Open vSwitch port mirroring, and Objective 2 adaptive protocol bridge.
- **Test-Only Attack Generator**: Isolated lab container (`attack_emitter.py`, Kali/replay/FDI) — never run on external networks.

### Layer 1 — Data Acquisition & Preprocessing (Each Gateway)
1. **Passive Capture & Parse**: `tcpdump`, `Zeek`, `CICFlowMeter` on mirrored traffic (`GW-2` server) or local interface (`GW-1` Raspberry Pi), plus broker/application logs.
2. **Time-Align & Normalize**: Convert to UTC (preserving original timestamps & clock offsets), normalize units via Objective 1, and join the **Confidence-Aware Device/Resource Registry** (stable device ID, gateway, protocol, tank/line, plus **identity-confidence score** to guard against missing/duplicated/spoofed IDs).
3. **Feature Engineering**: Versioned `pandas` / `scikit-learn` pipeline producing 5 feature groups (flow/transaction, protocol context, device/gateway context, temporal context, semantic + similarity context).

### Layer 2 — 3-Layer Edge Detection Agents (Gateways)
1. **Physical Agent**: Process-aware rules (`val_ph`, `ph_delta`, `val_tds`, rolling variance, rail/stuck-at checks) + per-sensor autoencoder/MLP on residual features. Explicitly separates **`SENSOR_FAULT`** (`L1` maintenance alert) from **`FDI`** (`L2` attack).
2. **Network Agent**: Quantized `1D-CNN (int8)` (TFLite/ONNX) + baseline tree/MLP models classifying `NORMAL`, `DOS_FLOOD`, `RECON_SCAN`, `MITM`, `BRUTEFORCE`.
3. **Application Agent**: Payload/log classifier + **Confidence-Aware Multi-Hash Similarity Engine**:
   - Computes `TLSH`, `ssdeep`, and `Nilsimsa` only on validated content/transaction representations exceeding empirical minimum byte lengths.
   - Outputs per-hash similarity $s_h(i,j)$, validity flag, and confidence $c_h(i,j)$, fused as:
     $$S(i,j) = \sum_{h} w_h(i,j) \cdot s_h(i,j), \quad w_h \ge 0,\ \sum_h w_h = 1$$
   - Targets `MALFORMED_INJECTION` (`SQLi`, `XSS`, `Upload`, `Malformed MQTT`), `MALWARE_BACKDOOR`, and low-volume payload reuse.

### Layer 3 — Correlation & Evidence Fusion (Controller)
- **Event Bus**: Redis Streams / MQTT carrying unified-schema alerts (`event_id`, `timestamp_utc`, `device_id`, `identity_confidence`, `protocol`, `score`, `confidence`, `evidence_ids`).
- **Correlation Agent**: NetworkX event graph linking alerts across **temporal proximity, shared device/gateway identity (confidence-weighted), Obj 2 protocol translation path, Obj 1 semantic relation, and physical process consistency** into multi-stage **incident chains**.
- **Fusion Agent**: Combines detector scores, multi-hash similarity, incident chain, and FL client trust into a unified assessment (`Attack` / `Fault` / `Normal`), or explicitly **`Abstain`** (`insufficient evidence`) when telemetry is missing, misaligned, or conflicting.

### Layer 4 — Security Agent: Policy Decision Point (PDP)
- **Deterministic Policy Engine + LangGraph Workflow**:
  `validate evidence → summarise incident → assess severity → consult policy (OPA/playbooks) → propose response → request approval → record decision`.
- **Autonomy Levels**:
  - `L0`: Recommend only
  - `L1`: Automatic low-risk action with rollback timer (`DOS_FLOOD` rate-limit, `RECON_SCAN` log/rate-limit, `BRUTEFORCE` temp lockout, `SENSOR_FAULT` maintenance ticket)
  - `L2`: Human approval required for physical-process or core-service impact (`FDI`, `MITM`, `MALWARE_BACKDOOR`)
- **Optional LLM Explainer**: Strictly **read-only** over structured evidence IDs; treats all logs/payloads as data (never instructions) and has zero shell or controller access.

### Layer 5 — Approval & SDN Enforcement (PEP)
- **Approval Gate & FastAPI Action API**: Allow-listed action types/targets only, authenticated, parameter-validated.
- **Enforcer**: Open vSwitch + Ryu / `nftables` (`rate-limit`, `block`, `quarantine`, `restore`). Core services (broker, OPC UA) are rate-limited, never blocked.
- **Verification & Rollback**: Every rule is time-limited with automatic expiry/rollback and post-action flow verification.

### Layer 6 — Dashboard, Feedback & Closed-Loop Learning
- **Grafana + React Analyst UI**: Displays live alerts, cross-protocol incident chains, `SecurityAgent` rationale, SDN action/rollback status, and model version; records analyst approvals/rejections/false-positive labels.
- **Feedback Agent**: Stores verified verdicts in `TimescaleDB` / `Labelled Dataset` for future FL rounds.

---

## 3. Federated Learning & Offline Model Lifecycle (FL Trilemma)
- **Two-Setup Design**:
  - **Setup A (Real Federation)**: `GW-1` (Raspberry Pi) + `GW-2` (Main Server `192.168.0.21`) — proves real `int8` latency, RAM, CPU, and update transfer size.
  - **Setup B (Scaled Federation)**: `GW-1` + `GW-2` + `4–6` simulated Docker gateways — evaluates non-IID `FedProx` ($\mu \in [0.01, 0.1]$), trust-weighted aggregation ($\theta_{global} = \sum_k \alpha_k \Delta\theta_k$), and Byzantine/poisoning defense (`Krum`, trimmed-mean).
- **Communication Efficiency**: `Top-k` sparsification + `int8` update compression, explicitly logging **bytes transmitted per round** to quantify the **FL Trilemma** (Privacy vs. Communication vs. Utility).
- **Offline Lifecycle**: `1. Session/Time Split → 2. Train FP32 (1D-CNN + baselines, class-weighted/focal loss) → 3. Validate (Macro-F1, PR-AUC) → 4. Quantize (PTQ/QAT to int8) → 5. Benchmark (Pi/container latency & RAM) → 6. Register (MLflow + rollback version)`.

---

## 4. Current Verified Dataset (`master_dataset_v5.csv`) & `M1–M7` Evaluation Plan

### Current 9-Class Dataset (`38,477` Windows × `19` Columns)
Built from our isolated loopback testbed + `MQTTset` + `Edge-IIoTset` + `BATADAL` + `CIC-IoT2023 MITM`:
- `0` `NORMAL`: `8,210` | `1` `FDI`: `1,080` | `2` `DOS_FLOOD`: `577` | `3` `MALFORMED_INJECTION`: `2,498` | `4` `BRUTEFORCE`: `2,845` | `5` `RECON_SCAN`: `10,971` | `6` `MITM`: `1,013` | `7` `MALWARE_BACKDOOR`: `10,703` | `8` `SENSOR_FAULT`: `580`.

### `M1–M7` Ablation Matrix & Required Metrics
| Experiment | Semantic Correlation | Multi-Hash (Confidence-Aware) | FL | Trust | Sparsification |
| :--- | :---: | :---: | :---: | :---: | :---: |
| **M1** Centralized ML/CNN | No | No | No | No | No |
| **M2** Local Edge CNN | No | No | No | No | No |
| **M3** FedAvg | No | No | Yes | No | No |
| **M4** Sparse FL | No | No | Yes | No | Yes |
| **M5** Trust-Weighted Sparse FL | No | No | Yes | Yes | Yes |
| **M6** Multi-Hash + M5 | No | Yes | Yes | Yes | Yes |
| **M7** Integrated Proposed Framework | Yes | Yes | Yes | Yes | Yes |

**Required Metrics**: `Macro-F1`, `per-class Precision/Recall`, `PR-AUC`, `FPR`, `Confusion Matrix`, **`attack-chain detection rate`**, **`time-to-detection`**, **`missed-stage analysis`**, **`bytes transmitted per FL round`**, **`invalid-signature rate` across sample-size bands**, and **edge `int8` latency/RAM/CPU + SDN rollback success rate**.

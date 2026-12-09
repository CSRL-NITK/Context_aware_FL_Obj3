# Layers 3 & 4 — Controller Intelligence: Alert Fusion, Trust & Decision Engine (Design)

## 1. Overview & Role in Architecture
Layers 3 & 4 (`Architecture_BW.png`: **Controller Intelligence — Alert Fusion + Trust & Policy Decision**) run on the Centralized Security & SDN Controller (`192.168.0.21`). They correlate multi-agent alerts from Layer 2 (`Engine A`, `Engine B`, `Engine C`), maintain a dynamic per-device Trust Score (`0.0–1.0`) with hysteresis, and emit deterministic policy actions to Layer 5 (`PEP`).

## 2. Where It Runs & Files
* **Host:** `192.168.0.21` (`cse-dept-HP`)
* **Code Location (`/home/cse-dept/objective3_security/src/controller/`):**
  * `fusion.py` (`AlertFusionEngine`) — Layer 3
  * `trust_manager.py` (`TrustManager`) — Layer 4a
  * `decision_engine.py` (`DecisionEngine`) — Layer 4b

## 3. Inputs, Formulas & Decision Logic

### 3.1 Layer 3: Alert Fusion (`AlertFusionEngine.fuse`)
* **Input:** Unified Layer 2 event dict (`window_id`, `vgw_id`, `source_id`, `engine_a`, `engine_b`, `engine_c`).
* **Fault Disambiguation Safety Override:** If `engine_a.is_fault == True` (`SENSOR_FAULT_SUSPECTED`) and `engine_b.is_anomaly == False` and `engine_c.label` is in `{"NORMAL", "SENSOR_FAULT", "FDI"}`, immediately outputs `fused_verdict = "MAINTENANCE_FAULT"` with `fused_risk = 0.10`.
* **Risk Calculation:**
  * `score_a = 1.0` if Engine A flags `CRITICAL_FDI`, else `0.0`
  * `score_b = engine_b.severity` (`0.0–0.95`) if Engine B flags anomaly, else `0.0`
  * `score_c = 0.45 * confidence` if Engine C is the sole alerting agent with `confidence < 0.80`; `confidence` otherwise if anomalous; `0.0` if normal
  * `fused_risk = min(1.0, max(score_a, score_b, 0.80 * score_c) + 0.15 * max(0, agreeing_agents - 1))`
* **Output:** `fused_verdict` (`NORMAL`, `SUSPICIOUS_LOW_CONF`, `MAINTENANCE_FAULT`, `CRITICAL_FDI`, `L2_DNS_MITM`, `DOS_FLOOD`, `UNKNOWN_ZERO_DAY`, or ML class), `fused_risk`, `agreeing_agents`, `triggered_agents`.

### 3.2 Layer 4a: Dynamic Trust Manager (`TrustManager.update`)
* Initial trust per `source_id`: `1.0`.
* Update rules per `1.0 s` window:
  * `MAINTENANCE_FAULT`: `delta = 0.0` (hardware fault never penalizes network trust)
  * `fused_risk >= 0.75`: `trust = trust - 0.35 * fused_risk`
  * `0.45 <= fused_risk < 0.75`: `trust = trust - 0.15 * fused_risk`
  * `fused_risk < 0.35`: `trust = trust + 0.04` (slow recovery, clamped to `[0.0, 1.0]`)

### 3.3 Layer 4b: Policy Decision Engine (`DecisionEngine.decide`)
* **Outputs `decision_action`:**
  * `MAINTENANCE_FAULT` $\rightarrow$ **`MAINTENANCE_ALERT`**
  * `trust_score < 0.30` OR (`fused_risk >= 0.90` and `agreeing_agents >= 2`) $\rightarrow$ **`BLOCK`**
  * `0.30 <= trust_score < 0.55` $\rightarrow$ **`ISOLATE`**
  * `0.55 <= trust_score < 0.80` $\rightarrow$ **`THROTTLE`**
  * `fused_risk >= 0.30` $\rightarrow$ **`LOG`**
  * Otherwise $\rightarrow$ **`ALLOW`**


## 4. Context-Aware Incident Chain Correlation (`AlertFusionEngine._update_chain`)
* **Where Implemented:** **Layer 3** (`src/controller/fusion.py`).
* **How It Works:** Maintains a sliding window (`chain_window = 10`) of threat stages per `(source_id, vgw_id)`, assigning a persistent `incident_chain_id` (e.g., `CHAIN-vGW-1-0001`) and recording `chain_stages` (e.g., `['L2_DNS_MITM', 'MALWARE_BACKDOOR_SHELL']`).
* **Multi-Hash & Chain Escalation:** Adds `+0.10` risk bonus when Engine B's Confidence-Aware Multi-Hash matches a signature, and `+0.08` escalation bonus when `chain_length >= 2` distinct attack stages link within the same chain.

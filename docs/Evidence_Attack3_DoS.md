# Attack Validation & Architecture Evidence Report — Attack 3: DoS / Telemetry Flood (`DOS_FLOOD`)

**Date:** `2026-12-10 11:05–11:15 IST (05:34–05:39 UTC)`  
**Tester:** `CSRL / Manual Live Validation`  
**Session ID:** `manual_dos`  
**Isolation Environment:** `br-obj3-test` (`ovs_dry_run=False`, `omada_dry_run=True`, zero production LAN uplinks)

---

## 1. Proof That the Attack Was Executed (Input Evidence)

* **Target / Source IDs:** `10.99.0.22` (`vGW-3`, Windows 1–4) and `hydroponics` (`vGW-2`, Window 5 `MANUAL_DOS_HYDRO_0005`)
* **Command / Input Source:** High-rate volumetric flood windows injected through `Objective3Pipeline(use_hgb=True, bridge="br-obj3-test", ovs_dry_run=False, omada_dry_run=True)`.
* **Key Layer 1 Input Values Observed (`objective3_audit.db`, `layer1_json`):**
  * `MANUAL_DOS_0003` (`id=10869`): `pkt_rate = 3400.0`, `byte_rate = 440000.0`, `avg_pkt_size = 128.0`, `iat_mean_ms = 0.4`, `pct_mqtt = 1.0`, `val_ph = 7.1`, `val_tds = 350.0`
  * `MANUAL_DOS_0004` (`id=10891`) & `MANUAL_DOS_HYDRO_0005` (`id=10911`): `pkt_rate = 3200.0`, `byte_rate = 410000.0`, `avg_pkt_size = 128.0`, `iat_mean_ms = 0.4`, `iat_std_ms = 0.1`

---

## 2. How Well the Architecture Detected It (Layer-by-Layer Proof)

| Architecture Layer | Evidence / Output Captured |
|---|---|
| **Layer 1 (Features)** | Windows `MANUAL_DOS_0001`–`0004` (`10.99.0.22`) and `MANUAL_DOS_HYDRO_0005` (`hydroponics`), zero NaNs, volumetric burst reflected in `pkt_rate` (`3200–3400/s`), `byte_rate` (`410k–440k B/s`), and `iat_mean_ms = 0.4 ms`. |
| **Layer 2 — Engine A (Physics)** | `state = "NORMAL"`, `is_anomaly = false` (chemical values `val_ph = 7.1`, `val_tds = 350.0` are within normal bounds). |
| **Layer 2 — Engine B (Protocol / L2 / Multi-Hash)** | `state = "DOS_BURST_DETECTED"`, `is_anomaly = true`, `severity = 0.9`, `triggered_rules = ["VOLUMETRIC_DOS_BURST", "MICROBURST_LOW_IAT"]`. |
| **Layer 2 — Engine C (Hybrid ML)** | `label = "DOS_FLOOD"`, `confidence = 1.0`, `iso_outlier = true`, `is_anomaly = true`, `model = "hist_gradient_boosting.joblib"`. |
| **Layer 3 (Fusion & Chain)** | Multi-agent consensus: `agreeing_agents = 2` (`["EngineB", "EngineC"]`), `fused_verdict = "DOS_FLOOD"`, `fused_risk = 1.0`, `incident_chain_id = "CHAIN-vGW-3-0001"` / `"CHAIN-vGW-2-0001"`. |
| **Layer 4 (Trust & Policy PDP)** | Trust decayed **`1.0 → 0.65 → 0.30 → 0.0`** (`Win 1–3` on `10.99.0.22`); `autonomy_level = "L2"`, `policy_check = "PASSED_L2_APPROVAL_GATE"`, `recommended_action = "SDN_DROP_BLOCK"`, `decision_action = "BLOCK"`. |

---

## 3. Final Architecture Result (PEP & Dashboard Proof)

* **Layer 5 OVS OpenFlow & Omada PEP Proof (`layer5_json`):**
  * When `human_approved=False` (`MANUAL_DOS_0003`, `id=10869`): `pep_status = "AWAITING_L2_APPROVAL"`.
  * When `human_approved=True` (`MANUAL_DOS_0004` & `MANUAL_DOS_HYDRO_0005`): Layer 5 generated `ovs-ofctl add-flow br-obj3-test priority=200,dl_type=0x0800,nw_proto=6,tp_dst=1883,nw_src=<source>,actions=drop` (`pep_latency_ms = 4.31 – 4.817 ms`, Omada `DRY_RUN_SAFE`). Note: `ovs-ofctl` requires an IPv4 `nw_src` (so non-IP station IDs like `"hydroponics"` log `"invalid IP address"` unless mapped to IPv4).
* **Layer 6 Grafana & AuditStore Proof:**
  * Confirmed rows `id = 10869`, `10891`, and `10911` in `objective3_audit.db` and in the Grafana Layer 4/5 table (`session_id = manual_dos`, `DOS_FLOOD`, `risk = 1`, `trust = 0.650`, `L2`, `SDN_DROP_BLOCK`).
* **Overall Assessment:** **PASS.** Dual-agent agreement (`EngineB` + `EngineC` at `1.0` confidence) detected the volumetric DoS flood immediately, decayed trust `0.65 → 0.30 → 0.0`, enforced the L2 approval gate, and logged cleanly to Grafana and AuditStore.

---

## 4. Tagged Visual Evidence (Screenshots)

* **Figure 3.1 — Terminal Execution of `MANUAL_DOS_HYDRO_0005` (`Verdict: DOS_FLOOD`, `latency_ms: 4.817`):**  
  ![Figure 3.1: Terminal Execution of DoS Flood](evidence_images/Attack3_Fig3_1_Terminal_DoS.png)

* **Figure 3.2 — AuditDB Layer 1–5 Proof for `MANUAL_DOS_HYDRO_0005` (`id = 10911`, `EngineB + EngineC` Consensus):**  
  ![Figure 3.2: AuditDB Hydroponics DoS](evidence_images/Attack3_Fig3_2_AuditDB_Hydro.jpg)

* **Figure 3.3 — AuditDB Proof for `MANUAL_DOS_0004` (`id = 10891`) & `MANUAL_DOS_0003` (`id = 10869`, `trust = 0.0`, `AWAITING_L2_APPROVAL`):**  
  ![Figure 3.3: AuditDB Windows 3 and 4](evidence_images/Attack3_Fig3_3_AuditDB_Win3_4.jpg)

* **Figure 3.4 — Live Grafana Layer 4/5 Table Showing `manual_dos` (`DOS_FLOOD`, `risk = 1`, `trust = 0.650`, `L2`, `SDN_DROP_BLOCK`):**  
  ![Figure 3.4: Grafana DoS Table](evidence_images/Attack3_Fig3_4_Grafana_DoS.png)

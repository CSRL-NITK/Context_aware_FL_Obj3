# Attack Validation & Architecture Evidence Report — Attack 1: False Data Injection (`CRITICAL_FDI`)

**Date:** `2026-12-10 10:45 IST (05:15–05:17 UTC)`  
**Tester:** `CSRL / Manual Live Validation`  
**Session ID:** `obj1_obj2_live`  
**Isolation Environment:** Live Kafka Semantic Stream (`127.0.0.1:9092`, topic `city.telemetry.semantic`) + `br-obj3-test` (`ovs_dry_run=True`, `omada_dry_run=True`, zero impact on production LAN)

---

## 1. Proof That the Attack Was Executed (Input Evidence)

* **Target / Source ID:** `hydroponics` (`vGW-2`)
* **Command / Input Source:** Manual Python `KafkaProducer` injecting 3 consecutive out-of-bounds pH values (`11.8`, `11.5`, `12.1`, 12 seconds apart) into Objective 1's `city.telemetry.semantic` topic:
  ```python
  for ph in [11.8, 11.5, 12.1]:
      p.send("city.telemetry.semantic", {
          "station_id": "hydroponics",
          "domain": "hydroponics",
          "protocol": "MQTT",
          "field_name": "ph",
          "value": ph,
      })
  ```
* **Key Layer 1 Input Values Observed (`objective3_audit.db`, `layer1_json`):**
  * Window 1 (`OBJ12_hydroponics_00048`): `val_ph = 11.8`, `val_tds = 237.8`, `is_out_of_bounds = 1`, `pkt_rate = 10.0`, `byte_rate = 1200.0`, `avg_pkt_size = 120.0`
  * Window 2 (`OBJ12_hydroponics_00049`): `val_ph = 11.5`, `val_tds = 237.8`, `is_out_of_bounds = 1`
  * Window 3 (`OBJ12_hydroponics_00050`): `val_ph = 12.1`, `val_tds = 237.8`, `is_out_of_bounds = 1`
  * L2/DNS baseline features: `arp_pkt_rate = 0.5`, `mac_ip_mismatch_count = 0`, `dns_anomaly_rate = 0.0`

---

## 2. How Well the Architecture Detected It (Layer-by-Layer Proof)

| Architecture Layer | Evidence / Output Captured |
|---|---|
| **Layer 1 (Features)** | Window IDs `OBJ12_hydroponics_00048` → `00050` (and persisted through `00059`), zero NaNs; `val_ph` (`11.8 → 11.5 → 12.1`) correctly flagged `is_out_of_bounds = 1`. |
| **Layer 2 — Engine A (Physics)** | `state = "CRITICAL_FDI"`, `is_anomaly = true`, `is_fault = false`, `triggered_rules = ["CRITICAL_FDI"]`, `recommended_action = "SDN_DROP"`. Correctly distinguished active varying FDI from a stuck sensor fault. |
| **Layer 2 — Engine B (Protocol / L2 / Multi-Hash)** | `state = "NORMAL"`, `is_anomaly = false`, `severity = 0.0`, Multi-Hash `matched_signature = "NONE_ABSTAIN_SHORT_PAYLOAD"` (no payload/L2 attack present). |
| **Layer 2 — Engine C (Hybrid ML)** | `label = "NORMAL"`, `confidence = 0.3706`, `iso_outlier = false`, `model = "hist_gradient_boosting.joblib"`. |
| **Layer 3 (Fusion & Chain)** | `fused_verdict = "CRITICAL_FDI"`, `fused_risk = 1.0`, `agreeing_agents = 1`, `triggered_agents = ["EngineA"]`, `incident_chain_id = "CHAIN-vGW-2-0001"`, `chain_stages = ["CRITICAL_FDI"]`. |
| **Layer 4 (Trust & Policy PDP)** | Trust decayed cleanly across the 3 windows: **`1.0 → 0.65 → 0.30 → 0.0`**. Autonomy escalated **`L1 → L2`**: <br>• `00048`: `L1`, `PASSED_L1_AUTO_ENFORCE`, `SDN_RATE_LIMIT` (`THROTTLE`)<br>• `00049`: `L2`, `PASSED_L2_APPROVAL_GATE`, `SDN_QUARANTINE_ISOLATE` (`ISOLATE`)<br>• `00050`: `L2`, `PASSED_L2_APPROVAL_GATE`, `SDN_DROP_BLOCK` (`BLOCK`) |

---

## 3. Final Architecture Result (PEP & Dashboard Proof)

* **Layer 5 OVS OpenFlow & Omada PEP Proof (`layer5_json` from `OBJ12_hydroponics_00050`–`00058`):**
  ```text
  autonomy_level: "L2"
  human_approved: false
  decision_action: "BLOCK"
  ovs_result:
    status: "AWAITING_L2_APPROVAL"
    executed: false
    command: "ovs-ofctl add-flow br-obj3-test priority=200,dl_type=0x0800,nw_proto=6,tp_dst=1883,nw_src=hydroponics,actions=drop"
    reason: "CRITICAL_FDI (risk=1.0, trust=0.0)"
  omada_result:
    status: "AWAITING_L2_APPROVAL"
    executed: false
    action: "BLOCK"
    target_ip: "hydroponics"
  ```
* **PEP Execution Latency & Status:** `pep_status = AWAITING_L2_APPROVAL` (correctly gated behind human intervention for `L2`), `pep_latency_ms = 0.015 – 0.023 ms`.
* **Layer 6 Grafana & AuditStore Proof:**
  * Verified rows `id = 10689` (`00048`), `10691` (`00049`), and `10693`–`10711` (`00050`–`00059`) in `/home/cse-dept/objective3_security/data/audit/objective3_audit.db` under `session_id = "obj1_obj2_live"`.
  * Visible in the Layer 6 Dashboard (`http://192.168.0.21:8500/`) and Grafana (`http://192.168.0.21:3005/`).
* **Overall Assessment:** **PASS.** Engine A detected the chemical FDI on the very first spoofed window (`OBJ12_hydroponics_00048`), Layer 3 assigned `CRITICAL_FDI` (`risk = 1.0`), Layer 4 decayed trust `1.0 → 0.65 → 0.30 → 0.0` while escalating `L1 (THROTTLE)` → `L2 (ISOLATE)` → `L2 (BLOCK)`, and Layer 5 safely held the `BLOCK` command in `AWAITING_L2_APPROVAL` for human sign-off.

---

## 4. Tagged Visual Evidence (Screenshots)

* **Figure 1.1 — Terminal Execution of Manual FDI Injection (`ph = 11.8, 11.5, 12.1` into `city.telemetry.semantic`):**  
  ![Figure 1.1: Terminal Execution of Manual FDI Injection](evidence_images/Attack1_Fig1_1_Terminal_Injection.png)

* **Figure 1.2 — AuditDB Layer 1–5 Proof for Windows 1 & 2 (`OBJ12_hydroponics_00048` `L1/THROTTLE` & `00049` `L2/ISOLATE`):**  
  ![Figure 1.2: AuditDB Windows 1 and 2](evidence_images/Attack1_Fig1_2_AuditDB_Win1_Win2.jpg)

* **Figure 1.3 — AuditDB Layer 1–5 Proof for Window 3 (`OBJ12_hydroponics_00050`, `trust_score = 0.0`, `L2/BLOCK`, `AWAITING_L2_APPROVAL`):**  
  ![Figure 1.3: AuditDB Window 3](evidence_images/Attack1_Fig1_3_AuditDB_Win3.jpg)

* **Figure 1.4 — Live Grafana Dashboard (Risk/Trust Timeline & Layer 4/5 PEP Actions Table):**  
  ![Figure 1.4: Grafana Layer 4 and Layer 5 Panel](evidence_images/Attack1_Fig1_4_Grafana_Layer4_5.png)

# Attack Validation & Architecture Evidence Report — Attack 2: Hardware Sensor Fault Disambiguation (`MAINTENANCE_FAULT`)

**Date:** `2026-12-10 10:58–11:00 IST (05:28 UTC)`  
**Tester:** `CSRL / Manual Live Validation`  
**Session ID:** `obj1_obj2_live`  
**Isolation Environment:** Live Kafka Semantic Stream (`127.0.0.1:9092`, topic `city.telemetry.semantic`) + `br-obj3-test` (`ovs_dry_run=True`, `omada_dry_run=True`)

---

## 1. Proof That the Fault Scenario Was Executed (Input Evidence)

* **Target / Source ID:** `hydroponics` (`vGW-2`)
* **Command / Input Source:** Rail-voltage fault (`val_ph = 0.0 <= 0.1`, simulating a shorted/disconnected sensor pin) injected into Objective 1's `city.telemetry.semantic` topic.
* **Key Layer 1 Input Values Observed (`objective3_audit.db`, `layer1_json`):**
  * Windows `OBJ12_hydroponics_00115` (`id=10805`), `00116` (`id=10806`), `00117` (`id=10807`):
  * `val_ph = 0.0`, `val_tds = 240.6`, `ph_delta = 0.0`, `tds_delta = 0.0`, `is_out_of_bounds = 1`
  * `pkt_rate = 10.0`, `byte_rate = 1200.0`, `avg_pkt_size = 120.0`, `arp_pkt_rate = 0.5`, `mac_ip_mismatch_count = 0`, `dns_anomaly_rate = 0.0`

---

## 2. How Well the Architecture Detected & Disambiguated It (Layer-by-Layer Proof)

| Architecture Layer | Evidence / Output Captured |
|---|---|
| **Layer 1 (Features)** | Window IDs `OBJ12_hydroponics_00115`–`00117`, zero NaNs, `val_ph = 0.0` (`is_out_of_bounds = 1`). |
| **Layer 2 — Engine A (Physics)** | `state = "SENSOR_FAULT_SUSPECTED"`, `is_anomaly = true`, `is_fault = true`, `triggered_rules = ["SENSOR_RAIL_FAULT"]`, `recommended_action = "MAINTENANCE_ALERT"`. |
| **Layer 2 — Engine B (Protocol / L2 / Multi-Hash)** | `state = "NORMAL"`, `is_anomaly = false`, `severity = 0.0`, Multi-Hash `matched_signature = "NONE_ABSTAIN_SHORT_PAYLOAD"`. |
| **Layer 2 — Engine C (Hybrid ML)** | `label = "NORMAL"`, `confidence = 0.4333`, `iso_outlier = false`, `is_anomaly = false`, `model = "hist_gradient_boosting.joblib"`. |
| **Layer 3 (Fusion & Chain)** | Safety rule triggered: `fused_verdict = "MAINTENANCE_FAULT"`, `fused_risk = 0.10`, `agreeing_agents = 1`, `triggered_agents = ["EngineA(Fault)"]`, `incident_chain_id = "NONE"`, `chain_length = 0`. |
| **Layer 4 (Trust & Policy PDP)** | `trust_score = 1.0` (preserved — zero penalty for physical fault), `autonomy_level = "L1"`, `policy_check = "PASSED_FAULT_NO_DROP"`, `recommended_action = "MAINTENANCE_TICKET"`, `decision_action = "MAINTENANCE_ALERT"`. |

---

## 3. Final Architecture Result (PEP & Dashboard Proof)

* **Layer 5 OVS OpenFlow & Omada PEP Proof (`layer5_json`):**
  ```text
  autonomy_level: "L1"
  decision_action: "MAINTENANCE_ALERT"
  ovs_result: {"status": "MAINTENANCE_TICKET_ONLY", "executed": false}
  omada_result: {"status": "NO_OP", "executed": false}
  pep_latency_ms: 0.016 - 0.022 ms
  ```
* **Layer 6 Dashboard & Grafana Proof:**
  * **3D Application Health:** `hydroponics` cube rendered in **amber (`FAULT`)** (`2026-12-10 10:58:34`), clearly separated from red Attack alerts.
  * **Grafana Panel:** Logged `MAINTENANCE_FAULT`, `fused_risk = 0.100`, `trust_score = 1`, `L1`, `PASSED_FAULT_NO_DROP`, `MAINTENANCE_TICKET` across rows `10805`–`10807`.
* **Overall Assessment:** **PASS.** The architecture successfully disambiguated the physical sensor rail fault (`val_ph = 0.0`) from a cyber FDI attack, preserved `trust_score = 1.0`, avoided false-positive SDN blocking (`MAINTENANCE_TICKET_ONLY` / `NO_OP`), and displayed `FAULT` cleanly in the 3D operations dashboard.

---

## 4. Tagged Visual Evidence (Screenshots)

* **Figure 2.1 — Layer 6 Operations Dashboard Showing Amber 3D `FAULT` Model for `hydroponics`:**  
  ![Figure 2.1: Dashboard 3D FAULT Cube](evidence_images/Attack2_Fig2_1_Dashboard_Fault_Cube.jpg)

* **Figure 2.2 — Grafana Layer 4/5 Table Showing `MAINTENANCE_FAULT`, `trust_score = 1`, and `PASSED_FAULT_NO_DROP`:**  
  ![Figure 2.2: Grafana Fault Table](evidence_images/Attack2_Fig2_2_Grafana_Fault_Table.png)

* **Figure 2.3 — AuditDB Layer 1–5 JSON Proof for Window `OBJ12_hydroponics_00117` (`id = 10807`, `MAINTENANCE_TICKET_ONLY`):**  
  ![Figure 2.3: AuditDB Window 117](evidence_images/Attack2_Fig2_3_AuditDB_Win117.jpg)

* **Figure 2.4 — AuditDB Layer 1–5 JSON Proof for Windows `00116` (`id = 10806`) & `00115` (`id = 10805`):**  
  ![Figure 2.4: AuditDB Windows 115 and 116](evidence_images/Attack2_Fig2_4_AuditDB_Win115_116.jpg)

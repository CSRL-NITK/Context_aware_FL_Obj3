# Kali Linux VM Attack Validation — Attack 4: Cyber-Physical False Data Injection (`CRITICAL_FDI`)

**Date:** `2026-12-11 16:38–16:39 IST (11:08 UTC)`  
**Attacker Environment:** Kali Linux VM (`10.0.2.15` via VirtualBox NAT → `192.168.0.32`)  
**Target:** `192.168.0.21:9092` (`city.telemetry.semantic`, `source_id = kali_fdi_node`, `vGW-3`)  
**Session ID:** `obj1_obj2_live` (`OBJ12_kali_fdi_node_00008`–`00010`, `id=20496, 20501, 20506`)

---

## 1. Kali Tool & Command Executed

* **Tool:** Python 3 `KafkaProducer` (`python3-kafka` on Kali Linux)
* **Spoofed Sequence:** `ph = 11.9 → 11.4 → 12.2` (12 seconds apart) into `city.telemetry.semantic`.

---

## 2. Live Architecture Detection (`objective3_audit.db`)

| Architecture Layer | Evidence / Output Captured (`OBJ12_kali_fdi_node_00008`–`00010`, `id=20496, 20501, 20506`) |
|---|---|
| **Layer 1 (Kafka + NIC)** | Received `kali_fdi_node` with `val_ph = 12.2`, `is_out_of_bounds = 1`, `val_tds = 420.0`. |
| **Layer 2 — Engine A (Physics)** | **`state = "CRITICAL_FDI"`**, `is_anomaly = true`, `is_fault = false`, `triggered_rules = ["CRITICAL_FDI"]`, `recommended_action = "SDN_DROP"`. |
| **Layer 2 — Engine B & C** | Engine B `DOS_BURST_DETECTED` (live `eno1` byte_rate `308–357 KB/s`); Engine C `iso_outlier = true` (`0.9944–0.9996`). |
| **Layer 3–5 (Fusion, Trust & PEP)** | **`fused_verdict = "CRITICAL_FDI"`**, `fused_risk = 1.0`, `trust_score = 0.0`, `L2`, `PASSED_L2_APPROVAL_GATE`, `SDN_DROP_BLOCK`, `BLOCK`, `AWAITING_L2_APPROVAL`. |
| **Layer 6 (Grafana & AuditDB)** | Confirmed rows `id = 20496, 20501, 20506` (`OBJ12_kali_fdi_node_00008`–`00010`) in `objective3_audit.db` and Grafana Layer 4/5 table. |

---

## 3. Tagged Visual Evidence

* **Figure K4.1 — Kali Linux Terminal Sending Spoofed pH FDI Sequence (`11.9 → 11.4 → 12.2`):**  
  ![Figure K4.1: Kali FDI Terminal](kali_evidence_images/Kali_Attack4_Fig4_1_FDI_Terminal.jpg)

* **Figure K4.2 — Live Grafana Dashboard Showing `OBJ12_kali_fdi_node` (`CRITICAL_FDI`, `risk = 1`, `L2`, `BLOCK`):**  
  ![Figure K4.2: Grafana FDI Live](kali_evidence_images/Kali_Attack4_Fig4_2_Grafana_FDI.jpg)

* **Figure K4.3 — AuditDB Proof for `OBJ12_kali_fdi_node_00010` (`id = 20506`):**  
  ![Figure K4.3: AuditDB FDI 10](kali_evidence_images/Kali_Attack4_Fig4_3_AuditDB_10.jpg)

* **Figure K4.4 — AuditDB Proof for `OBJ12_kali_fdi_node_00008`–`00009` (`id = 20496, 20501`):**  
  ![Figure K4.4: AuditDB FDI 8 and 9](kali_evidence_images/Kali_Attack4_Fig4_4_AuditDB_8_9.jpg)

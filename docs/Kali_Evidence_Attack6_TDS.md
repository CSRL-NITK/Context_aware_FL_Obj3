# Kali Linux VM Attack Validation — Attack 6: TDS Contamination FDI (`TDS_CONTAMINATION` → `CRITICAL_FDI`)

**Date:** `2026-12-11 16:59–17:00 IST (11:29 UTC)`  
**Attacker Environment:** Kali Linux VM (`10.0.2.15` via VirtualBox NAT → `192.168.0.32`)  
**Target:** `192.168.0.21:9092` (`city.telemetry.semantic`, `source_id = kali_tds_node`, `vGW-3`)  
**Session ID:** `obj1_obj2_live` (`OBJ12_kali_tds_node_00083`–`00085`, `id=20822, 20827, 20832`)

---

## 1. Kali Tool & Command Executed

* **Tool:** Python 3 `KafkaProducer` (`python3-kafka` on Kali Linux)
* **Spoofed Sequence:** `tds = 2150.0 → 2450.0 → 2800.0 ppm` (`> 1200.0 ppm` limit while keeping `val_ph = 7.3` normal).

---

## 2. Live Architecture Detection (`objective3_audit.db`)

| Architecture Layer | Evidence / Output Captured (`OBJ12_kali_tds_node_00083`–`00085`, `id=20822, 20827, 20832`) |
|---|---|
| **Layer 1 (Kafka + NIC)** | Received `kali_tds_node` with `val_ph = 7.3`, **`val_tds = 2800.0`**, `is_out_of_bounds = 1`. |
| **Layer 2 — Engine A (Physics)** | **`state = "CRITICAL_FDI"`**, `is_anomaly = true`, `is_fault = false`, **`triggered_rules = ["TDS_CONTAMINATION"]`**, `recommended_action = "SDN_DROP"`. |
| **Layer 2 — Engine B & C** | Engine B `L2_DNS_MITM_DETECTED` (`L2_ARP_FLOOD`, `VOLUMETRIC_DOS_BURST`); Engine C `iso_outlier = true` (`0.9942–0.9997`). |
| **Layer 3–5 (Fusion, Trust & PEP)** | **`fused_verdict = "CRITICAL_FDI"`**, `fused_risk = 1.0`, `trust_score: 0.3 → 0.0`, `L2`, `PASSED_L2_APPROVAL_GATE`, `SDN_DROP_BLOCK`, `BLOCK`, `AWAITING_L2_APPROVAL`. |
| **Layer 6 (Grafana & AuditDB)** | Confirmed rows `id = 20822, 20827, 20832` (`OBJ12_kali_tds_node_00083`–`00085`) in `objective3_audit.db` and Grafana Layer 4/5 table. |

---

## 3. Tagged Visual Evidence

* **Figure K6.1 — Kali Linux Terminal Sending Spoofed TDS Contamination (`2150 → 2450 → 2800 ppm`):**  
  ![Figure K6.1: Kali TDS Terminal](kali_evidence_images/Kali_Attack6_Fig6_1_TDS_Terminal.png)

* **Figure K6.2 — Live Grafana Dashboard Showing `OBJ12_kali_tds_node` (`CRITICAL_FDI`, `risk = 1`, `L2`, `BLOCK`):**  
  ![Figure K6.2: Grafana TDS Live](kali_evidence_images/Kali_Attack6_Fig6_2_Grafana_TDS.jpg)

* **Figure K6.3 — AuditDB Proof for `OBJ12_kali_tds_node_00085` (`id = 20832`, `TDS_CONTAMINATION`):**  
  ![Figure K6.3: AuditDB TDS 85](kali_evidence_images/Kali_Attack6_Fig6_3_AuditDB_85.jpg)

* **Figure K6.4 — AuditDB Proof for `OBJ12_kali_tds_node_00083`–`00084` (`id = 20822, 20827`, `trust: 0.3 → 0.0`):**  
  ![Figure K6.4: AuditDB TDS 83 and 84](kali_evidence_images/Kali_Attack6_Fig6_4_AuditDB_83_84.jpg)

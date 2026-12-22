# Kali Linux VM Attack Validation — Attack 3: SQL Injection Payload (`MALFORMED_INJECTION_SQLI` + Multi-Hash)

**Date:** `2026-12-11 16:22–16:24 IST (10:52–10:53 UTC)`  
**Attacker Environment:** Kali Linux VM (`10.0.2.15` via VirtualBox NAT → `192.168.0.32`)  
**Target:** `192.168.0.21:9092` (`city.telemetry.semantic`, `source_id = kali_sqli_probe`, `vGW-3`)  
**Session ID:** `obj1_obj2_live` (`OBJ12_kali_sqli_probe_00015`–`00016`, `id=20258, 20263`)

---

## 1. Kali Tool & Command Executed

* **Tool:** Python 3 `KafkaProducer` (`python3-kafka` installed on Kali Linux)
* **Payload (`124 bytes`):**
  `SELECT * FROM users WHERE id='2' OR '1'='1'; DROP TABLE telemetry; -- UNION SELECT username, password FROM admin_credentials`

---

## 2. Live Architecture Detection (`objective3_audit.db`)

| Architecture Layer | Evidence / Output Captured (`OBJ12_kali_sqli_probe_00015`–`00016`, `id=20258, 20263`) |
|---|---|
| **Layer 1 (Kafka + NIC)** | Received `kali_sqli_probe` with `payload_sample` (`124 bytes`), `val_ph = 7.1`, `val_tds = 420.0`. |
| **Layer 2 — Engine A (Physics)** | `state = "NORMAL"` (physical chemistry within normal bounds). |
| **Layer 2 — Engine B (Multi-Hash)** | `triggered_rules = ["VOLUMETRIC_DOS_BURST", "MULTIHASH_MALFORMED_INJECTION_SQLI"]`. Multi-Hash (`valid_hashes = 3`, `hash_confidence = 1.0`): **`ctph = 0.9016`**, **`nilsimsa = 0.9375`**, **`tlsh_q = 0.7812`** → **`fused_similarity = 0.8721`**, **`matched_signature = "MALFORMED_INJECTION_SQLI"` (`is_match = true`)**. |
| **Layer 2 — Engine C (Hybrid ML)** | `iso_outlier = true`, `is_anomaly = true` (`0.9729–0.9977`). |
| **Layer 3–5 (Fusion, Trust & PEP)** | `fused_risk = 1.0`, `trust_score = 0.0`, `L2`, `PASSED_L2_APPROVAL_GATE`, `SDN_DROP_BLOCK`, `BLOCK`, `AWAITING_L2_APPROVAL`. |
| **Layer 6 (Grafana & AuditDB)** | Confirmed rows `id = 20258, 20263, 20268` in `objective3_audit.db` and Grafana Layer 4/5 table (`kali_sqli_probe`). |

---

## 3. Tagged Visual Evidence

* **Figure K3.1 — Installing `python3-kafka` on Kali Linux:**  
  ![Figure K3.1: Kali python3-kafka Install](kali_evidence_images/Kali_Attack3_Fig3_1_Apt_Kafka.jpg)

* **Figure K3.2 — Kali Linux Terminal Sending Mutated SQLi Payload (`1/3..3/3`):**  
  ![Figure K3.2: Kali SQLi Terminal](kali_evidence_images/Kali_Attack3_Fig3_2_SQLi_Terminal.jpg)

* **Figure K3.3 — AuditDB Proof Showing Multi-Hash Match (`MALFORMED_INJECTION_SQLI`, `fused_similarity = 0.8721`):**  
  ![Figure K3.3: AuditDB SQLi Match](kali_evidence_images/Kali_Attack3_Fig3_3_AuditDB_SQLi_Match.jpg)

* **Figure K3.4 — Live Grafana Dashboard Showing `OBJ12_kali_sqli_probe` (`L2`, `SDN_DROP_BLOCK`, `BLOCK`):**  
  ![Figure K3.4: Grafana SQLi Live](kali_evidence_images/Kali_Attack3_Fig3_4_Grafana_SQLi.jpg)

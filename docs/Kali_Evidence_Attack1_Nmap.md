# Kali Linux VM Attack Validation — Attack 1: High-Rate Port & Service Reconnaissance (`nmap`)

**Date:** `2026-12-11 15:58 IST (10:28–10:29 UTC)`  
**Attacker Environment:** Kali Linux VM (`10.0.2.15` via VirtualBox NAT → `192.168.0.32`)  
**Target:** `192.168.0.21` (`eno1` live NIC, `vGW-3`)  
**Session ID:** `obj1_obj2_live` (`NIC_ENO1_00286`–`00305`)

---

## 1. Kali Tool & Command Executed

* **Tool:** `Nmap 7.99` (Kali Linux)
* **Command:**
  ```bash
  nmap -sT -Pn --min-rate 1500 -p 1-15000 192.168.0.21
  ```
* **Observed Target Exposure:** Discovered open TCP ports on `192.168.0.21` including `22` (ssh), `80` (http), `1883` (mqtt), `1884`, `3005`, `5432` (postgresql), `5672` (amqp), `8080`, `8081`, `8090`, `8123`, `8500`, and `8883` (secure-mqtt).

---

## 2. Live Architecture Detection (`objective3_audit.db`)

| Architecture Layer | Evidence / Output Captured (`NIC_ENO1_00303`–`00305`, `id=20084–20086`) |
|---|---|
| **Layer 1 (Live `eno1` NIC)** | `pkt_rate = 240.67–337.74 pkt/s`, `byte_rate = 295,527.98–410,274.26 B/s` (`> 250 KB/s`), `arp_pkt_rate = 8.56–9.33 /s`. |
| **Layer 2 — Engine A (Physics)** | `state = "NORMAL"` (physical telemetry unaffected). |
| **Layer 2 — Engine B (Protocol/L2)** | `state = "DOS_BURST_DETECTED"`, `severity = 0.9`, `triggered_rules = ["VOLUMETRIC_DOS_BURST"]`. |
| **Layer 2 — Engine C (Hybrid ML)** | `iso_outlier = true` across all 3 windows (`MITM 0.9366` / `MALFORMED_INJECTION 0.9521` / `UNKNOWN_ZERO_DAY 0.7665`). |
| **Layer 3 (Fusion & Chain)** | Dual-agent consensus: `agreeing_agents = 2` (`["EngineB", "EngineC"]`), `fused_verdict = "DOS_FLOOD"`, `fused_risk = 1.0`, `incident_chain_id = "CHAIN-vGW-3-0002"`. |
| **Layer 4–5 (Trust & PEP)** | `trust_score = 0.0`, `autonomy_level = "L2"`, `policy_check = "PASSED_L2_APPROVAL_GATE"`, `recommended_action = "SDN_DROP_BLOCK"`, `pep_status = "AWAITING_L2_APPROVAL"` (`0.018–0.022 ms`). |
| **Layer 6 (Grafana & AuditDB)** | Live rows `NIC_ENO1_00286`–`00305` visible in Grafana Layer 4/5 table (`source_id = 192.168.0.21`, `vGW-3`). |

---

## 3. Tagged Visual Evidence

* **Figure K1.1 — Kali Linux `nmap -sT -Pn --min-rate 1500 -p 1-15000 192.168.0.21` Output:**  
  ![Figure K1.1: Kali Nmap Scan](kali_evidence_images/Kali_Attack1_Fig1_1_Nmap_Terminal.jpg)

* **Figure K1.2 — Live Grafana Dashboard Showing `NIC_ENO1_00286`–`00287` (`DOS_FLOOD`, `risk = 1`, `L2`, `SDN_DROP_BLOCK`):**  
  ![Figure K1.2: Grafana Live Nmap Detection](kali_evidence_images/Kali_Attack1_Fig1_2_Grafana_Live.jpg)

* **Figure K1.3 — AuditDB Query Proof for `NIC_ENO1_00338` (`id = 20164`, `byte_rate = 299.3 KB/s`, `iso_outlier = true`):**  
  ![Figure K1.3: AuditDB NIC_ENO1_00338](kali_evidence_images/Kali_Attack1_Fig1_3_AuditDB_338.jpg)

* **Figure K1.4 — AuditDB Query Proof for `NIC_ENO1_00337` (`id = 20161`) & `NIC_ENO1_00336` (`id = 20158`):**  
  ![Figure K1.4: AuditDB NIC_ENO1_00336_337](kali_evidence_images/Kali_Attack1_Fig1_4_AuditDB_336_337.jpg)

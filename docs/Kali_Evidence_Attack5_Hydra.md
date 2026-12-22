# Kali Linux VM Attack Validation — Attack 5: SSH Credential Brute Force (`hydra`)

**Date:** `2026-12-11 16:50–16:52 IST (11:20 UTC)`  
**Attacker Environment:** Kali Linux VM (`10.0.2.15` via VirtualBox NAT → `192.168.0.32`)  
**Target:** `192.168.0.21:22` (`eno1` live NIC, `vGW-3`)  
**Session ID:** `obj1_obj2_live` (`NIC_ENO1_00053`–`00055`, `id=20695, 20700, 20705`)

---

## 1. Kali Tool & Command Executed

* **Tool:** `Hydra v9.7` (Kali Linux)
* **Command:**
  ```bash
  printf "p%s\n" {1..40} > /tmp/p && hydra -l test -P /tmp/p -t 8 ssh://192.168.0.21
  ```
* **Execution Summary:** `8 tasks, 40 login tries` executed against `ssh://192.168.0.21:22/`.

---

## 2. Live Architecture Detection (`objective3_audit.db`)

| Architecture Layer | Evidence / Output Captured (`NIC_ENO1_00053`–`00055`, `id=20695, 20700, 20705`) |
|---|---|
| **Layer 1 (Live `eno1` NIC)** | `pkt_rate = 278.5–473.95 pkt/s`, `byte_rate = 325.3–408.6 KB/s`, `arp_pkt_rate = 8.51–10.54 /s`. |
| **Layer 2 — Engine A (Physics)** | `state = "NORMAL"` (physical telemetry unaffected). |
| **Layer 2 — Engine B (Protocol/L2)** | `00053`: `DOS_BURST_DETECTED` (`VOLUMETRIC_DOS_BURST`); `00054–00055`: `L2_DNS_MITM_DETECTED` (`L2_ARP_FLOOD`, `VOLUMETRIC_DOS_BURST`, `severity = 0.9`). |
| **Layer 2 — Engine C (Hybrid ML)** | `iso_outlier = true`, `is_anomaly = true` (`0.9938–0.996`). |
| **Layer 3–5 (Fusion, Trust & PEP)** | `fused_verdict = DOS_FLOOD / L2_DNS_MITM`, `fused_risk = 1.0`, `trust_score = 0.0`, `L2`, `PASSED_L2_APPROVAL_GATE`, `SDN_DROP_BLOCK`, `AWAITING_L2_APPROVAL`. |
| **Layer 6 (Grafana & AuditDB)** | Confirmed rows `id = 20695, 20700, 20705` (`NIC_ENO1_00053`–`00055`) in `objective3_audit.db` and Grafana Layer 4/5 table. |

---

## 3. Tagged Visual Evidence

* **Figure K5.1 — Kali Linux `hydra` Executing 40 Concurrent SSH Login Attempts (`-t 8`):**  
  ![Figure K5.1: Kali Hydra Terminal](kali_evidence_images/Kali_Attack5_Fig5_1_Hydra_Terminal.png)

* **Figure K5.2 — Live Grafana Dashboard Showing `NIC_ENO1_00054` (`risk = 1`, `L2`, `BLOCK`):**  
  ![Figure K5.2: Grafana Live Hydra Detection](kali_evidence_images/Kali_Attack5_Fig5_2_Grafana_Hydra.jpg)

* **Figure K5.3 — AuditDB Proof for `NIC_ENO1_00055` (`id = 20705`):**  
  ![Figure K5.3: AuditDB NIC_ENO1_00055](kali_evidence_images/Kali_Attack5_Fig5_3_AuditDB_55.jpg)

* **Figure K5.4 — AuditDB Proof for `NIC_ENO1_00054` (`id = 20700`) & `00053` (`id = 20695`):**  
  ![Figure K5.4: AuditDB NIC_ENO1_00053_54](kali_evidence_images/Kali_Attack5_Fig5_4_AuditDB_53_54.jpg)

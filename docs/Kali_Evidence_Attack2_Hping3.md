# Kali Linux VM Attack Validation — Attack 2: Volumetric TCP/SYN Flood (`hping3`)

**Date:** `2026-12-11 16:08–16:10 IST (10:37–10:38 UTC)`  
**Attacker Environment:** Kali Linux VM (`10.0.2.15` via VirtualBox NAT → `192.168.0.32`)  
**Target:** `192.168.0.21:1883` (`eno1` live NIC, `vGW-3`)  
**Session ID:** `obj1_obj2_live` (`NIC_ENO1_00348`–`00350`, `id=20185, 20187, 20189`)

---

## 1. Kali Tool & Command Executed

* **Tool:** `hping3` (Kali Linux)
* **Command:**
  ```bash
  sudo timeout 12s hping3 -S -p 1883 --flood 192.168.0.21
  ```
* **Observed Packet Emission:** `53,040 packets transmitted` over 12 seconds (~4,420 packets/sec) targeting MQTT port `1883`.

---

## 2. Live Architecture Detection (`objective3_audit.db`)

| Architecture Layer | Evidence / Output Captured (`NIC_ENO1_00348`–`00350`) |
|---|---|
| **Layer 1 (Live `eno1` NIC)** | Peak window `NIC_ENO1_00349` (`id=20187`): **`pkt_rate = 1,813.91 pkt/s`**, **`byte_rate = 467,873.11 B/s`**, `arp_pkt_rate = 8.95 /s`; `00348` (`588.48 pkt/s`, `361.3 KB/s`), `00350` (`294.99 pkt/s`, `330.5 KB/s`). |
| **Layer 2 — Engine A (Physics)** | `state = "NORMAL"` (physical telemetry unaffected). |
| **Layer 2 — Engine B (Protocol/L2)** | `state = "DOS_BURST_DETECTED"`, `severity = 0.9`, `triggered_rules = ["VOLUMETRIC_DOS_BURST"]`. |
| **Layer 2 — Engine C (Hybrid ML)** | `iso_outlier = true` (`confidence = 0.9955–0.9973`). |
| **Layer 3 (Fusion & Chain)** | Dual-agent consensus: `agreeing_agents = 2` (`["EngineB", "EngineC"]`), `fused_verdict = "DOS_FLOOD"`, `fused_risk = 1.0`. |
| **Layer 4–5 (Trust & PEP)** | `trust_score = 0.0`, `autonomy_level = "L2"`, `policy_check = "PASSED_L2_APPROVAL_GATE"`, `recommended_action = "SDN_DROP_BLOCK"`, `pep_status = "AWAITING_L2_APPROVAL"`. |
| **Layer 6 (Grafana & AuditDB)** | Confirmed rows `id = 20185, 20187, 20189` (`NIC_ENO1_00348`–`00350`) in `objective3_audit.db` and Grafana Layer 4/5 table. |

---

## 3. Tagged Visual Evidence

* **Figure K2.1 — Kali Linux `hping3 -S -p 1883 --flood 192.168.0.21` (`53,040` Packets Transmitted):**  
  ![Figure K2.1: Kali hping3 Flood](kali_evidence_images/Kali_Attack2_Fig2_1_Hping3_Terminal.png)

* **Figure K2.2 — Live Grafana Dashboard Showing `NIC_ENO1_00348`–`00350` (`DOS_FLOOD`, `risk = 1`, `L2`, `BLOCK`):**  
  ![Figure K2.2: Grafana Live hping3 Detection](kali_evidence_images/Kali_Attack2_Fig2_2_Grafana_Live.jpg)

* **Figure K2.3 — AuditDB Proof for `NIC_ENO1_00350` (`id = 20189`):**  
  ![Figure K2.3: AuditDB NIC_ENO1_00350](kali_evidence_images/Kali_Attack2_Fig2_3_AuditDB_350.jpg)

* **Figure K2.4 — AuditDB Proof for `NIC_ENO1_00349` (`id = 20187`, `pkt_rate = 1,813.91/s`) & `00348` (`id = 20185`):**  
  ![Figure K2.4: AuditDB NIC_ENO1_00348_349](kali_evidence_images/Kali_Attack2_Fig2_4_AuditDB_348_349.jpg)

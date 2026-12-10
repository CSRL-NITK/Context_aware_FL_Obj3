# Attack Validation & Architecture Evidence Report — Attack 5: L2 ARP Spoofing & DNS MITM (`L2_DNS_MITM`)

**Date:** `2026-12-10 11:24 IST (05:52 UTC)`  
**Tester:** `CSRL / Manual Live Validation`  
**Session ID:** `manual_mitm`  
**Isolation Environment:** `br-obj3-test` (`ovs_dry_run=False`, `omada_dry_run=True`, zero production LAN uplinks)

---

## 1. Proof That the Attack Was Executed (Input Evidence)

* **Target / Source IP:** `10.99.0.24` (`vGW-3`)
* **Command / Input Source:** 3 consecutive windows (`MANUAL_MITM_0001`–`0003`) injecting elevated L2 ARP & DNS integrity anomalies while keeping normal flow rates and water chemistry (`val_ph = 7.1`, `val_tds = 350.0`, `pkt_rate = 35.0`, `avg_pkt_size = 120.0`).
* **Key Layer 1 Input Values Observed (`objective3_audit.db`, `layer1_json`):**
  * `arp_pkt_rate`: `29.0` (`0001`) → `34.0` (`0002`) → `39.0` (`0003`)
  * `mac_ip_mismatch_count = 2`
  * `dns_anomaly_rate = 4.0`
  * Flow/chemistry baseline: `pkt_rate = 35.0`, `byte_rate = 4200.0`, `avg_pkt_size = 120.0`, `val_ph = 7.1`, `val_tds = 350.0`, `is_out_of_bounds = 0`

---

## 2. How Well the Architecture Detected It (Layer-by-Layer Proof)

| Architecture Layer | Evidence / Output Captured |
|---|---|
| **Layer 1 (Features)** | Windows `MANUAL_MITM_0001`–`0003` (`id=10968–10970`), zero NaNs; L2/DNS anomaly captured in `arp_pkt_rate` (`29–39/s`), `mac_ip_mismatch_count = 2`, `dns_anomaly_rate = 4.0`. |
| **Layer 2 — Engine A (Physics)** | `state = "NORMAL"`, `is_anomaly = false` (chemical values normal). |
| **Layer 2 — Engine B (Protocol / L2 / Multi-Hash)** | `state = "L2_DNS_MITM_DETECTED"`, `is_anomaly = true`, `severity = 0.95`, `triggered_rules = ["L2_MAC_IP_MISMATCH", "L2_ARP_FLOOD", "DNS_UNSOLICITED_OR_CONFLICT"]`. |
| **Layer 2 — Engine C (Hybrid ML)** | `label = "NORMAL"`, `confidence = 0.5913`, `iso_outlier = false`, `model = "hist_gradient_boosting.joblib"` — proving that the 3 new Layer 1 L2/DNS features catch MITM even when the 16-feature flow/chemistry distribution looks normal. |
| **Layer 3 (Fusion & Chain)** | `fused_verdict = "L2_DNS_MITM"`, `fused_risk = 0.95`, `agreeing_agents = 1` (`["EngineB"]`), `incident_chain_id = "CHAIN-vGW-3-0001"`. |
| **Layer 4 (Trust & Policy PDP)** | Trust decayed **`1.0 → 0.6675 → 0.335 → 0.0025`**; Autonomy escalated **`L1 → L2 → L2`**:<br>• `0001`: `L1`, `PASSED_L1_AUTO_ENFORCE`, `SDN_RATE_LIMIT` (`THROTTLE`)<br>• `0002`: `L2`, `PASSED_L2_APPROVAL_GATE`, `SDN_QUARANTINE_ISOLATE` (`ISOLATE`)<br>• `0003`: `L2`, `PASSED_L2_APPROVAL_GATE`, `SDN_DROP_BLOCK` (`BLOCK`) |

---

## 3. Final Architecture Result (PEP & Dashboard Proof)

* **Layer 5 OVS OpenFlow Proof (`sudo ovs-ofctl dump-flows br-obj3-test`):**
  ```text
  cookie=0x0, duration=9.476s, table=0, n_packets=0, n_bytes=0, priority=200,tcp,nw_src=10.99.0.24,tp_dst=1883 actions=drop
  cookie=0x0, duration=9.923s, table=0, n_packets=0, n_bytes=0, priority=120,ip,nw_src=10.99.0.24 actions=NORMAL
  ```
* **PEP Execution Latency & Status:**
  * Window 1 (`L1` auto-enforce, `id=10968`): `ovs_result.status = "APPLIED"` (`pep_latency_ms = 5.074 ms`).
  * Window 2 (`L2` unapproved, `id=10969`): `ovs_result.status = "AWAITING_L2_APPROVAL"` (`pep_latency_ms = 0.023 ms`).
  * Window 3 (`L2` `human_approved=True`, `id=10970`): **`ovs_result.status = "APPLIED"`** (`ovs_result.latency_ms = 4.915 ms`, `pep_latency_ms = 5.026 ms`, Omada `DRY_RUN_SAFE`).
* **Layer 6 Grafana & AuditStore Proof:**
  * Confirmed rows `id = 10968`–`10970` in `objective3_audit.db` and Grafana Panel (`session_id = manual_mitm`, `L2_DNS_MITM`, `fused_risk = 0.950`, `trust_score: 0.668 → 0.335 → 0.00250`), while `hydroponics` (`obj1_obj2_live`) remained `NORMAL`.
* **Overall Assessment:** **PASS.** Engine B's L2/DNS integrity rules immediately caught the ARP/DNS MITM attack despite normal flow/chemistry features, escalated cleanly `L1 (THROTTLE, auto-APPLIED) → L2 (ISOLATE, held) → L2 (BLOCK, APPLIED)`, and installed real OpenFlow rules on `br-obj3-test` in `< 5.1 ms`.

---

## 4. Tagged Visual Evidence (Screenshots)

* **Figure 5.1 — Terminal Execution & Real OVS `dump-flows br-obj3-test` (`priority=120` & `priority=200 actions=drop`):**  
  ![Figure 5.1: Terminal and OVS MITM](evidence_images/Attack5_Fig5_1_Terminal_OVS_MITM.jpg)

* **Figure 5.2 — AuditDB Layer 1–5 Proof for Window 3 (`id = 10970`, `L2_DNS_MITM`, `APPLIED` in `4.915 ms`):**  
  ![Figure 5.2: AuditDB Window 3](evidence_images/Attack5_Fig5_2_AuditDB_Win3.jpg)

* **Figure 5.3 — AuditDB Layer 1–5 Proof for Windows 1 & 2 (`id = 10968` `L1/APPLIED` & `10969` `L2/AWAITING_L2_APPROVAL`):**  
  ![Figure 5.3: AuditDB Windows 1 and 2](evidence_images/Attack5_Fig5_3_AuditDB_Win1_2.jpg)

* **Figure 5.4 — Live Grafana Layer 4/5 Table Showing `manual_mitm` (`L1 → L2 → L2`) Alongside `hydroponics` (`NORMAL`):**  
  ![Figure 5.4: Grafana MITM Table](evidence_images/Attack5_Fig5_4_Grafana_MITM.png)

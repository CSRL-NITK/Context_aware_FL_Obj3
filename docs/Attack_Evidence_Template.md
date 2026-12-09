# Attack Validation & Architecture Evidence Report — `<ATTACK_NAME>`

**Date:** `YYYY-MM-DD HH:MM`  
**Tester:** `<Your Name>`  
**Session ID:** `<e.g., manual_fdi>`  
**Isolation Environment:** `br-obj3-test` (`ovs_dry_run=False`, `omada_dry_run=True`, zero physical uplinks)

---

## 1. Proof That the Attack Was Executed (Input Evidence)
Capture the exact command/script snippet and the raw Layer 1 input window(s) that prove the attack traffic/payload was injected into the isolated testbed:
* **Target / Synthetic Source IP:** `<e.g., 10.99.0.11>` (`vGW-1`)
* **Command / Input Source:** `<e.g., held-out Class 1 slice from master_dataset_v5.csv / Scapy ARP-DNS PCAP>`
* **Key Layer 1 Input Values Observed:**
  * `pkt_rate`: `<...>` | `byte_rate`: `<...>` | `val_ph`: `<...>` | `val_tds`: `<...>`
  * `arp_pkt_rate`: `<...>` | `mac_ip_mismatch_count`: `<...>` | `dns_anomaly_rate`: `<...>`
  * `payload_sample` *(if applicable)*: `<...>`

---

## 2. How Well the Architecture Detected It (Layer-by-Layer Proof)

| Architecture Layer | Evidence / Output Captured |
|---|---|
| **Layer 1 (Features)** | Window IDs: `<MANUAL_..._01..03>`, zero NaNs, anomalies reflected in `<feature names>` |
| **Layer 2 — Engine A (Physics)** | `state`: `<NORMAL / CRITICAL_FDI / SENSOR_FAULT_SUSPECTED>`, `triggered_rules`: `<...>` |
| **Layer 2 — Engine B (Protocol / L2 / Multi-Hash)** | `state`: `<...>`, `triggered_rules`: `<...>`, Multi-Hash `is_match`: `<True/False>`, `fused_similarity`: `<...>` |
| **Layer 2 — Engine C (Hybrid ML)** | `label`: `<...>`, `confidence`: `<...>`, `iso_outlier`: `<True/False>` |
| **Layer 3 (Fusion & Chain)** | `fused_verdict`: `<...>`, `fused_risk`: `<...>`, `agreeing_agents`: `<...>`, `incident_chain_id`: `<...>` |
| **Layer 4 (Trust & Policy PDP)** | `trust_score` progression: `[<w1>, <w2>, <w3>]`, `autonomy_level`: `<L0/L1/L2>`, `policy_check`: `<...>`, `recommended_action`: `<...>` |

---

## 3. Final Architecture Result (PEP & Dashboard Proof)
Paste the exact outputs from `br-obj3-test` and Grafana/AuditStore:

* **Layer 5 OVS OpenFlow Proof (`sudo ovs-ofctl dump-flows br-obj3-test`):**
  ```text
  <paste exact cookie/priority/actions=drop line here, or confirm NO drop for SENSOR_FAULT>
  ```
* **PEP Execution Latency & Status:** `ovs_status = <APPLIED / MAINTENANCE_TICKET_ONLY>`, `pep_latency_ms = <...> ms`, `omada_status = DRY_RUN_SAFE`
* **Layer 6 Grafana & AuditStore Proof:**
  * Confirmed row(s) in Grafana Panel 7 (`http://192.168.0.21:8500/` / `:3005`) for `session_id = <...>`.
  * Analyst Feedback submitted: `<CONFIRM_ATTACK / CONFIRM_FAULT>` (`window_id = <...>`).
* **Overall Assessment:** `<e.g., Detected on Window 1 with 2 agreeing agents; Trust decayed 1.0 -> 0.30; L2 SDN_DROP_BLOCK applied in 37 ms with zero impact on production LAN.>`

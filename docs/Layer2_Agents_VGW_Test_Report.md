# Layer 2 — Virtual Gateways & 3 Detection Agents Test Report

**Date:** 2026-12-07  
**Host Tested:** `192.168.0.21` (`cse-dept-HP`)  
**Status:** PASS (3/3 Layer 2 unit/integration tests passed in `0.242s`)

---

## 1. Test Execution Summary
* **Command:** `cd /home/cse-dept/objective3_security && python3 -m unittest tests/test_layer2_agents.py -v`
* **Result:** **Ran 3 tests in 0.242s — OK**

| Test Case | Scenario Tested | Observed Outputs | Result |
|---|---|---|---|
| `test_vgw_routing_and_normal` | `source_id="192.168.0.49"` (Arduino), normal water & low-rate baseline | `vgw_id="vGW-1"`, Engine A=`NORMAL`, Engine B=`NORMAL` (`is_anomaly=False`), Engine C=`MALFORMED_INJECTION` (`conf=0.7733` — demonstrates why Layer 3 Fusion/Trust hysteresis is needed for single low-confidence ML blips) | **PASS** |
| `test_sensor_fault_vs_fdi` | (1) `192.168.0.30` with `val_ph=0.0` (rail fault); (2) `192.168.0.48` with `val_ph=10.8, ph_delta=3.5` (FDI) | (1) `vgw_id="vGW-2"`, Engine A=`SENSOR_FAULT_SUSPECTED` (`MAINTENANCE_ALERT`); (2) Engine A=`CRITICAL_FDI` (`SDN_DROP`) | **PASS** |
| `test_l2_arp_dns_mitm_and_dos` | (1) `192.168.0.21` with `arp_pkt_rate=18.0, mac_ip_mismatch_count=2, dns_anomaly_rate=3.0`; (2) `192.168.0.50` with `pkt_rate=2400.0, byte_rate=520000.0, iat_mean_ms=0.4` | (1) `vgw_id="vGW-3"`, Engine B=`L2_DNS_MITM_DETECTED` (`['L2_MAC_IP_MISMATCH', 'L2_ARP_FLOOD', 'DNS_UNSOLICITED_OR_CONFLICT']`); (2) Engine B=`DOS_BURST_DETECTED`, Engine C=`DOS_FLOOD` (`is_anomaly=True`) | **PASS** |


## 2. Confidence-Aware Multi-Hash Verification (`test_layer2_3_multihash_chain.py`)
* **Command:** `cd /home/cse-dept/objective3_security && python3 -m unittest tests/test_layer2_3_multihash_chain.py -v`
* **Observed Outputs:**
  * **Short telemetry (`"7.32"`, `4` bytes):** `valid_hashes = 0`, `hash_confidence = 0.0`, `matched_signature = 'NONE_ABSTAIN_SHORT_PAYLOAD'`, `is_match = False` — **PASS**.
  * **Mutated backdoor shell (`108` bytes, IP/port changed from `10.0.0.99:4444` to `192.168.0.99:5555`):** `valid_hashes = 3`, `hash_confidence = 1.0`, `ctph = 0.6161`, `nilsimsa = 0.8438`, `tlsh_q = 0.5625`, **`fused_similarity = 0.6770`**, `matched_signature = 'MALWARE_BACKDOOR_SHELL'`, `is_match = True` — **PASS**.

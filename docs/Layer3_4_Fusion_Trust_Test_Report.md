# Layers 3 & 4 — Alert Fusion, Trust & Decision Engine Test Report

**Date:** 2026-12-07  
**Host Tested:** `192.168.0.21` (`cse-dept-HP`)  
**Status:** PASS (3/3 tests passed in `0.000s`)

---

## 1. Test Execution Summary
* **Command:** `cd /home/cse-dept/objective3_security && python3 -m unittest tests/test_layer3_4_controller.py -v`
* **Result:** **Ran 3 tests in 0.000s — OK**

## 2. Observed Test Cases & Calculated Values

| Test Case | Input Scenario | `fused_verdict` | `fused_risk` | `trust_score` | `decision_action` |
|---|---|---|---|---|---|
| `test_low_conf_ml_blip_does_not_block` | Single low-conf ML blip (`0.77`) while Engines A & B report `NORMAL` | `NORMAL` | `0.2772` | `1.0` | `ALLOW` |
| `test_sensor_fault_maintenance_only` | Engine A `SENSOR_FAULT_SUSPECTED` + Engine C `SENSOR_FAULT` (`0.99`), Engine B `NORMAL` | `MAINTENANCE_FAULT` | `0.10` | `1.0` | `MAINTENANCE_ALERT` |
| `test_mitm_escalation_and_recovery` | Sustained Engine B `L2_DNS_MITM_DETECTED` (`severity=0.95`) over 3 windows, then 1 normal window | `L2_DNS_MITM` | `0.95` | Window 1: `0.6675`<br>Window 2: `0.3350`<br>Window 3: `0.0025`<br>Window 4 (Normal): `0.0425` | `THROTTLE`<br>`ISOLATE`<br>`BLOCK`<br>(Trust recovers) |


## 3. Incident Chain Correlation Verification (`test_multi_stage_incident_chain_in_layer3`)
* **Scenario:** Two-stage progression from `192.168.0.48` (`vGW-1`): Stage 1 = `L2_DNS_MITM`, Stage 2 = mutated `MALWARE_BACKDOOR_SHELL` payload (`108` bytes).
* **Observed Output:**
  * `incident_chain_id`: **`CHAIN-vGW-1-0001`**
  * `chain_length`: **`2`**, `chain_stages`: **`['L2_DNS_MITM', 'MALWARE_BACKDOOR_SHELL']`**
  * `fused_verdict`: **`MALWARE_BACKDOOR_SHELL`**, `fused_risk`: **`1.0`**, `agreeing_agents`: **`2`** (`['EngineB', 'EngineC']`), `trust_score`: **`0.3`**, `decision_action`: **`BLOCK`** — **PASS**.

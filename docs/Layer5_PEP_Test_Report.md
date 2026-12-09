# Layer 5 — Policy Enforcement Point (PEP) Test Report

**Date:** 2026-12-07  
**Hosts Tested:** `192.168.0.21` (OVS `3.3.9`) + `192.168.0.25:8043` (Omada `5.15.20.19`)  
**Status:** PASS (Unit tests + Live isolated OVS OpenFlow rule injection verified)

---

## 1. Automated Unit Suite (`test_layer5_pep.py`)
* **Command:** `cd /home/cse-dept/objective3_security && python3 -m unittest tests/test_layer5_pep.py -v`
* **Result:** **Ran 1 test in 0.063s — OK**
* **Observed Outputs:**
  * Omada reachability check: `{'reachable': True, 'controllerVer': '5.15.20.19', 'omadacId': '654876d2eb11979614e2ae2da932fe9a'}`
  * `MAINTENANCE_ALERT`: `ovs_result.status == 'MAINTENANCE_TICKET_ONLY'`, `executed == False`
  * `BLOCK` (dry-run): `ovs_result.status == 'DRY_RUN'`, `omada_result.status == 'DRY_RUN_SAFE'`

## 2. Live Isolated OVS OpenFlow Enforcement Test (`br-obj3-test`)
* **Procedure:** Created isolated zero-port bridge `br-obj3-test` (`ovs-vsctl --may-exist add-br br-obj3-test`), executed `PEPEnforcer(bridge='br-obj3-test', ovs_dry_run=False, omada_dry_run=True)` for `10.0.0.99` (`CRITICAL_FDI`, `risk=0.98`, `trust=0.10`, `BLOCK`), inspected flow table via `ovs-ofctl dump-flows br-obj3-test`, and deleted `br-obj3-test`.
* **Observed Outputs:**
  * `ovs_result.status`: **`APPLIED`** (`executed: true`, **`latency_ms: 37.126 ms`**)
  * `pep_latency_ms`: **`37.224 ms`**
  * `omada_result.status`: **`DRY_RUN_SAFE`** (`executed: false`)
  * `ovs-ofctl dump-flows br-obj3-test`:
    ```text
    cookie=0x0, duration=0.013s, table=0, n_packets=0, n_bytes=0, idle_age=0, priority=200,tcp,nw_src=10.0.0.99,tp_dst=1883 actions=drop
    ```

# Stage 0 — Baseline & Hardware Verification Report

**Date:** 2026-12-07  
**Status:** PASS (All Stage 0 checks verified)

---

## 1. Omada Controller Read-Only Inspection (`192.168.0.25:8043`)
* **Command/Method:** Read-only HTTPS API (`GET /api/info`, `POST /api/v2/login`, `GET /api/v2/sites/...`)
* **Observed Result:**
  * Controller `Omada Controller_32FE9A` (`v5.15.20.19`, `omadacId: 654876d2eb11979614e2ae2da932fe9a`) reachable.
  * 9 managed devices discovered (`1` `ER8411` gateway `.10`, `2` `SG3210XHP-M2` switches `.11` and `.15`, `6` `EAP225-Outdoor` APs — 4 connected, 2 disconnected).
  * 21 active clients confirmed on `Default` VLAN 1 (`192.168.0.10/24`), including `cse-dept-HP` (`.21`, Switch `.11` Port 8) and `hydro-vision-01` (`.30`, Switch `.11` Port 1).
  * Switch `.11` `mirrorList: None` and ports `2, 4, 5, 6, 9, 10` free.

## 2. Main Server Verification (`192.168.0.21` — `cse-dept-HP`)
* **SSH & Runtime Check:**
  * Python `3.12.3`, `torch 2.15.0+cpu`, `scikit-learn 1.9.1`, `numpy 1.26.4`, `pandas 3.0.6`, `scapy 2.5.0`, `paho-mqtt 2.1.0` — **PASS**.
  * ONOS REST API (`http://127.0.0.1:8181/onos/v1/devices`) returned `{"devices":[]}` — **PASS (Reachable)**.
  * Open vSwitch (`ovs-vsctl show`) returned `ovs_version: "3.3.9"` — **PASS**.
* **Existing Unit Tests (`python3 -m unittest discover tests/ -v`):**
  * `test_step2_alignment`: `ok` (`439,766` unified events, `181` windows, `MQTT: 351,769 | HTTP: 4,209 | CoAP: 360`)
  * `test_feature_matrix`: `ok` (`181 windows x 19 features`, zero NaNs/Infs, normal pH mean `7.35`)
  * `test_process_rule_engine_and_fault_disambiguation`: `ok`
  * `test_sdn_controller_dry_run`: `ok`
  * **Total:** `4/4` tests passed in `2.894s` — **PASS**.

## 3. Physical Edge FL Client Verification (`192.168.0.30` — `hydro-vision-01`)
* **SSH & Hardware Check:**
  * Hostname/Arch: `hydro-vision-01`, `aarch64 GNU/Linux` (Raspberry Pi kernel `6.18.50+rpt-rpi-2712`)
  * Memory/Disk: `7.9 GiB` total (`6.7 GiB` available), `102 GB` free disk on `/`
  * Network: `eth0` `192.168.0.30/24`, `wlan0` `10.42.0.1/24`
  * Python: `3.13.5` (`numpy 2.2.4`, `requests 2.32.3`)
* **Switch `.11` Connectivity Check (`ping -c 2` from `.30`):**
  * `.30 -> .21`: `2/2` received, `0%` loss, avg RTT `0.488 ms` — **PASS**.
  * `.30 -> .11`: `2/2` received, `0%` loss, avg RTT `1.554 ms` — **PASS**.

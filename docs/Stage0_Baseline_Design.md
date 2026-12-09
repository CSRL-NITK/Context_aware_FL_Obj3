# Stage 0 — Baseline, Hardware Topology & Safety Boundaries (Design)

## 1. Purpose
Stage 0 locks the physical/logical hardware inventory, software runtime baseline, and strict safety boundaries before building or upgrading Layers 1–6 of the Objective 3 Cross-Protocol Water-Treatment Security Architecture (`Architecture_BW.png`).

## 2. Live Network & Hardware Topology (`CSRL` Site)
Inspected read-only via Omada Controller `Omada Controller_32FE9A` (`v5.15.20.19`, `omadacId: 654876d2eb11979614e2ae2da932fe9a`, site `CSRL`, subnet `192.168.0.10/24`, VLAN `1`).

| Role | Hostname / Model | IP Address | MAC / Switch Port | Responsibility in Objective 3 |
|---|---|---|---|---|
| **Omada Controller** | `DESKTOP-14KAR06` (`Omada v5.15.20.19`) | `192.168.0.25:8043` | Switch 2 (`192.168.0.15`) Port 7 | Read-only topology/client visibility; optional `DRY_RUN=True` PEP target via API |
| **Network Gateway** | `ER8411 v1.0` (fw `1.2.1`) | `192.168.0.10` | `DC-62-79-B7-40-30` (WAN4: `10.100.13.210`) | L3 gateway for `192.168.0.0/24`; IPS currently disabled |
| **Switch 1 (Tap / Edge)** | `SG3210XHP-M2 v3.0` (fw `3.0.0`) | `192.168.0.11` | `78-20-51-41-2A-74` (Ports `2,4,5,6,9,10` free) | **Layer 1 Tap (SPAN/Mirror)** & physical interconnect between `.21` and `.30` |
| **Switch 2 (Lab/Ctrl)** | `SG3210XHP-M2 v3.0` (fw `3.0.0`) | `192.168.0.15` | `F0-09-0D-17-89-D3` | Hosts Omada host (`.25`) and lab desktops (`.13`, `.14`) |
| **Main Security & FL Server** | `cse-dept-HP` (Ubuntu 24.04.5 LTS, i7-12700 20 CPUs, 31 GiB RAM) | `192.168.0.21` | `84-69-93-78-88-3F` on Switch 1 Port 8 | **Layers 1–6 + FL Server + MLflow + Virtual Gateways (`vGW-2`, `vGW-3`) + ONOS/OVS** |
| **Physical Edge FL Client (`vGW-1`)** | `hydro-vision-01` (Raspberry Pi `aarch64`, Debian, 7.9 GiB RAM, 102 GB free) | `192.168.0.30` | `2C-CF-67-57-57-17` on Switch 1 Port 1 | **Physical FL Client (`vGW-1` / Edge Pi)** communicating with FL Server `.21` over Switch `.11` |
| **Field Wi-Fi IoT Sensors** | `arduino-*` (`.16, .23, .49, .50, .51`), `esp32s3-*` (`.47, .48`), `wiz_755430` (`.53`) | `192.168.0.16–.53` | Via `EAP225-Outdoor` APs (`.12, .18, .19, .20`) | Monitored passive data sources (no ML/FL code placed on microcontrollers) |

## 3. Software Baseline
* **`192.168.0.21` (`cse-dept-HP`):**
  * Workspace: `/home/cse-dept/objective3_security/`
  * Python `3.12.3`: `numpy 1.26.4`, `pandas 3.0.6`, `scikit-learn 1.9.1`, `torch 2.15.0+cpu`, `scapy 2.5.0`, `paho-mqtt 2.1.0`
  * SDN Plane: `ONOS 2.7.0` (`http://127.0.0.1:8181/onos/v1/devices`) + `Open vSwitch 3.3.9`
* **`192.168.0.30` (`hydro-vision-01`):**
  * Python `3.13.5`: `numpy 2.2.4`, `requests 2.32.3` (`torch` to be provisioned in Stage/Layer 6 for physical FL client)

## 4. Safety & Isolation Boundaries
1. **No production disruption:** Never launch attack traffic, port blocks, or ACL drops against live `CSRL` lab devices or the `192.168.0.25:8043` Omada Controller.
2. **Omada PEP default:** `DRY_RUN=True` for all Omada API enforcement calls; live OpenFlow enforcement tests run exclusively on an isolated OVS bridge/loopback (`lo` / `127.0.0.1`) on `192.168.0.21`.
3. **Protected attack testing:** All attack simulations are deferred until Layers 1–6 are built, live, and verified, and will then execute only inside the isolated testbed environment.

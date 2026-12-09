# Layer 5 — Policy Enforcement Point (PEP) (Design)

## 1. Overview & Role in Architecture
Layer 5 (`Architecture_BW.png`: **PEP — Policy Enforcement Point**) translates Layer 4 `DecisionEngine` actions (`ALLOW`, `LOG`, `MAINTENANCE_ALERT`, `THROTTLE`, `ISOLATE`, `BLOCK`) into concrete network enforcement across two complementary planes:
1. **Testbed OpenFlow Plane (OVS / ONOS on `192.168.0.21`):** Applies `ovs-ofctl add-flow` rules on an isolated OVS bridge (`br-obj3-test` / `s1`).
2. **Omada Hardware Plane (`192.168.0.25:8043`):** Generates TP-Link Omada v2 API payloads (`cmd/clients/block`, `setting/clients/.../ratelimit`) targeting `ER8411` (`192.168.0.10`) / `SG3210XHP-M2` (`192.168.0.11`), strictly locked to `DRY_RUN_SAFE` (`omada_dry_run=True`) during development/testing so live `CSRL` lab devices are never disrupted.

## 2. Where It Runs & Files
* **Host:** `192.168.0.21` (`cse-dept-HP`, Open vSwitch `3.3.9` + ONOS `2.7.0`) + Omada target `192.168.0.25:8043`.
* **Code Location (`/home/cse-dept/objective3_security/src/actuators/`):**
  * `sdn_controller.py` (`SDNController`)
  * `omada_pep.py` (`OmadaPEPAdapter`)
  * `pep_enforcer.py` (`PEPEnforcer`)
* **Action Audit Log:** `/home/cse-dept/objective3_security/data/metadata/pep_actions.jsonl`

## 3. Action-to-Enforcement Mapping
| Layer 4 `decision_action` | OVS OpenFlow Action | Omada Adapter Action |
|---|---|---|
| `ALLOW` / `LOG` | `NO_OP` | `NO_OP` |
| `MAINTENANCE_ALERT` | `MAINTENANCE_TICKET_ONLY` (`executed=False`) | `NO_OP` (zero network disruption) |
| `THROTTLE` | `priority=120,dl_type=0x0800,nw_src=<IP>,actions=normal` | `setting/clients/<MAC>/ratelimit` (`128 kbps`, `DRY_RUN_SAFE`) |
| `ISOLATE` | `priority=150,dl_type=0x0800,nw_proto=6,tp_dst=1883,nw_src=<IP>,actions=drop` | `cmd/clients/block` (`DRY_RUN_SAFE`) |
| `BLOCK` | `priority=200,dl_type=0x0800,nw_proto=6,tp_dst=1883,nw_src=<IP>,actions=drop` | `cmd/clients/block` (`DRY_RUN_SAFE`) |

## 4. Safety Guards
* Localhost (`127.0.0.1`, `localhost`) is never blocked by `SDNController`.
* Live `ovs-ofctl` execution requires `ovs_dry_run=False` AND `ovs-vsctl br-exists <bridge>` to succeed.
* `OmadaPEPAdapter` verifies `GET https://192.168.0.25:8043/api/info` read-only and never sends mutating `POST` block requests during dry-run testing.

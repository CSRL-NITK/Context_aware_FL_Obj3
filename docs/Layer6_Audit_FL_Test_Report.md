# Layer 6 — Audit Store & Option B Live Federated Learning Test Report

**Date:** 2026-12-07  
**Hosts Tested:** `192.168.0.21` (`cse-dept-HP`) + `192.168.0.30` (`hydro-vision-01`) across Switch `192.168.0.11`  
**Status:** PASS (3 live multi-host `FedAvg` rounds + AuditStore + 12/12 full regression suite verified)

---

## 1. Live Multi-Host Federated Learning (`FedAvg`) Results
* **Configuration:** `3` clients (`vGW-1@hydro-vision-01`, `vGW-2@cse-dept-HP`, `vGW-3@cse-dept-HP`), `9,619` local samples each (`28,857` total training samples/round), `4` local epochs/round, `3` global rounds, evaluated on `9,620` held-out test samples (`master_dataset_v5.csv`).

| Round | `vGW-1@hydro-vision-01` (`.30`) Local Acc | `vGW-2@cse-dept-HP` (`.21`) Local Acc | `vGW-3@cse-dept-HP` (`.21`) Local Acc | Global Test Accuracy | Global Macro-F1 |
|---|---|---|---|---|---|
| **Round 1** | `0.8685` | `0.8931` | `0.8754` | **`0.8683`** | **`0.8391`** |
| **Round 2** | `0.9093` | `0.8967` | `0.8882` | **`0.9024`** | **`0.8900`** |
| **Round 3** | `0.9277` | `0.9178` | `0.9160` | **`0.9170`** | **`0.9099`** |

* **Saved Global Weights:** `/home/cse-dept/objective3_security/data/models/federated_global_mlp_live.pt`

## 2. AuditStore Verification (`data/audit/objective3_audit.db`)
* `security_events` table smoke-verified (`1` smoke event logged).
* `fl_rounds` table verified after live multi-host run:
  * `(1, '["vGW-1", "vGW-2", "vGW-3"]', 28857, 0.8683, 0.8391)`
  * `(2, '["vGW-1", "vGW-2", "vGW-3"]', 28857, 0.9024, 0.89)`
  * `(3, '["vGW-1", "vGW-2", "vGW-3"]', 28857, 0.917, 0.9099)`

## 3. Full End-to-End Regression Suite (`Stage 0` through `Layer 6`)
* **Command:** `cd /home/cse-dept/objective3_security && python3 -m unittest discover tests/ -v`
* **Result:** **Ran 12 tests in 5.428s — OK** (12/12 passed: `test_layer1_l2_dns`, `test_layer2_agents` ×3, `test_layer3_4_controller` ×3, `test_layer5_pep`, `test_step2_alignment`, `test_step3_features`, `test_process_rule_engine_and_fault_disambiguation`, `test_sdn_controller_dry_run`).


## 4. Live Multi-Host `FedProx (mu=0.05) + Top-k (25%)` Results (`192.168.0.30` + `192.168.0.21`)
* **Configuration:** `3` clients (`vGW-1@hydro-vision-01`, `vGW-2@cse-dept-HP`, `vGW-3@cse-dept-HP`), `9,619` local samples each, `4` epochs/round, `mu = 0.05`, `topk = 0.25`.

| Round | `bytes_sparse / bytes_dense` | Compression | Global Test Accuracy | Global Macro-F1 |
|---|---|---|---|---|
| **Round 1** | `7,368 / 14,700` | `2.0x` (`75%` fewer params) | `0.7049` | `0.4589` |
| **Round 2** | `7,368 / 14,700` | `2.0x` | `0.7460` | `0.6792` |
| **Round 3** | `7,368 / 14,700` | `2.0x` | **`0.7880`** | **`0.7145`** |

## 5. Layer 6 Dashboard & Full 15-Test Regression Verification
* **Dashboard (`http://192.168.0.21:8500/`):**
  * `GET /api/app_states`: Returned `NORMAL` for `vGW-1` apps and `ABSTAIN` for `vGW-2`/`vGW-3` (no events yet) — **PASS**.
  * `POST /api/feedback`: Persisted analyst feedback (`WIN_AUDIT_SMOKE`, `FALSE_POSITIVE`) into `analyst_feedback` table — **PASS**.
  * `Grafana (:3005)`: Listening and linked/embedded cleanly — **PASS**.
* **End-to-End Pipeline & Full Suite (`python3 -m unittest discover tests/ -v`):** **Ran 15 tests in 5.778s — OK** (15/15 passed, including `test_layer2_3_multihash_chain` and `test_layer6_end_to_end`).

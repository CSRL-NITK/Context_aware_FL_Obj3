# `03_Layer2_Detection_Agents`

- **`vgw_router.py`** — Routes each testbed/domain to vGW-1, vGW-2, or vGW-3
- **`process_rules.py`** — Engine A: Cyber-physical rules (pH/TDS/bounds & Fault disambiguation)
- **`protocol_rules.py`** — Engine B (Network): L2 ARP/DNS checks + EWMA DoS auto-calibrator
- **`multihash_similarity.py`** — Engine B (Payload): 3-Way Multi-Hash (CTPH/Nilsimsa/TLSH) detector
- **`ml_anomaly.py`** — Engine C: IsolationForest zero-day gatekeeper + HGB/RF classifier
- **`layer2_pipeline.py`** — Unified Layer 2 orchestrator (domain mapper + 70% HGB + 30% FedTAPS)

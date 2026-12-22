# Objective 3 — Core Code Flow Walkthrough

This folder contains **only the core production Objective 3 files**, organized in exact pipeline execution order (`01` → `08`) with full function, class, and conditional comments inside each file.

## `01_Config_and_Bootstrap/`
- **`config.py`** *(from `src/config.py`)* — Centralized runtime config, NIC auto-detection, and environment overrides
- **`bootstrap.py`** *(from `src/bootstrap.py`)* — First-run database initialization, Postgres auth table, and model verification

## `02_Layer1_Telemetry_and_Features/`
- **`telemetry_subscriber.py`** *(from `src/collection/telemetry_subscriber.py`)* — Subscribes to Objective 1 semantic Kafka/MQTT telemetry
- **`obj2_qos_reader.py`** *(from `src/collection/obj2_qos_reader.py`)* — Reads Objective 2 bridging & QoS metrics for freshness context
- **`time_aligner.py`** *(from `src/preprocessing/time_aligner.py`)* — Aligns multi-protocol packets/telemetry into 1.0s UTC windows
- **`feature_extractor.py`** *(from `src/features/feature_extractor.py`)* — Extracts the 16/19 flow, protocol, timing, and process features
- **`event_schema.py`** *(from `src/preprocessing/event_schema.py`)* — Unified event dataclass schema shared across Layers 1-6

## `03_Layer2_Detection_Agents/`
- **`vgw_router.py`** *(from `src/detectors/vgw_router.py`)* — Routes each testbed/domain to vGW-1, vGW-2, or vGW-3
- **`process_rules.py`** *(from `src/detectors/process_rules.py`)* — Engine A: Cyber-physical rules (pH/TDS/bounds & Fault disambiguation)
- **`protocol_rules.py`** *(from `src/detectors/protocol_rules.py`)* — Engine B (Network): L2 ARP/DNS checks + EWMA DoS auto-calibrator
- **`multihash_similarity.py`** *(from `src/detectors/multihash_similarity.py`)* — Engine B (Payload): 3-Way Multi-Hash (CTPH/Nilsimsa/TLSH) detector
- **`ml_anomaly.py`** *(from `src/detectors/ml_anomaly.py`)* — Engine C: IsolationForest zero-day gatekeeper + HGB/RF classifier
- **`layer2_pipeline.py`** *(from `src/detectors/layer2_pipeline.py`)* — Unified Layer 2 orchestrator (domain mapper + 70% HGB + 30% FedTAPS)

## `04_Layer3_Correlation_Fusion_and_Trust/`
- **`fusion.py`** *(from `src/controller/fusion.py`)* — Layer 3 AlertFusionEngine: cross-agent consensus + incident chains
- **`trust_manager.py`** *(from `src/controller/trust_manager.py`)* — Computes & updates per-gateway external CPS Trust Score T_{i,t}

## `05_Layer4_Policy_Playbooks_and_LLM/`
- **`decision_engine.py`** *(from `src/controller/decision_engine.py`)* — Layer 4 PDP: autonomy gates (L0/L1/L2) + OPA + playbook routing
- **`playbook_resolver.py`** *(from `src/controller/playbook_resolver.py`)* — Dynamic external playbook matcher for any IoT/CPS domain
- **`llm_explainer.py`** *(from `src/audit/llm_explainer.py`)* — Ollama (qwen2.5:1.5b) incident explainer + deterministic fallback

## `06_Layer5_Approval_and_PEP_Enforcement/`
- **`pep_enforcer.py`** *(from `src/actuators/pep_enforcer.py`)* — Layer 5 PEP: allow-listed action API & L2_APPROVED human gate
- **`omada_pep.py`** *(from `src/actuators/omada_pep.py`)* — TP-Link Omada SDN controller enforcement (block/throttle/restore)
- **`sdn_controller.py`** *(from `src/actuators/sdn_controller.py`)* — Open vSwitch / SDN dry-run & time-limited rule controller

## `07_Layer6_Dashboard_Audit_and_Live_Daemon/`
- **`live_detector_daemon.py`** *(from `src/live_detector_daemon.py`)* — Always-on main daemon wiring Layers 1->2->3->4->5->6 in real time
- **`audit_store.py`** *(from `src/audit/audit_store.py`)* — SQLite + PostgreSQL audit logger for events, FL rounds, & feedback
- **`dashboard_server.py`** *(from `src/audit/dashboard_server.py`)* — Security Manager web UI (:8500): login, 3D cards, /chains, feedback

## `08_Federated_Learning_FedTAPS/`
- **`fl_model.py`** *(from `src/federated/fl_model.py`)* — Shared lightweight CPSAnomalyMLP (WaterAnomalyMLP alias)
- **`fedtaps.py`** *(from `src/federated/fedtaps.py`)* — FedTAPS protocol: adaptive mu, L3 trust gate, EF-TopK+fp16
- **`fl_http_server.py`** *(from `src/federated/fl_http_server.py`)* — FedTAPS FL Coordinator (:8765) + EdgeAggregator (Hier. FL)
- **`fl_http_client.py`** *(from `src/federated/fl_http_client.py`)* — Gateway FL client running local FedTAPS training & upload
- **`live_harvester.py`** *(from `src/federated/live_harvester.py`)* — Harvests live labeled telemetry windows for continual FL rounds


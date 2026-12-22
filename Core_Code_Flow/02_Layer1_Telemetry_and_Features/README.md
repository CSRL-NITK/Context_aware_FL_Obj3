# `02_Layer1_Telemetry_and_Features`

- **`telemetry_subscriber.py`** — Subscribes to Objective 1 semantic Kafka/MQTT telemetry
- **`obj2_qos_reader.py`** — Reads Objective 2 bridging & QoS metrics for freshness context
- **`time_aligner.py`** — Aligns multi-protocol packets/telemetry into 1.0s UTC windows
- **`feature_extractor.py`** — Extracts the 16/19 flow, protocol, timing, and process features
- **`event_schema.py`** — Unified event dataclass schema shared across Layers 1-6

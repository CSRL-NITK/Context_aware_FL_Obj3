# `08_Federated_Learning_FedTAPS`

- **`fl_model.py`** — Shared lightweight CPSAnomalyMLP (WaterAnomalyMLP alias)
- **`fedtaps.py`** — FedTAPS protocol: adaptive mu, L3 trust gate, EF-TopK+fp16
- **`fl_http_server.py`** — FedTAPS FL Coordinator (:8765) + EdgeAggregator (Hier. FL)
- **`fl_http_client.py`** — Gateway FL client running local FedTAPS training & upload
- **`live_harvester.py`** — Harvests live labeled telemetry windows for continual FL rounds

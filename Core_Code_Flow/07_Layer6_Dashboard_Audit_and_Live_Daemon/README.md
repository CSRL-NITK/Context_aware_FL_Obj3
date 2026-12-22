# `07_Layer6_Dashboard_Audit_and_Live_Daemon`

- **`live_detector_daemon.py`** — Always-on main daemon wiring Layers 1->2->3->4->5->6 in real time
- **`audit_store.py`** — SQLite + PostgreSQL audit logger for events, FL rounds, & feedback
- **`dashboard_server.py`** — Security Manager web UI (:8500): login, 3D cards, /chains, feedback

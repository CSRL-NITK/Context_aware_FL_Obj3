#!/usr/bin/env python3
"""
Interactive Deployment Setup Wizard for Objective 3 Security Package.
Prompts for Objective 1/2 endpoints, NIC interface, Database DSN, ML Model dir,
Horizontal/Hierarchical FL topology & role, and Dashboard Login credentials,
then writes .env and runs src.bootstrap.
"""

import os
import sys
import argparse

PROJECT_ROOT = os.path.abspath(os.path.join(os.path.dirname(__file__), ".."))
if PROJECT_ROOT not in sys.path:
    sys.path.insert(0, PROJECT_ROOT)

from src.config import detect_default_iface


def _ask(prompt: str, default: str, non_interactive: bool) -> str:
    if non_interactive:
        return default
    ans = input(f"{prompt} [{default}]: ").strip()
    return ans if ans else default


def main():
    parser = argparse.ArgumentParser(description="Objective 3 Setup Wizard")
    parser.add_argument("--non-interactive", action="store_true", help="Use defaults without prompting")
    parser.add_argument("--env-file", default=os.path.join(PROJECT_ROOT, ".env"))
    args = parser.parse_args()
    ni = args.non_interactive

    print("=== Objective 3 Security Package — Setup Wizard ===")
    iface_default = detect_default_iface()

    fl_topology = _ask("1. FL Topology (horizontal | hierarchical)", "horizontal", ni)
    fl_role = _ask("2. Node Role (standalone | coordinator | edge_aggregator | client)", "standalone", ni)
    kafka_bs = _ask("3. Obj 1 Kafka Bootstrap", "127.0.0.1:9092", ni)
    kafka_topic = _ask("   Obj 1 Kafka Topic", "city.telemetry.semantic", ni)
    obj2_db = _ask("4. Obj 2 QoS DB/Log Path (or blank for NIC fallback)", "/home/cse-dept/objective2_qos_phase1/logs/qos_metrics.db", ni)
    iface = _ask(f"5. Capture NIC Interface ('auto' -> {iface_default})", "auto", ni)
    db_type = _ask("6. Audit Database Type (postgres | sqlite)", "postgres", ni)
    pg_dsn = _ask("   Postgres DSN", "dbname=Digital_twin_dev_11 user=obj3_user password=obj3_pass host=127.0.0.1", ni) if db_type == "postgres" else ""
    model_dir = _ask("7. ML Model Directory", "./data/models", ni)
    fl_port = _ask("   FL Server Port", "8765", ni)
    fl_upstream = _ask("   FL Upstream URL (for client/edge_aggregator)", "http://127.0.0.1:8765", ni)
    fl_source = _ask("   FL Client Data Source (live | npz)", "live", ni)
    dash_port = _ask("8. Dashboard Port", "8500", ni)
    admin_user = _ask("   Dashboard Admin ID", "NITK", ni)
    admin_pass = _ask("   Dashboard Admin Password", "123456", ni)
    ovs_bridge = _ask("   OVS Bridge Name", "br-obj3-test", ni)
    ovs_dry = _ask("   OVS Dry-Run Safe Mode (true | false)", "true", ni)
    grafana_url = _ask("   Grafana URL (optional)", "http://127.0.0.1:3005", ni)

    env_lines = [
        f"KAFKA_BOOTSTRAP={kafka_bs}",
        f"KAFKA_TOPIC={kafka_topic}",
        f"OBJ2_QOS_DB_PATH={obj2_db}",
        f"CAPTURE_IFACE={iface}",
        f"DB_TYPE={db_type}",
        f"OBJ3_PG_DSN={pg_dsn}",
        f"MODEL_DIR={model_dir}",
        "AUTO_BOOTSTRAP_MODELS=true",
        "ENGINE_B_AUTO_CALIBRATE=true",
        f"FL_TOPOLOGY={fl_topology}",
        f"FL_ROLE={fl_role}",
        f"FL_PORT={fl_port}",
        f"FL_UPSTREAM_URL={fl_upstream}",
        f"FL_DATA_SOURCE={fl_source}",
        "DASHBOARD_HOST=0.0.0.0",
        f"DASHBOARD_PORT={dash_port}",
        f"ADMIN_USER={admin_user}",
        f"ADMIN_PASS={admin_pass}",
        f"OVS_BRIDGE={ovs_bridge}",
        f"OVS_DRY_RUN={ovs_dry}",
        f"GRAFANA_URL={grafana_url}",
    ]
    with open(args.env_file, "w", encoding="utf-8") as f:
        f.write("\n".join(env_lines) + "\n")
    print(f"[OK] Wrote {args.env_file}")

    if not ni:
        from src.bootstrap import bootstrap_database, verify_or_bootstrap_models
        print("[BOOTSTRAP] DB:", bootstrap_database())
        print("[BOOTSTRAP] Models:", verify_or_bootstrap_models())


if __name__ == "__main__":
    main()

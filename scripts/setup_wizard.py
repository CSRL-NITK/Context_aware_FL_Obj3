#!/usr/bin/env python3
"""
Interactive Deployment Setup Wizard for Objective 3 Security Package.
Guides the operator through:
  1. Objective 1 (Kafka semantic stream) & Objective 2 (QoS logs/DB/API) endpoints + connectivity checks
  2. Layer 1 NIC interface & Audit Database (PostgreSQL / SQLite) credentials
  3. ML Model directory & auto-bootstrap / Engine B calibration
  4. Federated Learning Topology (Horizontal or Hierarchical) + Coordinator, Edge Aggregators, and Client nodes
  5. Dashboard login, Layer 4/5 SDN (OVS / Omada) credentials, OPA/Playbooks, LLM Explainer & Grafana
Generates:
  - .env
  - configs/fl_topology.json
  - scripts/start_all.sh & scripts/stop_all.sh
And runs src.bootstrap (DB schema, admin seed, ML model verification).
"""

import argparse
import getpass
import json
import os
import socket
import sys
from typing import Any, Dict, List

PROJECT_ROOT = os.path.abspath(os.path.join(os.path.dirname(__file__), ".."))
if PROJECT_ROOT not in sys.path:
    sys.path.insert(0, PROJECT_ROOT)

from src.config import detect_default_iface


def _ask(prompt: str, default: str, non_interactive: bool) -> str:
    if non_interactive:
        return default
    ans = input(f"{prompt} [{default}]: ").strip()
    return ans if ans else default


def _ask_choice(prompt: str, choices: List[str], default: str, non_interactive: bool) -> str:
    if non_interactive:
        return default
    opts = " | ".join(choices)
    while True:
        ans = input(f"{prompt} ({opts}) [{default}]: ").strip().lower()
        val = ans if ans else default.lower()
        if val in [c.lower() for c in choices]:
            return val
        print(f"  [!] Please choose one of: {opts}")


def _ask_secret(prompt: str, default: str, non_interactive: bool) -> str:
    if non_interactive:
        return default
    ans = getpass.getpass(f"{prompt} [press Enter for default]: ").strip()
    return ans if ans else default


def _check_tcp(host_port: str, timeout: float = 1.5) -> bool:
    try:
        host, _, port_s = host_port.partition(":")
        port = int(port_s or 9092)
        with socket.create_connection((host.strip(), port), timeout=timeout):
            return True
    except Exception:
        return False


def _write_launch_scripts(topo: Dict[str, Any], fl_role: str) -> None:
    scripts_dir = os.path.join(PROJECT_ROOT, "scripts")
    os.makedirs(scripts_dir, exist_ok=True)
    start_path = os.path.join(scripts_dir, "start_all.sh")
    stop_path = os.path.join(scripts_dir, "stop_all.sh")

    lines = [
        "#!/usr/bin/env bash",
        "set -euo pipefail",
        'ROOT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"',
        'cd "$ROOT_DIR"',
        'mkdir -p data/logs',
        'PID_FILE="data/logs/obj3_pids.txt"',
        ': > "$PID_FILE"',
        'PY=".venv/bin/python"',
        '[ -x "$PY" ] || PY="python3"',
        "",
        "start_proc() {",
        '  local name="$1"; shift',
        '  echo "[START] $name: $*"',
        '  nohup "$@" > "data/logs/${name}.log" 2>&1 &',
        '  echo "$!:$name" >> "$PID_FILE"',
        "}",
        "",
    ]

    if fl_role in ("all_in_one", "coordinator"):
        c = topo["coordinator"]
        lines.append(
            f'start_proc "fl_coordinator" "$PY" src/federated/fl_http_server.py '
            f'--mode coordinator --host {c["host"]} --port {c["port"]} '
            f'--clients {c["expected_clients"]} --rounds {c["rounds"]} '
            f'--algorithm {topo["algorithm"]} --topk {topo["topk"]} --trust-gate {topo["trust_gate"]}'
        )
        lines.append("sleep 2")

    if topo["topology"] == "hierarchical" and fl_role in ("all_in_one", "edge_aggregator"):
        for idx, agg in enumerate(topo.get("edge_aggregators", []), start=1):
            lines.append(
                f'start_proc "fl_edge_agg_{idx}" "$PY" src/federated/fl_http_server.py '
                f'--mode edge_aggregator --port {agg["port"]} --upstream {agg["upstream_url"]} '
                f'--zone-id {agg["zone_id"]} --clients {agg["expected_clients"]} '
                f'--rounds {topo["coordinator"]["rounds"]} --edge-rounds {agg["edge_rounds"]} '
                f'--topk {topo["topk"]}'
            )
        lines.append("sleep 2")

    if fl_role in ("all_in_one", "client"):
        for idx, cl in enumerate(topo.get("clients", []), start=1):
            npz_flag = f' --data-npz {cl["data_npz"]}' if cl.get("data_source") == "npz" and cl.get("data_npz") else ""
            vgw_flag = f' --vgw-id {cl["vgw_id"]}' if cl.get("vgw_id") else ""
            lines.append(
                f'start_proc "fl_client_{idx}" "$PY" src/federated/fl_http_client.py '
                f'--client-id {cl["client_id"]}{vgw_flag} --server {cl["upstream_url"]} '
                f'--data-source {cl["data_source"]}{npz_flag} '
                f'--epochs {cl["epochs"]} --rounds {cl["rounds"]}'
            )

    if fl_role in ("standalone", "all_in_one", "coordinator"):
        lines.append('start_proc "live_detector" "$PY" src/live_detector_daemon.py')
        lines.append('start_proc "dashboard" "$PY" src/audit/dashboard_server.py')

    lines.extend([
        "",
        'echo "[OK] All configured Objective 3 services started. PIDs saved in $PID_FILE"',
        'echo "Logs directory: $ROOT_DIR/data/logs"',
    ])

    with open(start_path, "w", encoding="utf-8", newline="\n") as f:
        f.write("\n".join(lines) + "\n")

    stop_lines = [
        "#!/usr/bin/env bash",
        "set -euo pipefail",
        'ROOT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"',
        'PID_FILE="$ROOT_DIR/data/logs/obj3_pids.txt"',
        'if [ ! -f "$PID_FILE" ]; then echo "No PID file found."; exit 0; fi',
        'while IFS=: read -r pid name; do',
        '  if [ -n "$pid" ] && kill -0 "$pid" 2>/dev/null; then',
        '    echo "[STOP] $name (PID $pid)"',
        '    kill "$pid" || true',
        '  fi',
        'done < "$PID_FILE"',
        'rm -f "$PID_FILE"',
        'echo "[OK] Stopped Objective 3 services."',
    ]
    with open(stop_path, "w", encoding="utf-8", newline="\n") as f:
        f.write("\n".join(stop_lines) + "\n")

    try:
        os.chmod(start_path, 0o755)
        os.chmod(stop_path, 0o755)
    except Exception:
        pass


def main():
    parser = argparse.ArgumentParser(description="Objective 3 Deployable Setup Wizard")
    parser.add_argument("--non-interactive", action="store_true", help="Use defaults without prompting")
    parser.add_argument("--skip-checks", action="store_true", help="Skip live TCP/file connectivity checks")
    parser.add_argument("--env-file", default=os.path.join(PROJECT_ROOT, ".env"))
    parser.add_argument("--topology-file", default=os.path.join(PROJECT_ROOT, "configs", "fl_topology.json"))
    args = parser.parse_args()
    ni = args.non_interactive

    print("=== Objective 3 Deployable Security Package — Setup Wizard ===")
    iface_default = detect_default_iface()

    # 1. Objective 1 Endpoint
    print("\n[1/6] Objective 1 — Semantic Telemetry Input (Kafka)")
    kafka_bs = _ask("  Obj 1 Kafka Bootstrap (host:port)", "127.0.0.1:9092", ni)
    kafka_topic = _ask("  Obj 1 Kafka Semantic Topic", "city.telemetry.semantic", ni)
    if not ni and not args.skip_checks:
        ok = _check_tcp(kafka_bs)
        print(f"  [{'OK' if ok else 'WARN'}] Kafka {kafka_bs} {'reachable' if ok else 'not reachable right now (will retry at runtime)'}")

    # 2. Objective 2 Endpoint
    print("\n[2/6] Objective 2 — QoS Telemetry Input")
    obj2_mode = _ask_choice("  Obj 2 Input Mode", ["logs", "api", "nic-fallback"], "logs", ni)
    obj2_events = "/home/cse-dept/objective2_qos_phase1/logs/delivery_events/delivery_events.jsonl"
    obj2_states = "/home/cse-dept/objective2_qos_phase1/logs/delivery_state_updates.jsonl"
    obj2_db = "/home/cse-dept/objective2_qos_phase1/logs/qos_metrics.db"
    obj2_api = ""
    if obj2_mode == "logs":
        obj2_events = _ask("  Obj 2 delivery_events.jsonl path", obj2_events, ni)
        obj2_states = _ask("  Obj 2 delivery_state_updates.jsonl path", obj2_states, ni)
        obj2_db = _ask("  Obj 2 qos_metrics.db path (optional)", obj2_db, ni)
        if not ni and not args.skip_checks:
            exists = os.path.exists(obj2_events) or os.path.exists(obj2_states)
            print(f"  [{'OK' if exists else 'INFO'}] Obj 2 logs {'found' if exists else 'not found yet (will use /proc/net/dev fallback until created)'}")
    elif obj2_mode == "api":
        obj2_api = _ask("  Obj 2 HTTP API URL", "http://127.0.0.1:8001/api/qos", ni)
        obj2_db = ""
    else:
        obj2_db = ""

    # 3. Network Interface & Audit Database
    print("\n[3/6] Layer 1 NIC Capture & Layer 6 Audit Database")
    iface = _ask(f"  Capture NIC Interface ('auto' -> {iface_default})", "auto", ni)
    db_type = _ask_choice("  Audit Database Backend", ["postgres", "sqlite"], "postgres", ni)
    sqlite_path = "./data/audit/objective3_audit.db"
    pg_dsn = "dbname=Digital_twin_dev_11 user=obj3_user password=obj3_pass host=127.0.0.1"
    if db_type == "postgres":
        pg_host = _ask("  Postgres Host", "127.0.0.1", ni)
        pg_port = _ask("  Postgres Port", "5432", ni)
        pg_db = _ask("  Postgres Database Name", "Digital_twin_dev_11", ni)
        pg_user = _ask("  Postgres Username", "obj3_user", ni)
        pg_pass = _ask_secret("  Postgres Password", "obj3_pass", ni)
        pg_dsn = f"dbname={pg_db} user={pg_user} password={pg_pass} host={pg_host} port={pg_port}"
    else:
        sqlite_path = _ask("  SQLite Audit DB Path", sqlite_path, ni)

    # 4. ML Models
    print("\n[4/6] Engine C ML Models & Engine B Calibration")
    model_dir = _ask("  ML Model Directory", "./data/models", ni)
    auto_boot = _ask_choice("  Auto-train missing ML models on first boot", ["true", "false"], "true", ni)
    auto_cal = _ask_choice("  Auto-calibrate Engine B payload baselines", ["true", "false"], "true", ni)

    # 5. Federated Learning Setup (Horizontal or Hierarchical)
    print("\n[5/6] Federated Learning Setup (Coordinator / Edge Aggregators / Client Nodes)")
    fl_topology = _ask_choice("  FL Topology", ["horizontal", "hierarchical"], "horizontal", ni)
    fl_role = _ask_choice(
        "  Deployment Role on this Machine",
        ["all_in_one", "coordinator", "edge_aggregator", "client", "standalone"],
        "standalone",
        ni,
    )
    fl_algo = _ask_choice("  FL Algorithm", ["fedtaps", "fedprox", "fedavg"], "fedtaps", ni)
    fl_rounds = int(_ask("  Global FL Rounds", "15", ni))
    fl_topk = _ask("  Top-k Sparsification Ratio (0.1 - 1.0)", "0.25", ni)
    fl_trust_gate = _ask("  FedTAPS Trust Gate Threshold", "0.40", ni)

    fl_host = "0.0.0.0"
    fl_port = "8765"
    fl_clients = "3"
    fl_zone_id = "vGW-1"
    fl_edge_port = "8766"
    fl_edge_rounds = "2"
    fl_upstream = "http://127.0.0.1:8765"
    client_id = "vGW-1"
    vgw_id = "vGW-1"
    fl_source = "live"
    fl_npz = ""
    fl_epochs = "2"

    edge_aggregators: List[Dict[str, Any]] = []
    fl_client_nodes: List[Dict[str, Any]] = []

    if fl_role in ("all_in_one", "coordinator"):
        fl_host = _ask("  FL Coordinator Bind Host", "0.0.0.0", ni)
        fl_port = _ask("  FL Coordinator Port", "8765", ni)
        default_expected = "1" if fl_topology == "hierarchical" else "3"
        fl_clients = _ask(
            "  Expected Direct Connections (Edge Aggregators if hierarchical, else Clients)",
            default_expected,
            ni,
        )

    if fl_topology == "hierarchical":
        if fl_role == "all_in_one":
            n_agg = int(_ask("  Number of Hierarchical Zone Edge Aggregators", "1", ni))
            for i in range(1, n_agg + 1):
                z_id = _ask(f"    Edge Aggregator {i} Zone ID", f"vGW-{i}", ni)
                z_port = int(_ask(f"    Edge Aggregator {i} Port", str(8765 + i), ni))
                z_clients = int(_ask(f"    Edge Aggregator {i} Expected Clients", "3", ni))
                z_erounds = int(_ask(f"    Edge Aggregator {i} Local Edge Rounds per Global Round", "2", ni))
                z_up = f"http://127.0.0.1:{fl_port}"
                edge_aggregators.append({
                    "zone_id": z_id,
                    "port": z_port,
                    "expected_clients": z_clients,
                    "edge_rounds": z_erounds,
                    "upstream_url": z_up,
                })
            fl_zone_id = edge_aggregators[0]["zone_id"]
            fl_edge_port = str(edge_aggregators[0]["port"])
            fl_edge_rounds = str(edge_aggregators[0]["edge_rounds"])
        elif fl_role == "edge_aggregator":
            fl_zone_id = _ask("  This Edge Aggregator Zone ID", "vGW-1", ni)
            fl_edge_port = _ask("  This Edge Aggregator Port", "8766", ni)
            fl_clients = _ask("  Expected Child Clients in this Zone", "2", ni)
            fl_edge_rounds = _ask("  Local Edge Rounds per Global Round", "2", ni)
            fl_upstream = _ask("  Upstream FL Coordinator URL", "http://127.0.0.1:8765", ni)
            edge_aggregators.append({
                "zone_id": fl_zone_id,
                "port": int(fl_edge_port),
                "expected_clients": int(fl_clients),
                "edge_rounds": int(fl_edge_rounds),
                "upstream_url": fl_upstream,
            })

    if fl_role == "all_in_one":
        n_cl = int(_ask("  Number of FL Client Nodes to launch", "3", ni))
        for i in range(1, n_cl + 1):
            cid = _ask(f"    Client {i} ID", f"vGW-{i}", ni)
            c_vgw = _ask(f"    Client {i} vGW Domain", f"vGW-{min(i, 3)}", ni)
            default_up = (
                f"http://127.0.0.1:{edge_aggregators[(i - 1) % len(edge_aggregators)]['port']}"
                if (fl_topology == "hierarchical" and edge_aggregators)
                else f"http://127.0.0.1:{fl_port}"
            )
            c_up = _ask(f"    Client {i} Upstream URL", default_up, ni)
            c_src = _ask_choice(f"    Client {i} Data Source", ["live", "npz"], "live", ni)
            c_npz = _ask(f"    Client {i} NPZ Path", f"data/fl_partitions/vgw{min(i, 3)}.npz", ni) if c_src == "npz" else ""
            c_ep = int(_ask(f"    Client {i} Local Epochs", "2", ni))
            c_rounds = fl_rounds * (edge_aggregators[0]["edge_rounds"] if (fl_topology == "hierarchical" and edge_aggregators) else 1)
            fl_client_nodes.append({
                "client_id": cid,
                "vgw_id": c_vgw,
                "upstream_url": c_up,
                "data_source": c_src,
                "data_npz": c_npz,
                "epochs": c_ep,
                "rounds": c_rounds,
            })
        if fl_client_nodes:
            client_id = fl_client_nodes[0]["client_id"]
            vgw_id = fl_client_nodes[0]["vgw_id"]
            fl_upstream = fl_client_nodes[0]["upstream_url"]
            fl_source = fl_client_nodes[0]["data_source"]
            fl_npz = fl_client_nodes[0]["data_npz"]
            fl_epochs = str(fl_client_nodes[0]["epochs"])
    elif fl_role == "client":
        client_id = _ask("  This FL Client ID", "vGW-1", ni)
        vgw_id = _ask("  This FL Client vGW Domain", "vGW-1", ni)
        default_up = "http://127.0.0.1:8766" if fl_topology == "hierarchical" else "http://127.0.0.1:8765"
        fl_upstream = _ask(
            "  Upstream FL URL (Edge Aggregator if hierarchical, Coordinator if horizontal)",
            default_up,
            ni,
        )
        fl_source = _ask_choice("  FL Client Data Source", ["live", "npz"], "live", ni)
        fl_npz = _ask("  Client NPZ Path", "data/fl_partitions/vgw1.npz", ni) if fl_source == "npz" else ""
        fl_epochs = _ask("  Local Training Epochs per Round", "2", ni)
        c_rounds = fl_rounds * int(fl_edge_rounds if fl_topology == "hierarchical" else 1)
        fl_client_nodes.append({
            "client_id": client_id,
            "vgw_id": vgw_id,
            "upstream_url": fl_upstream,
            "data_source": fl_source,
            "data_npz": fl_npz,
            "epochs": int(fl_epochs),
            "rounds": c_rounds,
        })

    # 6. Dashboard, SDN/PEP, OPA, LLM, Grafana Credentials
    print("\n[6/6] Dashboard, Policy Enforcement (OVS/Omada), LLM & Grafana Credentials")
    dash_port = _ask("  Dashboard Port", "8500", ni)
    admin_user = _ask("  Dashboard Admin Username", "NITK", ni)
    admin_pass = _ask_secret("  Dashboard Admin Password", "123456", ni)

    ovs_bridge = _ask("  OVS SDN Bridge Name", "br-obj3-test", ni)
    ovs_dry = _ask_choice("  OVS Dry-Run Safe Mode", ["true", "false"], "true", ni)

    use_omada = _ask_choice("  Configure TP-Link Omada Controller", ["yes", "no"], "no", ni)
    omada_url = "https://192.168.0.25:8043"
    omadac_id = ""
    omada_site_id = ""
    omada_user = ""
    omada_pass = ""
    omada_dry = "true"
    if use_omada == "yes":
        omada_url = _ask("    Omada Controller URL", omada_url, ni)
        omadac_id = _ask("    Omada Controller ID (omadacId)", omadac_id, ni)
        omada_site_id = _ask("    Omada Site ID", omada_site_id, ni)
        omada_user = _ask("    Omada Operator Username", "", ni)
        omada_pass = _ask_secret("    Omada Operator Password", "", ni)
        omada_dry = _ask_choice("    Omada Dry-Run Safe Mode", ["true", "false"], "true", ni)

    opa_url = _ask("  External OPA URL (blank for built-in policy engine)", "", ni)
    playbook_dir = _ask("  Dynamic Playbooks Directory", "./playbooks", ni)
    llm_provider = _ask_choice("  Layer 6 LLM Explainer Provider", ["ollama", "openai", "gemini", "none"], "ollama", ni)
    llm_api_url = "http://127.0.0.1:11434"
    llm_model = "qwen2.5:1.5b"
    llm_api_key = ""
    if llm_provider == "ollama":
        llm_api_url = _ask("    Ollama API URL", llm_api_url, ni)
        llm_model = _ask("    Ollama Model", llm_model, ni)
    elif llm_provider in ("openai", "gemini"):
        llm_model = _ask("    LLM Model Name", "gpt-4o-mini" if llm_provider == "openai" else "gemini-2.5-flash", ni)
        llm_api_key = _ask_secret("    LLM API Key", "", ni)

    grafana_url = _ask("  Grafana URL (optional)", "http://127.0.0.1:3005", ni)
    grafana_user = _ask("  Grafana Username", "admin", ni)
    grafana_pass = _ask_secret("  Grafana Password", "admin", ni)

    env_lines = [
        f"KAFKA_BOOTSTRAP={kafka_bs}",
        f"KAFKA_TOPIC={kafka_topic}",
        f"OBJ2_QOS_DB_PATH={obj2_db}",
        f"OBJ2_EVENTS_LOG={obj2_events}",
        f"OBJ2_STATES_LOG={obj2_states}",
        f"OBJ2_API_URL={obj2_api}",
        f"CAPTURE_IFACE={iface}",
        f"DB_TYPE={db_type}",
        f"OBJ3_PG_DSN={pg_dsn}",
        f"SQLITE_PATH={sqlite_path}",
        f"MODEL_DIR={model_dir}",
        f"AUTO_BOOTSTRAP_MODELS={auto_boot}",
        f"ENGINE_B_AUTO_CALIBRATE={auto_cal}",
        f"FL_TOPOLOGY={fl_topology}",
        f"FL_ROLE={fl_role}",
        f"FL_HOST={fl_host}",
        f"FL_PORT={fl_port}",
        f"FL_UPSTREAM_URL={fl_upstream}",
        f"FL_ALGORITHM={fl_algo}",
        f"FL_CLIENTS={fl_clients}",
        f"FL_ROUNDS={fl_rounds}",
        f"FL_TOPK={fl_topk}",
        f"FL_TRUST_GATE={fl_trust_gate}",
        f"FL_ZONE_ID={fl_zone_id}",
        f"FL_EDGE_PORT={fl_edge_port}",
        f"FL_EDGE_ROUNDS={fl_edge_rounds}",
        f"CLIENT_ID={client_id}",
        f"VGW_ID={vgw_id}",
        f"FL_DATA_SOURCE={fl_source}",
        f"FL_DATA_NPZ={fl_npz}",
        f"FL_EPOCHS={fl_epochs}",
        "DASHBOARD_HOST=0.0.0.0",
        f"DASHBOARD_PORT={dash_port}",
        f"ADMIN_USER={admin_user}",
        f"ADMIN_PASS={admin_pass}",
        f"OVS_BRIDGE={ovs_bridge}",
        f"OVS_DRY_RUN={ovs_dry}",
        f"OMADA_URL={omada_url}",
        f"OMADAC_ID={omadac_id}",
        f"OMADA_SITE_ID={omada_site_id}",
        f"OMADA_USER={omada_user}",
        f"OMADA_PASS={omada_pass}",
        f"OMADA_DRY_RUN={omada_dry}",
        f"OPA_URL={opa_url}",
        f"PLAYBOOK_DIR={playbook_dir}",
        f"LLM_PROVIDER={llm_provider}",
        f"LLM_API_URL={llm_api_url}",
        f"LLM_MODEL={llm_model}",
        f"LLM_API_KEY={llm_api_key}",
        f"GRAFANA_URL={grafana_url}",
        f"GRAFANA_USER={grafana_user}",
        f"GRAFANA_PASS={grafana_pass}",
    ]
    os.makedirs(os.path.dirname(os.path.abspath(args.env_file)), exist_ok=True)
    with open(args.env_file, "w", encoding="utf-8") as f:
        f.write("\n".join(env_lines) + "\n")
    print(f"\n[OK] Wrote {args.env_file}")

    topo_manifest = {
        "topology": fl_topology,
        "role": fl_role,
        "algorithm": fl_algo,
        "topk": float(fl_topk),
        "trust_gate": float(fl_trust_gate),
        "coordinator": {
            "host": fl_host,
            "port": int(fl_port),
            "expected_clients": int(fl_clients),
            "rounds": int(fl_rounds),
        },
        "edge_aggregators": edge_aggregators,
        "clients": fl_client_nodes,
    }
    os.makedirs(os.path.dirname(os.path.abspath(args.topology_file)), exist_ok=True)
    with open(args.topology_file, "w", encoding="utf-8") as f:
        json.dump(topo_manifest, f, indent=2)
    print(f"[OK] Wrote {args.topology_file}")

    _write_launch_scripts(topo_manifest, fl_role)
    print("[OK] Generated scripts/start_all.sh and scripts/stop_all.sh")

    if not ni:
        from src.bootstrap import bootstrap_database, verify_or_bootstrap_models
        try:
            print("[BOOTSTRAP] DB:", bootstrap_database())
        except Exception as e:
            print(f"[WARN] DB bootstrap skipped/failed ({e}). Verify DB service/credentials or use DB_TYPE=sqlite.")
        print("[BOOTSTRAP] Models:", verify_or_bootstrap_models())


if __name__ == "__main__":
    main()

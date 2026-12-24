"""
Centralized configuration loader for the Objective 3 Deployable Security Package.
Loads settings from .env (if present) and environment variables with smart auto-detection
so zero IPs, paths, or credentials need to be hardcoded in source files.
"""

import os
import subprocess
from dataclasses import dataclass

PROJECT_ROOT = os.path.abspath(os.path.join(os.path.dirname(__file__), ".."))


# [Function] _load_dotenv: handles load dotenv
def _load_dotenv(env_path: str) -> None:
    """Lightweight .env loader (no external dependency required)."""
    # Check: if not os.path.exists(env_path)
    if not os.path.exists(env_path):
        return
    with open(env_path, "r", encoding="utf-8") as f:
        for raw in f:
            line = raw.strip()
            # Check: if not line or line.startswith('#') or '=' not in line
            if not line or line.startswith("#") or "=" not in line:
                continue
            k, _, v = line.partition("=")
            k = k.strip()
            v = v.strip().strip('"').strip("'")
            # Check: if k and k not in os.environ
            if k and k not in os.environ:
                os.environ[k] = v


_load_dotenv(os.path.join(PROJECT_ROOT, ".env"))


# [Function] detect_default_iface: handles detect default iface
def detect_default_iface(fallback: str = "eno1") -> str:
    """Auto-detects the default-route network interface on Linux."""
    try:
        out = subprocess.check_output(
            ["ip", "route", "show", "default"], text=True, stderr=subprocess.DEVNULL, timeout=2
        )
        parts = out.strip().split()
        # Check: if 'dev' in parts
        if "dev" in parts:
            return parts[parts.index("dev") + 1]
    except Exception:
        pass
    return fallback


# [Function] _as_bool: handles as bool
def _as_bool(val: str, default: bool = False) -> bool:
    """Execute _as_bool (val, default) — handles as bool. Internal helper / entry point."""
    # Check: if val is None
    if val is None:
        return default
    return val.strip().lower() in ("1", "true", "yes", "y", "on")


@dataclass
# [Class] Obj3Config: defines component state and methods
class Obj3Config:
    """Obj3Config component in config.py. Internal helper / entry point."""
    project_root: str = PROJECT_ROOT
    # Objective 1 (Kafka semantic stream)
    kafka_bootstrap: str = os.environ.get("KAFKA_BOOTSTRAP", "127.0.0.1:9092")
    kafka_topic: str = os.environ.get("KAFKA_TOPIC", "city.telemetry.semantic")
    # Objective 2 (QoS SQLite / JSONL Logs / API)
    obj2_qos_db_path: str = os.environ.get(
        "OBJ2_QOS_DB_PATH", "/home/cse-dept/objective2_qos_phase1/logs/qos_metrics.db"
    )
    obj2_events_log: str = os.environ.get(
        "OBJ2_EVENTS_LOG", "/home/cse-dept/objective2_qos_phase1/logs/delivery_events/delivery_events.jsonl"
    )
    obj2_states_log: str = os.environ.get(
        "OBJ2_STATES_LOG", "/home/cse-dept/objective2_qos_phase1/logs/delivery_state_updates.jsonl"
    )
    obj2_api_url: str = os.environ.get("OBJ2_API_URL", "")
    # Network capture interface
    capture_iface: str = (
        detect_default_iface()
        if os.environ.get("CAPTURE_IFACE", "auto").strip().lower() == "auto"
        else os.environ.get("CAPTURE_IFACE", "eno1")
    )
    # Database backend
    db_type: str = os.environ.get("DB_TYPE", "postgres").lower()
    sqlite_path: str = os.environ.get(
        "SQLITE_PATH", os.path.join(PROJECT_ROOT, "data", "audit", "objective3_audit.db")
    )
    jsonl_path: str = os.environ.get(
        "JSONL_PATH", os.path.join(PROJECT_ROOT, "data", "audit", "security_events.jsonl")
    )
    pg_dsn: str = os.environ.get(
        "OBJ3_PG_DSN", "dbname=Digital_twin_dev_11 user=obj3_user password=obj3_pass host=127.0.0.1"
    )
    # ML models & auto-calibration
    model_dir: str = os.environ.get("MODEL_DIR", os.path.join(PROJECT_ROOT, "data", "models"))
    auto_bootstrap_models: bool = _as_bool(os.environ.get("AUTO_BOOTSTRAP_MODELS"), True)
    engine_b_auto_calibrate: bool = _as_bool(os.environ.get("ENGINE_B_AUTO_CALIBRATE"), True)
    # Federated Learning (Horizontal & Hierarchical)
    fl_topology: str = os.environ.get("FL_TOPOLOGY", "horizontal").lower()
    fl_role: str = os.environ.get("FL_ROLE", "standalone").lower()
    fl_host: str = os.environ.get("FL_HOST", "0.0.0.0")
    fl_port: int = int(os.environ.get("FL_PORT", "8765"))
    fl_upstream_url: str = os.environ.get("FL_UPSTREAM_URL", "http://127.0.0.1:8765")
    fl_algorithm: str = os.environ.get("FL_ALGORITHM", "fedtaps").lower()
    fl_clients: int = int(os.environ.get("FL_CLIENTS", "3"))
    fl_rounds: int = int(os.environ.get("FL_ROUNDS", "15"))
    fl_topk: float = float(os.environ.get("FL_TOPK", "0.25"))
    fl_trust_gate: float = float(os.environ.get("FL_TRUST_GATE", "0.40"))
    fl_zone_id: str = os.environ.get("FL_ZONE_ID", "vGW-1")
    fl_edge_port: int = int(os.environ.get("FL_EDGE_PORT", "8766"))
    fl_edge_rounds: int = int(os.environ.get("FL_EDGE_ROUNDS", "2"))
    fl_client_id: str = os.environ.get("CLIENT_ID", "vGW-1")
    fl_vgw_id: str = os.environ.get("VGW_ID", "vGW-1")
    fl_data_source: str = os.environ.get("FL_DATA_SOURCE", "live").lower()
    fl_data_npz: str = os.environ.get("FL_DATA_NPZ", "")
    fl_epochs: int = int(os.environ.get("FL_EPOCHS", "2"))
    # Dashboard & Auth
    dashboard_host: str = os.environ.get("DASHBOARD_HOST", "0.0.0.0")
    dashboard_port: int = int(os.environ.get("DASHBOARD_PORT", "8500"))
    admin_user: str = os.environ.get("ADMIN_USER", "NITK")
    admin_pass: str = os.environ.get("ADMIN_PASS", "123456")
    # Layer 5 PEP / SDN / Omada
    ovs_bridge: str = os.environ.get("OVS_BRIDGE", "br-obj3-test")
    ovs_dry_run: bool = _as_bool(os.environ.get("OVS_DRY_RUN"), True)
    omada_url: str = os.environ.get("OMADA_URL", "https://192.168.0.25:8043")
    omadac_id: str = os.environ.get("OMADAC_ID", "654876d2eb11979614e2ae2da932fe9a")
    omada_site_id: str = os.environ.get("OMADA_SITE_ID", "67c151a5d32fde07bb253505")
    omada_user: str = os.environ.get("OMADA_USER", "")
    omada_pass: str = os.environ.get("OMADA_PASS", "")
    omada_dry_run: bool = _as_bool(os.environ.get("OMADA_DRY_RUN"), True)
    # External OPA Policy Server & Dynamic Playbooks
    opa_url: str = os.environ.get("OPA_URL", "")
    playbook_dir: str = os.environ.get("PLAYBOOK_DIR", os.path.join(PROJECT_ROOT, "playbooks"))
    playbook_url: str = os.environ.get("PLAYBOOK_URL", "")
    # Layer 6 LLM Security Explainer (Ollama / OpenAI / Gemini / Fallback)
    llm_provider: str = os.environ.get("LLM_PROVIDER", "ollama").lower()
    llm_api_url: str = os.environ.get("LLM_API_URL", "http://127.0.0.1:11434")
    llm_model: str = os.environ.get("LLM_MODEL", "qwen2.5:1.5b")
    llm_api_key: str = os.environ.get("LLM_API_KEY", "")
    # Optional Grafana
    grafana_url: str = os.environ.get("GRAFANA_URL", "http://127.0.0.1:3005")
    grafana_user: str = os.environ.get("GRAFANA_USER", "admin")
    grafana_pass: str = os.environ.get("GRAFANA_PASS", "admin")


CONFIG = Obj3Config()

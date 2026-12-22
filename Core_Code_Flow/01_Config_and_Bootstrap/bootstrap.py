"""
First-run bootstrapper for Objective 3 Deployable Security Package:
  1. Auto-creates PostgreSQL tables (obj3_security_events, obj3_fl_rounds, obj3_dashboard_users)
  2. Seeds initial PBKDF2-HMAC-SHA256 admin user from CONFIG.admin_user / CONFIG.admin_pass
  3. Verifies MODEL_DIR artifacts and auto-bootstraps models if missing
"""

import os
import hashlib
from typing import Dict, Any, List
from src.config import CONFIG

REQUIRED_MODELS = [
    "scaler.joblib",
    "isolation_forest.joblib",
    "hist_gradient_boosting.joblib",
]

PG_SCHEMA_SQL = """
CREATE TABLE IF NOT EXISTS obj3_security_events (
    id SERIAL PRIMARY KEY,
    ts TIMESTAMPTZ DEFAULT NOW(),
    session_id TEXT,
    window_id TEXT,
    vgw_id TEXT,
    source_id TEXT,
    fused_verdict TEXT,
    fused_risk REAL,
    trust_score REAL,
    autonomy_level TEXT,
    policy_check TEXT,
    recommended_action TEXT,
    decision_action TEXT,
    incident_chain_id TEXT,
    pep_status TEXT
);
CREATE TABLE IF NOT EXISTS obj3_fl_rounds (
    id SERIAL PRIMARY KEY,
    ts TIMESTAMPTZ DEFAULT NOW(),
    round_num INT,
    algorithm TEXT,
    clients_json TEXT,
    total_samples INT,
    bytes_dense INT,
    bytes_sparse INT,
    compression_ratio REAL,
    global_accuracy REAL,
    global_macro_f1 REAL
);
CREATE TABLE IF NOT EXISTS obj3_dashboard_users (
    user_id TEXT PRIMARY KEY,
    password_hash TEXT NOT NULL,
    created_at TIMESTAMPTZ DEFAULT NOW()
);
"""


# [Function] _hash_password: handles hash password
def _hash_password(password: str) -> str:
    """Execute _hash_password (password) — handles hash password. Internal helper / entry point."""
    salt = os.urandom(16).hex()
    dk = hashlib.pbkdf2_hmac("sha256", password.encode("utf-8"), salt.encode("utf-8"), 100000).hex()
    return f"pbkdf2_sha256${salt}${dk}"


# [Function] bootstrap_database: handles bootstrap database
def bootstrap_database(force_admin: bool = False) -> Dict[str, Any]:
    """Ensures SQLite/PostgreSQL schema exists and at least one admin user is seeded."""
    os.makedirs(os.path.dirname(CONFIG.sqlite_path), exist_ok=True)
    # Check: if CONFIG.db_type != 'postgres'
    if CONFIG.db_type != "postgres":
        return {"db_type": "sqlite", "status": "OK", "sqlite_path": CONFIG.sqlite_path}

    import psycopg2
    with psycopg2.connect(CONFIG.pg_dsn) as conn:
        conn.autocommit = True
        with conn.cursor() as cur:
            cur.execute(
                "SELECT to_regclass('public.obj3_security_events'), "
                "to_regclass('public.obj3_fl_rounds'), "
                "to_regclass('public.obj3_dashboard_users');"
            )
            # Check: if any((x is None for x in cur.fetchone()))
            if any(x is None for x in cur.fetchone()):
                cur.execute(PG_SCHEMA_SQL)
            cur.execute("SELECT COUNT(*) FROM obj3_dashboard_users;")
            cnt = cur.fetchone()[0]
            seeded = False
            # Check: if cnt == 0 or force_admin
            if cnt == 0 or force_admin:
                cur.execute(
                    """INSERT INTO obj3_dashboard_users (user_id, password_hash)
                       VALUES (%s, %s)
                       ON CONFLICT (user_id) DO UPDATE SET password_hash = EXCLUDED.password_hash;""",
                    (CONFIG.admin_user, _hash_password(CONFIG.admin_pass)),
                )
                seeded = True
    return {"db_type": "postgres", "status": "OK", "admin_seeded": seeded, "admin_user": CONFIG.admin_user}


# [Function] verify_or_bootstrap_models: handles verify or bootstrap models
def verify_or_bootstrap_models() -> Dict[str, Any]:
    """Verifies required ML models in CONFIG.model_dir; auto-trains from dataset if missing."""
    os.makedirs(CONFIG.model_dir, exist_ok=True)
    missing: List[str] = [m for m in REQUIRED_MODELS if not os.path.exists(os.path.join(CONFIG.model_dir, m))]
    # Check: if not missing
    if not missing:
        return {"model_dir": CONFIG.model_dir, "status": "READY", "missing": []}

    dataset = os.path.join(CONFIG.project_root, "data", "processed", "master_dataset_v5.csv")
    # Check: if CONFIG.auto_bootstrap_models and os.path.exists(dataset)
    if CONFIG.auto_bootstrap_models and os.path.exists(dataset):
        from src.detectors.ml_anomaly import train_and_evaluate
        train_and_evaluate(dataset, CONFIG.model_dir)
        still_missing = [m for m in REQUIRED_MODELS if not os.path.exists(os.path.join(CONFIG.model_dir, m))]
        return {"model_dir": CONFIG.model_dir, "status": "TRAINED", "missing": still_missing}

    return {"model_dir": CONFIG.model_dir, "status": "MISSING_MODELS", "missing": missing}


# Check: if __name__ == '__main__'
if __name__ == "__main__":
    print("DB:", bootstrap_database())
    print("Models:", verify_or_bootstrap_models())

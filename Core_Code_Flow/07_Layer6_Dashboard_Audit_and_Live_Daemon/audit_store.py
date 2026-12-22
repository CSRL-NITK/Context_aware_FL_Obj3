"""
Layer 6: Structured Audit & Data Store (SQLite + JSONL + PostgreSQL sync).
Persists full per-layer traces (Layers 1 -> 5), L0/L1/L2 policy checks, FL rounds, and Analyst Feedback.
"""

import os
import json
import sqlite3
from datetime import datetime, timezone
from typing import Dict, Any, List, Optional
from src.config import CONFIG

PROJECT_ROOT = CONFIG.project_root
DEFAULT_DB = CONFIG.sqlite_path
DEFAULT_JSONL = CONFIG.jsonl_path


# [Class] AuditStore: defines component state and methods
class AuditStore:
    """Stores security events, FL rounds, and analyst feedback in SQLite, JSONL, and PostgreSQL."""
    # [Function] __init__: handles init  
    def __init__(self, db_path: str = DEFAULT_DB, jsonl_path: str = DEFAULT_JSONL):
        """Initialize AuditStore state, configuration, and runtime dependencies. Called by: federated/fl_http_client.py, federated/fl_http_server.py, federated/fl_model.py."""
        self.db_path = db_path
        self.jsonl_path = jsonl_path
        os.makedirs(os.path.dirname(self.db_path), exist_ok=True)
        self._init_db()

    # [Function] _init_db: handles init db
    def _init_db(self):
        """Creates SQLite tables (security_events, fl_rounds, analyst_feedback) and migrates missing columns."""
        with sqlite3.connect(self.db_path) as conn:
            conn.execute("""
                CREATE TABLE IF NOT EXISTS security_events (
                    id INTEGER PRIMARY KEY AUTOINCREMENT,
                    timestamp_utc TEXT,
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
                    pep_status TEXT,
                    layer1_json TEXT,
                    layer2_json TEXT,
                    layer3_4_json TEXT,
                    layer5_json TEXT
                )
            """)
            existing_cols = {r[1] for r in conn.execute("PRAGMA table_info(security_events)").fetchall()}
            for col, ctype in [
                ("session_id", "TEXT"),
                ("autonomy_level", "TEXT"),
                ("policy_check", "TEXT"),
                ("recommended_action", "TEXT"),
                ("incident_chain_id", "TEXT"),
                ("layer1_json", "TEXT"),
                ("layer2_json", "TEXT"),
                ("layer3_4_json", "TEXT"),
                ("layer5_json", "TEXT"),
            ]:
                # Check: if col not in existing_cols
                if col not in existing_cols:
                    conn.execute(f"ALTER TABLE security_events ADD COLUMN {col} {ctype}")

            conn.execute("""
                CREATE TABLE IF NOT EXISTS fl_rounds (
                    id INTEGER PRIMARY KEY AUTOINCREMENT,
                    timestamp_utc TEXT,
                    round_num INTEGER,
                    algorithm TEXT,
                    mu REAL,
                    topk_ratio REAL,
                    clients_json TEXT,
                    total_samples INTEGER,
                    bytes_dense INTEGER,
                    bytes_sparse INTEGER,
                    compression_ratio REAL,
                    global_accuracy REAL,
                    global_macro_f1 REAL
                )
            """)
            fl_cols = {r[1] for r in conn.execute("PRAGMA table_info(fl_rounds)").fetchall()}
            for col, ctype in [
                ("algorithm", "TEXT"),
                ("mu", "REAL"),
                ("topk_ratio", "REAL"),
                ("bytes_dense", "INTEGER"),
                ("bytes_sparse", "INTEGER"),
                ("compression_ratio", "REAL"),
            ]:
                # Check: if col not in fl_cols
                if col not in fl_cols:
                    conn.execute(f"ALTER TABLE fl_rounds ADD COLUMN {col} {ctype}")

            conn.execute("""
                CREATE TABLE IF NOT EXISTS analyst_feedback (
                    id INTEGER PRIMARY KEY AUTOINCREMENT,
                    timestamp_utc TEXT,
                    window_id TEXT,
                    system_verdict TEXT,
                    analyst_label TEXT,
                    note TEXT
                )
            """)

    # [Function] log_security_event: handles log security event
    def log_security_event(
        self,
        decision: Dict[str, Any],
        pep_record: Dict[str, Any],
        layer1_row: Optional[Dict[str, Any]] = None,
        layer2_event: Optional[Dict[str, Any]] = None,
        session_id: str = "default",
    ):
        """Persists a processed window across SQLite, append-only JSONL, and PostgreSQL."""
        ts = datetime.now(timezone.utc).isoformat()
        pep_status = pep_record.get("ovs_result", {}).get("status", "NO_OP")
        chain_id = decision.get("incident_chain_id", "NONE")
        autonomy = decision.get("autonomy_level", "L0")
        pcheck = decision.get("policy_check", "PASSED_L0")
        rec_act = decision.get("recommended_action", decision.get("decision_action", "ALLOW"))

        with sqlite3.connect(self.db_path) as conn:
            conn.execute(
                """INSERT INTO security_events
                   (timestamp_utc, session_id, window_id, vgw_id, source_id, fused_verdict,
                    fused_risk, trust_score, autonomy_level, policy_check, recommended_action,
                    decision_action, incident_chain_id, pep_status,
                    layer1_json, layer2_json, layer3_4_json, layer5_json)
                   VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)""",
                (
                    ts, session_id, decision.get("window_id"), decision.get("vgw_id"),
                    decision.get("source_id"), decision.get("fused_verdict"),
                    float(decision.get("fused_risk", 0.0)), float(decision.get("trust_score", 1.0)),
                    autonomy, pcheck, rec_act,
                    decision.get("decision_action"), chain_id, pep_status,
                    json.dumps(layer1_row or {}), json.dumps(layer2_event or {}),
                    json.dumps(decision), json.dumps(pep_record),
                ),
            )
        with open(self.jsonl_path, "a", encoding="utf-8") as f:
            f.write(json.dumps({
                "timestamp_utc": ts, "session_id": session_id, "window_id": decision.get("window_id"),
                "vgw_id": decision.get("vgw_id"), "source_id": decision.get("source_id"),
                "fused_verdict": decision.get("fused_verdict"), "fused_risk": decision.get("fused_risk"),
                "trust_score": decision.get("trust_score"), "autonomy_level": autonomy,
                "policy_check": pcheck, "recommended_action": rec_act,
                "decision_action": decision.get("decision_action"),
                "incident_chain_id": chain_id, "pep_status": pep_status,
            }) + "\n")

        # Check: if self.db_path == DEFAULT_DB and CONFIG.db_type == 'postgres'
        if self.db_path == DEFAULT_DB and CONFIG.db_type == "postgres":
            try:
                import psycopg2
                with psycopg2.connect(CONFIG.pg_dsn) as pg:
                    with pg.cursor() as cur:
                        cur.execute(
                            """INSERT INTO obj3_security_events
                               (ts, session_id, window_id, vgw_id, source_id, fused_verdict, fused_risk,
                                trust_score, autonomy_level, policy_check, recommended_action,
                                decision_action, incident_chain_id, pep_status)
                               VALUES (%s, %s, %s, %s, %s, %s, %s, %s, %s, %s, %s, %s, %s, %s)""",
                            (ts, session_id, decision.get("window_id"), decision.get("vgw_id"), decision.get("source_id"),
                             decision.get("fused_verdict"), float(decision.get("fused_risk", 0.0)), float(decision.get("trust_score", 1.0)),
                             autonomy, pcheck, rec_act,
                             decision.get("decision_action"), chain_id, pep_status),
                        )
            except Exception:
                pass

    # [Function] log_fl_round: handles log fl round
    def log_fl_round(
        self,
        round_num: int,
        clients: List[str],
        total_samples: int,
        global_acc: float,
        global_f1: float,
        algorithm: str = "FedProx+TopK",
        mu: float = 0.05,
        topk_ratio: float = 0.25,
        bytes_dense: int = 0,
        bytes_sparse: int = 0,
    ):
        """Execute AuditStore.log_fl_round (round_num, clients, total_samples, global_acc, global_f1) — handles log fl round. Called by: federated/fl_http_server.py."""
        ts = datetime.now(timezone.utc).isoformat()
        """Logs a Federated Learning round with dense/sparse byte counts and compression ratio."""
        comp = round(bytes_dense / max(1, bytes_sparse), 2) if bytes_sparse > 0 else 1.0
        with sqlite3.connect(self.db_path) as conn:
            conn.execute(
                """INSERT INTO fl_rounds
                   (timestamp_utc, round_num, algorithm, mu, topk_ratio, clients_json,
                    total_samples, bytes_dense, bytes_sparse, compression_ratio,
                    global_accuracy, global_macro_f1)
                   VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)""",
                (ts, round_num, algorithm, mu, topk_ratio, json.dumps(clients),
                 total_samples, bytes_dense, bytes_sparse, comp, global_acc, global_f1),
            )

        # Mirror FL round metrics to PostgreSQL so Grafana updates immediately
        if self.db_path == DEFAULT_DB and CONFIG.db_type == "postgres":
            try:
                import psycopg2
                with psycopg2.connect(CONFIG.pg_dsn) as pg:
                    with pg.cursor() as cur:
                        cur.execute(
                            """INSERT INTO obj3_fl_rounds
                               (ts, round_num, algorithm, clients_json, total_samples,
                                bytes_dense, bytes_sparse, compression_ratio, global_accuracy, global_macro_f1)
                               VALUES (%s, %s, %s, %s, %s, %s, %s, %s, %s, %s)""",
                            (ts, round_num, algorithm, json.dumps(clients), total_samples,
                             bytes_dense, bytes_sparse, comp, global_acc, global_f1),
                        )
            except Exception:
                pass

    # [Function] log_feedback: handles log feedback
    def log_feedback(self, window_id: str, system_verdict: str, analyst_label: str, note: str = "") -> Dict[str, Any]:
        """Execute AuditStore.log_feedback (window_id, system_verdict, analyst_label, note) — handles log feedback. Called by: audit/dashboard_server.py."""
        ts = datetime.now(timezone.utc).isoformat()
        with sqlite3.connect(self.db_path) as conn:
            conn.execute(
                """INSERT INTO analyst_feedback (timestamp_utc, window_id, system_verdict, analyst_label, note)
                   VALUES (?, ?, ?, ?, ?)""",
                (ts, window_id, system_verdict, analyst_label, note),
            )
        return {"timestamp_utc": ts, "window_id": window_id, "system_verdict": system_verdict, "analyst_label": analyst_label, "note": note}

    # [Function] get_summary: handles get summary
    def get_summary(self) -> Dict[str, Any]:
        """Returns total logged counts for security events, FL rounds, and analyst feedback."""
        with sqlite3.connect(self.db_path) as conn:
            sec_cnt = conn.execute("SELECT COUNT(*) FROM security_events").fetchone()[0]
            fl_cnt = conn.execute("SELECT COUNT(*) FROM fl_rounds").fetchone()[0]
            fb_cnt = conn.execute("SELECT COUNT(*) FROM analyst_feedback").fetchone()[0]
        return {"security_events_logged": sec_cnt, "fl_rounds_logged": fl_cnt, "feedback_logged": fb_cnt}

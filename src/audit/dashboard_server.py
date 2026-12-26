"""
Layer 6: Neat Application Status, Grafana & Analyst Feedback Dashboard (192.168.0.21:8500).
Displays live Objective 1 semantic stations discovered from Kafka `city.telemetry.semantic`,
plus Grafana (:3005 ?kiosk), Light/Dark theme switch, 3D domain-specific device models,
and Analyst Feedback.
"""

import os
import sys
import json
import time
import hmac
import hashlib
import sqlite3
import argparse
from http.cookies import SimpleCookie
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer

PROJECT_ROOT = os.path.abspath(os.path.join(os.path.dirname(__file__), "..", ".."))
# Check: if PROJECT_ROOT not in sys.path
if PROJECT_ROOT not in sys.path:
    sys.path.insert(0, PROJECT_ROOT)

from src.config import CONFIG
from src.audit.audit_store import AuditStore, DEFAULT_DB
from src.audit.llm_explainer import LLMExplainer

STATIONS_FILE = os.path.join(PROJECT_ROOT, "data", "audit", "semantic_stations.json")
PG_DSN = CONFIG.pg_dsn
SESSION_SECRET = os.environ.get("OBJ3_SESSION_SECRET", os.urandom(32).hex()).encode("utf-8")
SESSION_TTL_SEC = 12 * 3600


# [Function] _verify_pg_user: handles verify pg user
def _verify_pg_user(user_id: str, password: str) -> bool:
    """Verifies User ID and PBKDF2-SHA256 password hash against PostgreSQL obj3_dashboard_users."""
    # Check: if not user_id or not password
    if not user_id or not password:
        return False
    try:
        import psycopg2
        with psycopg2.connect(PG_DSN) as conn:
            with conn.cursor() as cur:
                cur.execute("SELECT password_hash FROM obj3_dashboard_users WHERE user_id = %s;", (user_id,))
                row = cur.fetchone()
        # Check: if not row
        if not row:
            return False
        parts = row[0].split("$")
        # Check: if len(parts) != 3 or parts[0] != 'pbkdf2_sha256'
        if len(parts) != 3 or parts[0] != "pbkdf2_sha256":
            return False
        _, salt, expected_hex = parts
        dk = hashlib.pbkdf2_hmac("sha256", password.encode("utf-8"), salt.encode("utf-8"), 100000).hex()
        return hmac.compare_digest(dk, expected_hex)
    except Exception:
        return False


# [Function] _make_session_token: handles make session token
def _make_session_token(user_id: str) -> str:
    """Creates an HMAC-SHA256 signed session cookie token with a 12-hour TTL."""
    exp = int(time.time()) + SESSION_TTL_SEC
    payload = f"{user_id}|{exp}"
    sig = hmac.new(SESSION_SECRET, payload.encode("utf-8"), hashlib.sha256).hexdigest()
    return f"{payload}|{sig}"


# [Function] _verify_session_token: handles verify session token
def _verify_session_token(token: str):
    """Execute _verify_session_token (token) — handles verify session token. Internal helper / entry point."""
    try:
        parts = token.split("|")
        # Check: if len(parts) != 3
        if len(parts) != 3:
            return None
        user_id, exp_str, sig = parts
        # Check: if int(exp_str) < int(time.time())
        if int(exp_str) < int(time.time()):
            return None
        expected = hmac.new(SESSION_SECRET, f"{user_id}|{exp_str}".encode("utf-8"), hashlib.sha256).hexdigest()
        # Check: if hmac.compare_digest(sig, expected)
        if hmac.compare_digest(sig, expected):
            return user_id
    except Exception:
        pass
    return None


HTML_PAGE = """<!DOCTYPE html>
<html lang="en" data-theme="dark">
<head>
<meta charset="utf-8" />
<title>Objective 3 — Layer 6 Dashboard</title>
<style>
  :root, [data-theme="dark"] {
    --bg: linear-gradient(135deg, #0c2342 0%, #0b2e2b 50%, #111827 100%);
    --panel: rgba(30, 41, 59, 0.52);
    --panel-apps-bg: linear-gradient(135deg, rgba(30,64,175,0.44) 0%, rgba(29,78,216,0.26) 50%, rgba(14,116,144,0.40) 100%);
    --panel-grafana-bg: linear-gradient(135deg, rgba(126,34,206,0.42) 0%, rgba(107,33,168,0.26) 50%, rgba(79,70,229,0.38) 100%);
    --panel-feedback-bg: linear-gradient(135deg, rgba(71,85,105,0.44) 0%, rgba(51,65,85,0.28) 50%, rgba(30,41,59,0.42) 100%);
    --border: rgba(255, 255, 255, 0.08);
    --glass-shadow: 0 10px 30px rgba(0, 0, 0, 0.28), inset 0 1px 0 rgba(255, 255, 255, 0.07);
    --card-normal-bg: linear-gradient(135deg, rgba(16,185,129,0.40) 0%, rgba(5,150,105,0.24) 50%, rgba(4,120,87,0.42) 100%);
    --card-attack-bg: linear-gradient(135deg, rgba(239,68,68,0.44) 0%, rgba(185,28,28,0.26) 50%, rgba(153,27,27,0.45) 100%);
    --card-fault-bg: linear-gradient(135deg, rgba(245,158,11,0.42) 0%, rgba(217,119,6,0.25) 50%, rgba(180,83,9,0.42) 100%);
    --card-abstain-bg: linear-gradient(135deg, rgba(100,116,139,0.38) 0%, rgba(71,85,105,0.24) 50%, rgba(51,65,85,0.40) 100%);
    --input-bg: rgba(15, 23, 42, 0.65); --thead-bg: linear-gradient(135deg, rgba(2, 6, 23, 0.88), rgba(15, 23, 42, 0.82)); --heading: #f8fafc;
    --text: #e2e8f0; --muted: #cbd5e1;
    --normal: #10b981; --fault: #f59e0b; --attack: #ef4444; --abstain: #64748b;
    --badge-normal-text: #6ee7b7; --badge-fault-text: #fde68a;
    --badge-attack-text: #fca5a5; --badge-abstain-text: #e2e8f0;
  }
  [data-theme="light"] {
    --bg: linear-gradient(135deg, #bae6fd 0%, #a7f3d0 50%, #99f6e4 100%);
    --panel: rgba(255, 255, 255, 0.56);
    --panel-apps-bg: linear-gradient(135deg, rgba(147,197,253,0.62) 0%, rgba(186,230,253,0.46) 50%, rgba(125,211,252,0.58) 100%);
    --panel-grafana-bg: linear-gradient(135deg, rgba(216,180,254,0.62) 0%, rgba(233,213,255,0.46) 50%, rgba(196,181,253,0.60) 100%);
    --panel-feedback-bg: linear-gradient(135deg, rgba(148,163,184,0.68) 0%, rgba(178,190,205,0.58) 50%, rgba(100,116,139,0.56) 100%);
    --border: rgba(255, 255, 255, 0.28);
    --glass-shadow: 0 10px 28px rgba(15, 23, 42, 0.07), inset 0 1px 0 rgba(255, 255, 255, 0.28);
    --card-normal-bg: linear-gradient(135deg, rgba(110,231,183,0.65) 0%, rgba(167,243,208,0.48) 50%, rgba(52,211,153,0.56) 100%);
    --card-attack-bg: linear-gradient(135deg, rgba(252,165,165,0.68) 0%, rgba(254,202,202,0.50) 50%, rgba(248,113,113,0.58) 100%);
    --card-fault-bg: linear-gradient(135deg, rgba(253,224,71,0.66) 0%, rgba(254,240,138,0.48) 50%, rgba(251,191,36,0.58) 100%);
    --card-abstain-bg: linear-gradient(135deg, rgba(203,213,225,0.64) 0%, rgba(226,232,240,0.48) 50%, rgba(148,163,184,0.52) 100%);
    --input-bg: rgba(255, 255, 255, 0.72); --thead-bg: linear-gradient(135deg, rgba(148, 163, 184, 0.42), rgba(203, 213, 225, 0.48)); --heading: #0f172a;
    --text: #0f172a; --muted: #334155;
    --normal: #059669; --fault: #d97706; --attack: #dc2626; --abstain: #64748b;
    --badge-normal-text: #065f46; --badge-fault-text: #92400e;
    --badge-attack-text: #991b1b; --badge-abstain-text: #334155;
  }
  * { box-sizing: border-box; }
  body {
    font-family: 'Segoe UI', system-ui, sans-serif;
    background: var(--bg); color: var(--text);
    margin: 0; padding: 24px;
    transition: background 0.25s ease, color 0.25s ease;
  }
  header { display: flex; justify-content: space-between; align-items: center; gap: 12px; flex-wrap: wrap; margin-bottom: 22px; }
  h1 { font-size: 20px; margin: 0; font-weight: 600; color: var(--heading); }
  .header-right { display: flex; align-items: center; gap: 10px; flex-wrap: wrap; }
  .pill { font-size: 12px; color: var(--muted); background: var(--panel); border: 1px solid var(--border); padding: 6px 12px; border-radius: 999px; }
  .theme-btn {
    display: inline-flex; align-items: center; gap: 6px;
    background: var(--panel); color: var(--text); border: 1px solid var(--border);
    padding: 6px 13px; border-radius: 999px; font-size: 12px; font-weight: 600;
    cursor: pointer; transition: border-color 0.2s, transform 0.15s;
  }
  .theme-btn:hover { border-color: #0284c7; transform: translateY(-1px); }

  .panel {
    background: var(--panel); border: 1px solid var(--border); border-radius: 16px;
    padding: 18px 20px; margin-bottom: 20px;
    backdrop-filter: blur(18px) saturate(160%); -webkit-backdrop-filter: blur(18px) saturate(160%);
    box-shadow: var(--glass-shadow);
    transition: background 0.25s ease, border-color 0.25s ease;
  }
  .panel-apps     { background: var(--panel-apps-bg); }
  .panel-grafana  { background: var(--panel-grafana-bg); }
  .panel-feedback { background: var(--panel-feedback-bg); }
  .panel-head { display: flex; justify-content: space-between; align-items: center; margin-bottom: 14px; }
  .panel-head h2 { font-size: 15px; margin: 0; font-weight: 600; color: var(--heading); }

  .apps-grid { display: grid; grid-template-columns: repeat(auto-fit, minmax(220px, 1fr)); gap: 18px; perspective: 900px; }
  .app-card {
    background: var(--card-abstain-bg);
    backdrop-filter: blur(14px) saturate(150%); -webkit-backdrop-filter: blur(14px) saturate(150%);
    box-shadow: var(--glass-shadow);
    border: 1px solid var(--border); border-radius: 14px; padding: 20px 16px;
    text-align: center; cursor: default;
    transition: transform 0.35s cubic-bezier(.22,.61,.36,1), box-shadow 0.35s ease, border-color 0.35s ease, background 0.25s ease;
    transform-style: preserve-3d;
  }
  .app-card:hover { transform: translateY(-7px) rotateX(8deg) rotateY(-6deg) scale(1.03); }
  .app-card.NORMAL  { background: var(--card-normal-bg); }
  .app-card.FAULT   { background: var(--card-fault-bg); }
  .app-card.ATTACK  { background: var(--card-attack-bg); }
  .app-card.ABSTAIN { background: var(--card-abstain-bg); }
  .app-card.NORMAL:hover  { border-color: rgba(16, 185, 129, 0.35);  box-shadow: 0 14px 28px rgba(16, 185, 129, 0.16), inset 0 1px 0 rgba(255,255,255,0.18); }
  .app-card.FAULT:hover   { border-color: rgba(245, 158, 11, 0.35);  box-shadow: 0 14px 28px rgba(245, 158, 11, 0.18), inset 0 1px 0 rgba(255,255,255,0.18); }
  .app-card.ATTACK:hover  { border-color: rgba(239, 68, 68, 0.38);   box-shadow: 0 14px 28px rgba(239, 68, 68, 0.20), inset 0 1px 0 rgba(255,255,255,0.18); }
  .app-card.ABSTAIN:hover { border-color: rgba(148, 163, 184, 0.30); box-shadow: 0 14px 28px rgba(100, 116, 139, 0.16), inset 0 1px 0 rgba(255,255,255,0.18); }

  /* 3D Scene & Hover Rotation (same animation style as original cube) */
  .scene-3d { width: 84px; height: 84px; margin: 4px auto 14px; perspective: 460px; display: flex; align-items: center; justify-content: center; }
  .model-3d {
    width: 68px; height: 68px; position: relative;
    transform-style: preserve-3d;
    transform: rotateX(-20deg) rotateY(30deg);
    transition: transform 0.55s cubic-bezier(.22,.61,.36,1);
  }
  .app-card:hover .model-3d { transform: rotateX(-12deg) rotateY(212deg) scale(1.08); }

  /* State Accent Colors for 3D Parts */
  .NORMAL  { --m-hi: #34d399; --m-mid: #059669; --m-lo: #064e3b; --m-glow: rgba(16,185,129,0.55); }
  .FAULT   { --m-hi: #fbbf24; --m-mid: #d97706; --m-lo: #78350f; --m-glow: rgba(245,158,11,0.55); }
  .ATTACK  { --m-hi: #f87171; --m-mid: #dc2626; --m-lo: #7f1d1d; --m-glow: rgba(239,68,68,0.72); }
  .ABSTAIN { --m-hi: #94a3b8; --m-mid: #475569; --m-lo: #1e293b; --m-glow: rgba(148,163,184,0.35); }
  .ATTACK .model-3d { animation: pulseAttack 1.4s infinite alternate; }
  @keyframes pulseAttack { from { filter: brightness(1); } to { filter: brightness(1.32); } }

  /* Reusable 3D Box Primitive inside model-3d */
  .p3d { position: absolute; left: 50%; top: 50%; transform-style: preserve-3d; }
  .p3d .f {
    position: absolute; inset: 0;
    border: 1px solid rgba(255,255,255,0.16);
    background: linear-gradient(145deg, var(--m-hi), var(--m-lo));
    box-shadow: inset 0 0 10px var(--m-glow);
    opacity: 0.92;
  }

  /* 1) Hydroponics 3D Model: Reservoir + 2 Grow Trays + LED Light Bar + Plant Pods */
  .m-hydro .tray-base { width: 52px; height: 14px; margin: -7px 0 0 -26px; transform: translateY(20px); }
  .m-hydro .tray-base .f { border-radius: 3px; }
  .m-hydro .tray-mid  { width: 46px; height: 10px; margin: -5px 0 0 -23px; transform: translateY(2px); }
  .m-hydro .tray-top  { width: 46px; height: 6px;  margin: -3px 0 0 -23px; transform: translateY(-22px); }
  .m-hydro .tray-top .f { background: linear-gradient(90deg, #e0f2fe, #7dd3fc); box-shadow: 0 0 12px rgba(125,211,252,0.75); }
  .m-hydro .post-l { width: 5px; height: 42px; margin: -21px 0 0 -2.5px; transform: translate3d(-19px, -2px, 0); }
  .m-hydro .post-r { width: 5px; height: 42px; margin: -21px 0 0 -2.5px; transform: translate3d(19px, -2px, 0); }
  .m-hydro .pod {
    width: 10px; height: 12px; margin: -6px 0 0 -5px;
    border-radius: 50% 50% 20% 20%;
    background: radial-gradient(circle at 35% 30%, #86efac, #15803d);
    box-shadow: 0 0 6px rgba(74,222,128,0.6);
  }

  /* 2) Water Testbed 3D Model: Cylindrical Tank + Water Level + Top Ultrasonic Sensor */
  .m-water .tank-seg {
    position: absolute; left: 50%; top: 50%;
    width: 18px; height: 44px; margin: -22px 0 0 -9px;
    border-radius: 2px;
    border: 1px solid rgba(255,255,255,0.22);
    background: linear-gradient(180deg, rgba(255,255,255,0.16) 0%, var(--m-mid) 42%, var(--m-lo) 100%);
    box-shadow: inset 0 0 8px var(--m-glow);
  }
  .m-water .cap { width: 38px; height: 8px; margin: -4px 0 0 -19px; transform: translateY(-24px); }
  .m-water .cap .f { background: linear-gradient(145deg, #cbd5e1, #475569); border-radius: 4px; }
  .m-water .eye {
    position: absolute; left: 50%; top: 50%;
    width: 9px; height: 9px; margin: -4.5px 0 0 -4.5px;
    border-radius: 50%; background: radial-gradient(circle, #e0f2fe, #0284c7);
    border: 1.5px solid #94a3b8;
  }

  /* 3) Indoor Air Quality (IAQ) 3D Model: Slanted Sensor Pod + Vents + Status Ring */
  .m-iaq .chassis { width: 46px; height: 38px; margin: -19px 0 0 -23px; transform: translateY(4px); }
  .m-iaq .chassis .f { border-radius: 8px; }
  .m-iaq .chassis .f-front {
    background: linear-gradient(160deg, var(--m-hi), var(--m-lo));
  }
  .m-iaq .chassis .f-front::after {
    content: ""; position: absolute; left: 8px; right: 8px; top: 10px; height: 14px;
    background: repeating-linear-gradient(180deg, rgba(15,23,42,0.55) 0 2px, transparent 2px 5px);
    border-radius: 2px;
  }
  .m-iaq .ring {
    width: 30px; height: 6px; margin: -3px 0 0 -15px;
    transform: translateY(-18px);
  }
  .m-iaq .ring .f { background: var(--m-hi); box-shadow: 0 0 12px var(--m-glow); border-radius: 4px; }

  /* 4) Outdoor Air Quality (OAQ) 3D Model: Multi-Louvered Stevenson Shield + Pole + Cap */
  .m-oaq .pole { width: 8px; height: 22px; margin: -11px 0 0 -4px; transform: translateY(20px); }
  .m-oaq .pole .f { background: linear-gradient(90deg, #94a3b8, #475569); }
  .m-oaq .louver1 { width: 38px; height: 7px; margin: -3.5px 0 0 -19px; transform: translateY(6px); }
  .m-oaq .louver2 { width: 42px; height: 7px; margin: -3.5px 0 0 -21px; transform: translateY(-3px); }
  .m-oaq .louver3 { width: 38px; height: 7px; margin: -3.5px 0 0 -19px; transform: translateY(-12px); }
  .m-oaq .solar   { width: 34px; height: 5px; margin: -2.5px 0 0 -17px; transform: translateY(-22px) rotateX(12deg); }
  .m-oaq .solar .f { background: linear-gradient(135deg, #1e3a8a, #0f172a); border-color: #60a5fa; }

  .app-name { font-size: 15px; font-weight: 600; color: var(--heading); margin-bottom: 4px; }
  .app-sub  { font-size: 11px; color: var(--muted); margin-bottom: 10px; }
  .status-badge { display: inline-block; padding: 3px 10px; border-radius: 999px; font-size: 11px; font-weight: 700; letter-spacing: 0.4px; }
  .badge-NORMAL  { background: rgba(16,185,129,0.16); color: var(--badge-normal-text);  border: 1px solid rgba(16,185,129,0.4); }
  .badge-FAULT   { background: rgba(245,158,11,0.16); color: var(--badge-fault-text);   border: 1px solid rgba(245,158,11,0.4); }
  .badge-ATTACK  { background: rgba(239,68,68,0.18);  color: var(--badge-attack-text);  border: 1px solid rgba(239,68,68,0.45); }
  .badge-ABSTAIN { background: rgba(100,116,139,0.2); color: var(--badge-abstain-text); border: 1px solid rgba(148,163,184,0.35); }

  .split { display: grid; grid-template-columns: 1fr; gap: 20px; }
  iframe { width: 100%; height: 62vh; min-height: 540px; border: 1px solid var(--border); border-radius: 8px; background: #000000; }
  #grafana-frame[data-gf-theme="light"] { background: #ffffff; border-color: #e2e8f0; }
  .btn {
    display: inline-flex; align-items: center; gap: 6px;
    background: linear-gradient(135deg, #0284c7, #0369a1);
    color: #fff; border: 1px solid rgba(255,255,255,0.18);
    padding: 8px 15px; border-radius: 8px; font-size: 12px; font-weight: 600;
    cursor: pointer; text-decoration: none;
    box-shadow: 0 4px 12px rgba(2, 132, 199, 0.22);
    transition: transform 0.15s ease, box-shadow 0.2s ease, filter 0.2s ease;
  }
  .btn:hover { transform: translateY(-1px); filter: brightness(1.08); box-shadow: 0 6px 16px rgba(2, 132, 199, 0.30); }
  .btn-ai {
    background: linear-gradient(135deg, #4f46e5, #0284c7);
    box-shadow: 0 4px 12px rgba(79, 70, 229, 0.24);
  }
  .btn-ai:hover { box-shadow: 0 6px 18px rgba(79, 70, 229, 0.34); }
  @keyframes llmReveal {
    from { opacity: 0; transform: translateY(-8px) scale(0.99); }
    to   { opacity: 1; transform: translateY(0) scale(1); }
  }
  @keyframes pulseGlow {
    0%, 100% { box-shadow: 0 8px 24px rgba(2, 132, 199, 0.14), inset 0 1px 0 rgba(255,255,255,0.12); }
    50%      { box-shadow: 0 8px 28px rgba(99, 102, 241, 0.24), inset 0 1px 0 rgba(255,255,255,0.18); }
  }
  .llm-card {
    display: none; position: relative; overflow: hidden;
    margin-bottom: 16px; padding: 16px 18px;
    border-radius: 12px; border: 1px solid rgba(56, 189, 248, 0.26);
    background: linear-gradient(135deg, rgba(56,189,248,0.10) 0%, rgba(99,102,241,0.08) 50%, var(--input-bg) 100%);
    backdrop-filter: blur(16px) saturate(150%); -webkit-backdrop-filter: blur(16px) saturate(150%);
    font-size: 13px; line-height: 1.6;
    animation: llmReveal 0.35s cubic-bezier(.22,.61,.36,1) forwards, pulseGlow 4s ease-in-out infinite;
  }
  .llm-card::before {
    content: ""; position: absolute; left: 0; top: 0; bottom: 0; width: 4px;
    background: linear-gradient(180deg, #38bdf8, #6366f1);
  }
  .llm-hdr { display: flex; justify-content: space-between; align-items: center; margin-bottom: 8px; padding-bottom: 6px; border-bottom: 1px solid var(--border); }
  .llm-title { display: inline-flex; align-items: center; gap: 7px; font-weight: 700; font-size: 13px; color: var(--heading); }
  .llm-badge { font-size: 11px; font-weight: 600; color: #38bdf8; background: rgba(56,189,248,0.12); border: 1px solid rgba(56,189,248,0.30); padding: 2px 9px; border-radius: 999px; }
  .fb-form { display: grid; gap: 10px; margin-bottom: 14px; }
  .fb-row { display: grid; grid-template-columns: 1fr 1fr; gap: 10px; }
  input, select {
    width: 100%; background: var(--input-bg); color: var(--text);
    border: 1px solid var(--border); border-radius: 8px; padding: 9px 12px; font-size: 13px;
    transition: border-color 0.2s ease, box-shadow 0.2s ease;
    outline: none;
  }
  input:focus, select:focus {
    border-color: #38bdf8;
    box-shadow: 0 0 0 3px rgba(56, 189, 248, 0.16);
  }
  select {
    appearance: none; -webkit-appearance: none; -moz-appearance: none;
    padding-right: 34px; cursor: pointer; font-weight: 500;
    background-image: url("data:image/svg+xml,%3Csvg xmlns='http://www.w3.org/2000/svg' width='12' height='12' viewBox='0 0 24 24' fill='none' stroke='%2394a3b8' stroke-width='2.5' stroke-linecap='round' stroke-linejoin='round'%3E%3Cpolyline points='6 9 12 15 18 9'%3E%3C/polyline%3E%3C/svg%3E");
    background-repeat: no-repeat;
    background-position: right 12px center;
  }
  select option { background: #0f172a; color: #f8fafc; }
  [data-theme="light"] select option { background: #ffffff; color: #0f172a; }
  .table-box {
    border: 1px solid var(--border);
    border-radius: 12px;
    overflow: hidden;
    background: var(--input-bg);
    backdrop-filter: blur(12px);
    -webkit-backdrop-filter: blur(12px);
    box-shadow: 0 6px 20px rgba(0, 0, 0, 0.12), inset 0 1px 0 rgba(255, 255, 255, 0.08);
  }
  table { width: 100%; border-collapse: collapse; font-size: 12.5px; }
  thead tr { background: var(--thead-bg); }
  th, td { padding: 10px 12px; border-bottom: 1px solid var(--border); text-align: left; }
  tbody tr:last-child td { border-bottom: none; }
  tbody tr:hover { background: rgba(56, 189, 248, 0.06); }
  th { color: var(--muted); font-weight: 600; font-size: 11.5px; text-transform: uppercase; letter-spacing: 0.4px; }
</style>
</head>
<body>
  <header>
    <h1>Objective 3 — Layer 6 Operations Dashboard</h1>
    <div class="header-right">
      <a class="btn" href="/chains" style="background:linear-gradient(135deg,#6366f1,#0284c7);">Event Graph &amp; Chains</a>
      <div class="pill">Obj 1 Source: Kafka city.telemetry.semantic (:9092)</div>
      <button id="theme-toggle" class="theme-btn" type="button" onclick="toggleTheme()">☀️ Light Mode</button>
      <button class="theme-btn" type="button" onclick="logoutUser()">Logout</button>
    </div>
  </header>

  <section class="panel panel-apps">
    <div class="panel-head">
      <h2>Applications Health (Obj 1 Semantic Streams — 3D Device Models)</h2>
      <span style="font-size:12px;color:var(--muted);">States: NORMAL &middot; FAULT &middot; ATTACK &middot; ABSTAIN</span>
    </div>
    <div class="apps-grid" id="apps-grid"></div>
  </section>

  <div class="split">
    <section class="panel panel-grafana">
      <div class="panel-head">
        <h2>Grafana Telemetry &amp; Security Dashboard</h2>
        <div style="display:flex;align-items:center;gap:8px;">
          <button id="grafana-theme-toggle" class="theme-btn" type="button" onclick="toggleGrafanaTheme()">☀️ Grafana Light</button>
          <a id="grafana-link" class="btn" href="#" target="_blank" rel="noopener">Open Grafana (:3005)</a>
        </div>
      </div>
      <iframe id="grafana-frame" title="Grafana Dashboard"></iframe>
    </section>

    <section class="panel panel-feedback">
      <div class="panel-head">
        <h2>Analyst Feedback</h2>
        <span id="fb-status" style="font-size:12px;color:var(--normal);"></span>
      </div>
      <form class="fb-form" onsubmit="submitFeedback(event)">
        <div style="display:grid;grid-template-columns:1.2fr 1fr auto auto;gap:10px;align-items:center;">
          <select id="fb-window"></select>
          <select id="fb-label">
            <option value="APPROVE_L2_ACTION">Approve L2 PEP Action</option>
            <option value="CONFIRM_ATTACK">Confirm Attack</option>
            <option value="CONFIRM_FAULT">Confirm Sensor Fault</option>
            <option value="FALSE_POSITIVE">False Positive (Normal)</option>
            <option value="ABSTAIN_REVIEW">Abstain / Needs Review</option>
          </select>
          <button class="btn" type="submit" style="white-space:nowrap;">Submit Feedback</button>
          <button class="btn btn-ai" type="button" style="white-space:nowrap;" onclick="explainSelected()">Explain with LLM</button>
        </div>
        <input id="fb-note" type="text" placeholder="Optional analyst observation or action note..." />
      </form>
      <div id="llm-box" class="llm-card">
        <div class="llm-hdr">
          <span class="llm-title">AI Security Incident Explainer</span>
          <span id="llm-src" class="llm-badge">Ready</span>
        </div>
        <div id="llm-text" style="color:var(--text);"></div>
      </div>
      <div class="table-box">
        <table>
          <thead><tr><th>Window</th><th>System</th><th>Analyst Label</th><th>Note</th></tr></thead>
          <tbody id="fb-table"></tbody>
        </table>
      </div>
    </section>
  </div>

<script>
function box3d(cls, w, h, d) {
  const hw = w / 2, hh = h / 2, hd = d / 2;
  return `
    <div class="p3d ${cls}" style="width:${w}px;height:${h}px;margin:${-hh}px 0 0 ${-hw}px;">
      <div class="f f-front" style="transform:translateZ(${hd}px);"></div>
      <div class="f f-back"  style="transform:rotateY(180deg) translateZ(${hd}px);"></div>
      <div class="f f-right" style="width:${d}px;left:${hw-hd}px;transform:rotateY(90deg) translateZ(${hw}px);"></div>
      <div class="f f-left"  style="width:${d}px;left:${hw-hd}px;transform:rotateY(-90deg) translateZ(${hw}px);"></div>
      <div class="f f-top"   style="height:${d}px;top:${hh-hd}px;transform:rotateX(90deg) translateZ(${hh}px);"></div>
      <div class="f f-bot"   style="height:${d}px;top:${hh-hd}px;transform:rotateX(-90deg) translateZ(${hh}px);"></div>
    </div>`;
}

function build3DModel(name, domain) {
  const key = (name + ' ' + domain).toLowerCase();
  if (key.includes('hydro')) {
    return `
      <div class="model-3d m-hydro">
        ${box3d('tray-base', 52, 14, 34)}
        ${box3d('tray-mid', 46, 9, 28)}
        ${box3d('tray-top', 46, 5, 24)}
        ${box3d('post-l', 5, 42, 5)}
        ${box3d('post-r', 5, 42, 5)}
        <div class="p3d pod" style="transform:translate3d(-11px,-5px,8px);"></div>
        <div class="p3d pod" style="transform:translate3d(0px,-5px,8px);"></div>
        <div class="p3d pod" style="transform:translate3d(11px,-5px,8px);"></div>
      </div>`;
  }
  if (key.includes('water')) {
    let segs = '';
    for (let i = 0; i < 8; i++) {
      segs += `<div class="tank-seg" style="transform:rotateY(${i * 45}deg) translateZ(20px);"></div>`;
    }
    return `
      <div class="model-3d m-water">
        ${segs}
        ${box3d('cap', 38, 8, 38)}
        <div class="eye" style="transform:translate3d(-7px,-24px,20px);"></div>
        <div class="eye" style="transform:translate3d(7px,-24px,20px);"></div>
      </div>`;
  }
  if (key.includes('outdoor') || key.includes('oaq') || key.includes('weather')) {
    return `
      <div class="model-3d m-oaq">
        ${box3d('pole', 8, 22, 8)}
        ${box3d('louver1', 38, 7, 38)}
        ${box3d('louver2', 42, 7, 42)}
        ${box3d('louver3', 38, 7, 38)}
        ${box3d('solar', 34, 5, 28)}
      </div>`;
  }
  if (key.includes('iaq') || key.includes('indoor') || key.includes('air')) {
    return `
      <div class="model-3d m-iaq">
        ${box3d('chassis', 46, 38, 24)}
        ${box3d('ring', 30, 6, 18)}
      </div>`;
  }
  // Fallback 3D IoT node
  return `
    <div class="model-3d m-iaq">
      ${box3d('chassis', 48, 34, 34)}
      ${box3d('ring', 16, 12, 16)}
    </div>`;
}

function applyTheme(theme) {
  document.documentElement.setAttribute('data-theme', theme);
  localStorage.setItem('obj3_theme', theme);
  const btn = document.getElementById('theme-toggle');
  btn.textContent = theme === 'dark' ? '☀️ Light Mode' : '🌙 Dark Mode';
}

function toggleTheme() {
  const cur = document.documentElement.getAttribute('data-theme') || 'dark';
  applyTheme(cur === 'dark' ? 'light' : 'dark');
}

function applyGrafanaTheme(gfTheme) {
  const mode = gfTheme === 'light' ? 'light' : 'dark';
  localStorage.setItem('obj3_grafana_theme', mode);
  const btn = document.getElementById('grafana-theme-toggle');
  if (btn) btn.textContent = mode === 'dark' ? '☀️ Grafana Light' : '🌙 Grafana Dark';
  const frame = document.getElementById('grafana-frame');
  if (frame) frame.setAttribute('data-gf-theme', mode);
  const grafanaUrl = window.location.protocol + '//' + window.location.hostname +
    ':3005/d/obj3-security/objective-3-security-and-federated-learning?orgId=1&refresh=5s&kiosk&theme=' + mode;
  if (frame) frame.src = grafanaUrl;
  const link = document.getElementById('grafana-link');
  if (link) link.href = grafanaUrl;
}

function toggleGrafanaTheme() {
  const cur = localStorage.getItem('obj3_grafana_theme') || 'dark';
  applyGrafanaTheme(cur === 'dark' ? 'light' : 'dark');
}

applyTheme(localStorage.getItem('obj3_theme') || 'dark');
applyGrafanaTheme(localStorage.getItem('obj3_grafana_theme') || 'dark');

function renderApps(apps) {
  if (!apps.length) {
    document.getElementById('apps-grid').innerHTML = '<div style="padding:18px;color:var(--muted);font-size:13px;">No active testbeds currently streaming from Objective 1 (Kafka: city.telemetry.semantic) &amp; Objective 2. New testbeds appear automatically when data arrives and are removed when offline.</div>';
    return;
  }
  document.getElementById('apps-grid').innerHTML = apps.map(a => `
    <div class="app-card ${a.state}">
      <div class="scene-3d">
        ${build3DModel(a.name, a.domain)}
      </div>
      <div class="app-name">${a.name}</div>
      <div class="app-sub">${a.domain} &middot; ${a.last_ts || 'no recent data'}</div>
      <span class="status-badge badge-${a.state}">${a.state}</span>
    </div>
  `).join('');
}

async function logoutUser() {
  await fetch('/api/logout', { method: 'POST' });
  window.location.href = '/login';
}

async function loadAll() {
  const apps = await (await fetch('/api/app_states')).json();
  renderApps(apps);

  const windows = await (await fetch('/api/recent_windows')).json();
  const sel = document.getElementById('fb-window');
  const prev = sel.value;
  sel.innerHTML = windows.length
    ? windows.map(w => `<option value="${w.window_id}|${w.fused_verdict}">${w.window_id} (${w.fused_verdict})</option>`).join('')
    : '<option value="NONE|ABSTAIN">No windows logged</option>';
  if (prev) sel.value = prev;

  const fb = await (await fetch('/api/feedback')).json();
  document.getElementById('fb-table').innerHTML = fb.map(r => `
    <tr><td>${r.window_id}</td><td>${r.system_verdict}</td><td><b>${r.analyst_label}</b></td><td>${r.note || '-'}</td></tr>
  `).join('');
}

async function explainSelected() {
  const raw = document.getElementById('fb-window').value || '';
  const wid = raw.split('|')[0];
  if (!wid || wid === 'NONE') return;
  const box = document.getElementById('llm-box');
  const txt = document.getElementById('llm-text');
  const src = document.getElementById('llm-src');
  box.style.display = 'block';
  src.textContent = 'Analyzing...';
  txt.textContent = 'Generating explanation for ' + wid + '...';
  try {
    const res = await (await fetch('/api/explain?window_id=' + encodeURIComponent(wid))).json();
    src.textContent = res.explainer_source || 'LLM';
    txt.textContent = res.explanation || res.error || 'No explanation available.';
  } catch (e) {
    src.textContent = 'Error';
    txt.textContent = 'Failed to fetch explanation.';
  }
}

async function submitFeedback(ev) {
  ev.preventDefault();
  const [wid, sysV] = document.getElementById('fb-window').value.split('|');
  const label = document.getElementById('fb-label').value;
  const note = document.getElementById('fb-note').value;
  await fetch('/api/feedback', {
    method: 'POST',
    headers: {'Content-Type': 'application/json'},
    body: JSON.stringify({window_id: wid, system_verdict: sysV || 'UNKNOWN', analyst_label: label, note: note})
  });
  document.getElementById('fb-note').value = '';
  document.getElementById('fb-status').textContent = 'Saved';
  setTimeout(() => { document.getElementById('fb-status').textContent = ''; }, 2000);
  loadAll();
}

loadAll();
setInterval(loadAll, 5000);
</script>
</body>
</html>
"""



LOGIN_PAGE = """<!DOCTYPE html>
<html lang="en">
<head>
<meta charset="utf-8" />
<title>Security Manager</title>
<style>
  * { box-sizing: border-box; }
  body {
    font-family: 'Segoe UI', system-ui, sans-serif;
    background: linear-gradient(rgba(6, 14, 28, 0.36), rgba(6, 14, 28, 0.48)),
                url('/login_bg.jpg') center center / cover no-repeat fixed;
    color: #f8fafc;
    min-height: 100vh;
    margin: 0;
    display: flex;
    flex-direction: column;
    align-items: center;
    padding: 30px 24px;
  }
  .brand-header {
    text-align: center;
    margin-top: 6px;
  }
  .brand-logo {
    width: 118px;
    height: 118px;
    object-fit: contain;
    border-radius: 50%;
    padding: 10px;
    background: rgba(255, 255, 255, 0.94);
    border: 2px solid rgba(56, 189, 248, 0.55);
    box-shadow: 0 0 24px rgba(56, 189, 248, 0.25);
    display: block;
    margin: 0 auto 12px;
  }
  .brand-title {
    font-size: 26px;
    font-weight: 700;
    letter-spacing: 0.4px;
    color: #f8fafc;
    text-shadow: 0 2px 12px rgba(0, 0, 0, 0.55);
    margin: 0;
  }
  .login-center {
    width: 100%;
    display: flex;
    justify-content: center;
    margin-top: 34px;
  }
  .login-card {
    width: 100%;
    max-width: 360px;
    background: linear-gradient(135deg, rgba(15, 23, 42, 0.62) 0%, rgba(12, 74, 110, 0.42) 100%);
    border: 1px solid rgba(125, 211, 252, 0.22);
    border-radius: 16px;
    padding: 26px 24px;
    backdrop-filter: blur(18px) saturate(160%);
    -webkit-backdrop-filter: blur(18px) saturate(160%);
    box-shadow: 0 14px 36px rgba(0, 0, 0, 0.40), inset 0 1px 0 rgba(255, 255, 255, 0.14);
  }
  label {
    display: block;
    font-size: 12px;
    font-weight: 600;
    color: #cbd5e1;
    margin-bottom: 6px;
  }
  input {
    width: 100%;
    background: rgba(15, 23, 42, 0.72);
    color: #f8fafc;
    border: 1px solid rgba(148, 163, 184, 0.28);
    border-radius: 8px;
    padding: 10px 12px;
    font-size: 14px;
    margin-bottom: 14px;
    outline: none;
  }
  input::placeholder { color: #94a3b8; }
  input:focus { border-color: #38bdf8; }
  .btn {
    width: 100%;
    background: linear-gradient(135deg, #0284c7, #0d9488);
    color: #fff;
    border: none;
    padding: 10px 14px;
    border-radius: 8px;
    font-size: 14px;
    font-weight: 600;
    cursor: pointer;
  }
  .btn:hover { filter: brightness(1.08); }
  .err { color: #fca5a5; font-size: 12px; min-height: 18px; margin-bottom: 8px; font-weight: 600; text-align: center; }
</style>
</head>
<body>
  <div class="brand-header">
    <img class="brand-logo" src="/logo.png" alt="CSRL Logo" />
    <h1 class="brand-title">Security Manager</h1>
  </div>
  <div class="login-center">
    <div class="login-card">
      <form onsubmit="doLogin(event)">
        <label for="uid">ID</label>
        <input id="uid" type="text" autocomplete="username" placeholder="Enter ID" required />
        <label for="pwd">Password</label>
        <input id="pwd" type="password" autocomplete="current-password" placeholder="Enter Password" required />
        <div id="err" class="err"></div>
        <button class="btn" type="submit">Login</button>
      </form>
    </div>
  </div>
<script>
async function doLogin(ev) {
  ev.preventDefault();
  document.getElementById('err').textContent = '';
  const user_id = document.getElementById('uid').value.trim();
  const password = document.getElementById('pwd').value;
  const resp = await fetch('/api/login', {
    method: 'POST',
    headers: {'Content-Type': 'application/json'},
    body: JSON.stringify({ user_id, password })
  });
  if (resp.ok) {
    window.location.href = '/';
  } else {
    const data = await resp.json().catch(() => ({}));
    document.getElementById('err').textContent = data.error || 'Invalid ID or Password';
  }
}
</script>
</body>
</html>
"""



CHAINS_PAGE = """<!DOCTYPE html>
<html lang="en" data-theme="dark">
<head>
<meta charset="utf-8" />
<title>Objective 3 — Event Graph &amp; Incident Chains</title>
<style>
  :root, [data-theme="dark"] {
    --bg: linear-gradient(135deg, #0c2342 0%, #0b2e2b 50%, #111827 100%);
    --panel: linear-gradient(135deg, rgba(30,64,175,0.34) 0%, rgba(15,23,42,0.58) 100%);
    --border: rgba(255, 255, 255, 0.10);
    --glass-shadow: 0 10px 30px rgba(0, 0, 0, 0.28), inset 0 1px 0 rgba(255, 255, 255, 0.07);
    --heading: #f8fafc; --text: #e2e8f0; --muted: #94a3b8; --input-bg: rgba(15,23,42,0.68); --thead-bg: linear-gradient(135deg, rgba(2, 6, 23, 0.90), rgba(15, 23, 42, 0.84));
  }
  [data-theme="light"] {
    --bg: linear-gradient(135deg, #bae6fd 0%, #a7f3d0 50%, #99f6e4 100%);
    --panel: linear-gradient(135deg, rgba(255,255,255,0.64) 0%, rgba(219,234,254,0.54) 100%);
    --border: rgba(255, 255, 255, 0.30);
    --glass-shadow: 0 10px 28px rgba(15, 23, 42, 0.08), inset 0 1px 0 rgba(255, 255, 255, 0.32);
    --heading: #0f172a; --text: #0f172a; --muted: #475569; --input-bg: rgba(255,255,255,0.75); --thead-bg: linear-gradient(135deg, rgba(148, 163, 184, 0.42), rgba(203, 213, 225, 0.48));
  }
  * { box-sizing: border-box; }
  body { font-family: 'Segoe UI', system-ui, sans-serif; background: var(--bg); color: var(--text); margin: 0; padding: 24px; min-height: 100vh; }
  header { display: flex; justify-content: space-between; align-items: center; gap: 12px; flex-wrap: wrap; margin-bottom: 20px; }
  h1 { font-size: 20px; margin: 0; color: var(--heading); }
  .header-right { display: flex; align-items: center; gap: 10px; flex-wrap: wrap; }
  .btn { background: linear-gradient(135deg,#0284c7,#0d9488); color: #fff; border: none; padding: 7px 14px; border-radius: 999px; font-size: 12px; font-weight: 600; cursor: pointer; text-decoration: none; }
  .theme-btn { background: var(--input-bg); color: var(--text); border: 1px solid var(--border); padding: 6px 13px; border-radius: 999px; font-size: 12px; font-weight: 600; cursor: pointer; }
  .panel { background: var(--panel); border: 1px solid var(--border); border-radius: 16px; padding: 18px 20px; margin-bottom: 20px; backdrop-filter: blur(18px) saturate(160%); -webkit-backdrop-filter: blur(18px) saturate(160%); box-shadow: var(--glass-shadow); }
  .panel-head { display: flex; justify-content: space-between; align-items: center; margin-bottom: 12px; flex-wrap: wrap; gap: 8px; }
  .panel-head h2 { font-size: 15px; margin: 0; color: var(--heading); }
  .stats-row { display: grid; grid-template-columns: repeat(auto-fit, minmax(170px, 1fr)); gap: 14px; margin-bottom: 18px; }
  .stat-box {
    position: relative; overflow: hidden;
    background: var(--input-bg); border: 1px solid var(--border); border-radius: 14px; padding: 12px 14px;
    box-shadow: 0 8px 22px rgba(0, 0, 0, 0.24), inset 0 1px 0 rgba(255, 255, 255, 0.22);
    backdrop-filter: blur(14px) saturate(150%); -webkit-backdrop-filter: blur(14px) saturate(150%);
    transition: transform 0.28s cubic-bezier(0.22, 1, 0.36, 1), box-shadow 0.28s ease, border-color 0.28s ease, filter 0.28s ease;
    cursor: default;
  }
  .stat-box::before {
    content: ""; position: absolute; top: 0; left: 0; right: 0; height: 46%;
    background: linear-gradient(180deg, rgba(255, 255, 255, 0.11) 0%, rgba(255, 255, 255, 0.0) 100%);
    pointer-events: none; border-radius: 14px 14px 0 0;
  }
  .stat-box::after {
    content: ""; position: absolute; top: 0; left: -120%; width: 60%; height: 100%;
    background: linear-gradient(110deg, transparent 0%, rgba(255, 255, 255, 0.26) 50%, transparent 100%);
    transform: skewX(-18deg); pointer-events: none;
    transition: left 0.55s cubic-bezier(0.22, 1, 0.36, 1);
  }
  .stat-box:hover {
    transform: translateY(-4px) scale(1.02);
    border-color: rgba(56, 189, 248, 0.45);
    box-shadow: 0 14px 32px rgba(0, 0, 0, 0.38), 0 0 20px rgba(56, 189, 248, 0.24), inset 0 1px 0 rgba(255, 255, 255, 0.35);
    filter: brightness(1.06);
  }
  .stat-box:hover::after { left: 140%; }
  .stat-lbl { font-size: 11px; color: var(--muted); text-transform: uppercase; letter-spacing: 0.4px; }
  .stat-val { font-size: 22px; font-weight: 700; color: var(--heading); margin-top: 4px; }
  .graph-wrap {
    position: relative; width: 100%; overflow-x: auto; overflow-y: hidden;
    border: 1px solid rgba(16, 185, 129, 0.28); border-radius: 12px; padding: 10px;
    background-color: #030b0d;
    background-image:
      linear-gradient(rgba(16, 185, 129, 0.06) 1px, transparent 1px),
      linear-gradient(90deg, rgba(16, 185, 129, 0.06) 1px, transparent 1px),
      radial-gradient(circle at 50% 45%, rgba(16, 185, 129, 0.10), rgba(2, 6, 23, 0.92));
    background-size: 26px 26px, 26px 26px, 100% 100%;
    box-shadow: inset 0 0 28px rgba(16, 185, 129, 0.12);
  }
  [data-theme="light"] .graph-wrap {
    background-color: #ecfdf5;
    border-color: rgba(13, 148, 136, 0.28);
    background-image:
      linear-gradient(rgba(13, 148, 136, 0.08) 1px, transparent 1px),
      linear-gradient(90deg, rgba(13, 148, 136, 0.08) 1px, transparent 1px),
      radial-gradient(circle at 50% 45%, rgba(20, 184, 166, 0.10), rgba(240, 253, 250, 0.85));
    background-size: 26px 26px, 26px 26px, 100% 100%;
    box-shadow: inset 0 0 22px rgba(13, 148, 136, 0.10);
  }
  .matrix-bg {
    position: absolute; inset: 0; width: 100%; height: 100%;
    pointer-events: none; z-index: 0; opacity: 0.72;
  }
  svg { position: relative; z-index: 2; width: 100%; min-width: 780px; height: 390px; display: block; }
  .g-node { cursor: pointer; transition: opacity 0.22s ease; }
  .g-node-inner { transform-origin: 0px 0px; transition: transform 0.24s cubic-bezier(0.22, 1, 0.36, 1), filter 0.24s ease; }
  .g-node-box { transition: stroke-width 0.2s ease, fill 0.2s ease; }
  .g-node:hover .g-node-inner { transform: scale(1.09) translateY(-2px); filter: brightness(1.24) drop-shadow(0 0 12px rgba(56,189,248,0.58)); }
  .g-node:hover .g-node-box { stroke-width: 2.4; fill: rgba(30,41,59,0.96); }
  .g-node.dimmed { opacity: 0.32; }
  .g-edge { transition: opacity 0.22s ease, stroke-width 0.22s ease, filter 0.22s ease; }
  .g-edge.dimmed { opacity: 0.14; }
  .g-edge.active {
    stroke-dasharray: 7 5;
    animation: edgeFlow 0.75s linear infinite;
    filter: drop-shadow(0 0 6px rgba(56,189,248,0.65));
  }
  @keyframes edgeFlow {
    from { stroke-dashoffset: 24; }
    to { stroke-dashoffset: 0; }
  }
  @keyframes tipPop {
    from { opacity: 0; transform: translateY(4px) scale(0.96); }
    to { opacity: 1; transform: translateY(0) scale(1); }
  }
  .graph-tooltip {
    display: none; position: absolute; z-index: 30; pointer-events: none;
    min-width: 220px; max-width: 290px; padding: 10px 12px; border-radius: 10px;
    background: rgba(15, 23, 42, 0.94); color: #f8fafc;
    border: 1px solid rgba(56, 189, 248, 0.35);
    box-shadow: 0 10px 26px rgba(0, 0, 0, 0.40);
    backdrop-filter: blur(12px); font-size: 12px; line-height: 1.45;
    animation: tipPop 0.16s cubic-bezier(0.22, 1, 0.36, 1);
  }
  .gt-title { font-weight: 700; font-size: 13px; color: #38bdf8; margin-bottom: 4px; }
  .gt-row { color: #cbd5e1; }
  .gt-row b { color: #f8fafc; }
  .stage-pill { display: inline-block; padding: 3px 9px; border-radius: 999px; font-size: 11px; font-weight: 600; margin: 2px 4px 2px 0; background: rgba(239,68,68,0.18); color: #fca5a5; border: 1px solid rgba(239,68,68,0.38); }
  [data-theme="light"] .stage-pill { color: #991b1b; }
  .stage-arrow { color: var(--muted); font-weight: 700; margin-right: 4px; }
  .table-box { border: 1px solid var(--border); border-radius: 12px; overflow: hidden; background: var(--input-bg); }
  table { width: 100%; border-collapse: collapse; font-size: 12.5px; }
  thead tr { background: var(--thead-bg); }
  th, td { padding: 10px 12px; border-bottom: 1px solid var(--border); text-align: left; vertical-align: middle; }
  tbody tr:last-child td { border-bottom: none; }
  tbody tr:hover { background: rgba(56, 189, 248, 0.06); }
  th { color: var(--muted); font-weight: 600; font-size: 11.5px; text-transform: uppercase; letter-spacing: 0.4px; }
</style>
</head>
<body>
  <header>
    <h1>Objective 3 — Event Graph &amp; Incident Chains</h1>
    <div class="header-right">
      <a class="btn" href="/">Back to Dashboard</a>
      <button id="theme-toggle" class="theme-btn" type="button" onclick="toggleTheme()">☀️ Light Mode</button>
      <button class="theme-btn" type="button" onclick="logoutUser()">Logout</button>
    </div>
  </header>

  <div class="stats-row">
    <div class="stat-box"><div class="stat-lbl">Active Incident Chains</div><div class="stat-val" id="st-chains">0</div></div>
    <div class="stat-box"><div class="stat-lbl">Multi-Stage Chains</div><div class="stat-val" id="st-multi">0</div></div>
    <div class="stat-box"><div class="stat-lbl">Latest Threat Score</div><div class="stat-val" id="st-threat">0.00</div></div>
    <div class="stat-box"><div class="stat-lbl">Latest Confidence</div><div class="stat-val" id="st-conf">0.00</div></div>
    <div class="stat-box"><div class="stat-lbl">Graph Nodes</div><div class="stat-val" id="st-nodes">0</div></div>
    <div class="stat-box"><div class="stat-lbl">Graph Edges</div><div class="stat-val" id="st-edges">0</div></div>
  </div>

  <section class="panel">
    <div class="panel-head">
      <h2>Live Causal Event Graph (vGW Zone &rarr; Source Device &rarr; Attack Stage &rarr; Policy Action)</h2>
      <span style="font-size:12px;color:var(--muted);" id="last-refresh">Updating...</span>
    </div>
    <div class="graph-wrap" id="graph-wrap">
      <canvas id="matrix-bg" class="matrix-bg"></canvas>
      <div id="graph-tooltip" class="graph-tooltip"></div>
      <svg id="event-svg" viewBox="0 0 980 390"></svg>
    </div>
  </section>

  <section class="panel">
    <div class="panel-head">
      <h2>Correlated Incident Chains (Layer 3 Multi-Stage Tracking)</h2>
      <span style="font-size:12px;color:var(--muted);">Ordered by latest activity</span>
    </div>
    <div class="table-box">
      <table>
        <thead>
          <tr>
            <th>Chain ID</th><th>vGW</th><th>Source</th><th>Stage Progression</th>
            <th>Events</th><th>Threat Score</th><th>Confidence</th><th>Min Trust</th><th>Action</th><th>Last Seen (UTC)</th>
          </tr>
        </thead>
        <tbody id="chains-tbody"></tbody>
      </table>
    </div>
  </section>

<script>
function applyTheme(t) {
  document.documentElement.setAttribute('data-theme', t);
  localStorage.setItem('obj3_theme', t);
  document.getElementById('theme-toggle').textContent = t === 'dark' ? '☀️ Light Mode' : '🌙 Dark Mode';
}
function toggleTheme() {
  applyTheme((document.documentElement.getAttribute('data-theme') || 'dark') === 'dark' ? 'light' : 'dark');
}
applyTheme(localStorage.getItem('obj3_theme') || 'dark');

async function logoutUser() {
  await fetch('/api/logout', { method: 'POST' });
  window.location.href = '/login';
}

function drawGraph(graph) {
  const svg = document.getElementById('event-svg');
  const cols = [80, 320, 600, 860];
  const nodes = graph.nodes || [];
  const edges = graph.edges || [];
  const byCol = {0: [], 1: [], 2: [], 3: []};
  nodes.forEach(n => { (byCol[n.col] = byCol[n.col] || []).push(n); });

  const pos = {};
  Object.keys(byCol).forEach(c => {
    const arr = byCol[c];
    const step = 340 / Math.max(1, arr.length + 1);
    arr.forEach((n, idx) => {
      pos[n.id] = { x: cols[c], y: 30 + step * (idx + 1), ...n };
    });
  });

  const colorMap = {
    vgw: '#38bdf8',
    source: '#34d399',
    verdict_attack: '#f87171',
    verdict_fault: '#fbbf24',
    verdict_normal: '#10b981',
    action: '#a78bfa'
  };

  let html = '';
  const colTitles = ['Virtual Gateway', 'Source Device', 'Detected Verdict / Stage', 'Policy / PEP Action'];
  colTitles.forEach((t, i) => {
    html += `<text x="${cols[i]}" y="20" text-anchor="middle" fill="#94a3b8" font-size="11" font-weight="700">${t}</text>`;
  });

  edges.forEach(e => {
    const a = pos[e.from], b = pos[e.to];
    if (!a || !b) return;
    const mx = (a.x + b.x) / 2;
    const stroke = e.is_threat ? 'rgba(248,113,113,0.55)' : 'rgba(56,189,248,0.35)';
    const w = Math.min(4.5, 1.2 + Math.log2(1 + (e.count || 1)) * 0.7);
    const ef = (e.from || '').replace(/"/g, '&quot;');
    const et = (e.to || '').replace(/"/g, '&quot;');
    html += `<path class="g-edge" data-from="${ef}" data-to="${et}" d="M ${a.x+58} ${a.y} C ${mx} ${a.y}, ${mx} ${b.y}, ${b.x-58} ${b.y}" fill="none" stroke="${stroke}" stroke-width="${w}" />`;
  });

  window._graphNodeMap = pos;
  Object.values(pos).forEach(n => {
    const fill = colorMap[n.kind] || '#64748b';
    const label = (n.label || '').slice(0, 20);
    const nid = n.id.replace(/'/g, "\\'");
    const nidAttr = n.id.replace(/"/g, '&quot;');
    html += `
      <g class="g-node" data-id="${nidAttr}" transform="translate(${n.x},${n.y})"
         onmouseenter="showNodeTip(event, '${nid}')"
         onmousemove="moveNodeTip(event)"
         onmouseleave="hideNodeTip()">
        <g class="g-node-inner">
          <rect class="g-node-box" x="-62" y="-15" width="124" height="30" rx="8" fill="rgba(15,23,42,0.85)" stroke="${fill}" stroke-width="1.6" />
          <text x="0" y="4" text-anchor="middle" fill="#f8fafc" font-size="11" font-weight="600">${label}</text>
        </g>
      </g>`;
  });
  svg.innerHTML = html;
}

function showNodeTip(ev, id) {
  const n = (window._graphNodeMap || {})[id];
  if (!n) return;
  const related = new Set([id]);
  document.querySelectorAll('#event-svg .g-edge').forEach(p => {
    const f = p.getAttribute('data-from');
    const t = p.getAttribute('data-to');
    if (f === id || t === id) {
      p.classList.add('active');
      p.classList.remove('dimmed');
      if (f) related.add(f);
      if (t) related.add(t);
    } else {
      p.classList.add('dimmed');
      p.classList.remove('active');
    }
  });
  document.querySelectorAll('#event-svg .g-node').forEach(g => {
    const gid = g.getAttribute('data-id');
    g.classList.toggle('dimmed', !related.has(gid));
  });
  const tip = document.getElementById('graph-tooltip');
  const info = n.info || {};
  const rows = Object.entries(info).map(([k, v]) => `<div class="gt-row">${k}: <b>${v}</b></div>`).join('');
  tip.innerHTML = `<div class="gt-title">${n.label}</div>${rows}`;
  tip.style.display = 'block';
  moveNodeTip(ev);
}

function moveNodeTip(ev) {
  const wrap = document.getElementById('graph-wrap');
  const tip = document.getElementById('graph-tooltip');
  const rect = wrap.getBoundingClientRect();
  let left = ev.clientX - rect.left + 14;
  let top = ev.clientY - rect.top + 14;
  if (left + 250 > rect.width) left = Math.max(8, ev.clientX - rect.left - 240);
  if (top + 120 > rect.height) top = Math.max(8, ev.clientY - rect.top - 110);
  tip.style.left = left + 'px';
  tip.style.top = top + 'px';
}

function hideNodeTip() {
  document.querySelectorAll('#event-svg .g-edge').forEach(p => {
    p.classList.remove('active', 'dimmed');
  });
  document.querySelectorAll('#event-svg .g-node').forEach(g => {
    g.classList.remove('dimmed');
  });
  document.getElementById('graph-tooltip').style.display = 'none';
}

async function loadChains() {
  const data = await (await fetch('/api/incident_chains')).json();
  const chains = data.chains || [];
  const graph = data.graph || { nodes: [], edges: [] };

  document.getElementById('st-chains').textContent = chains.length;
  document.getElementById('st-multi').textContent = chains.filter(c => (c.stages || []).length > 1).length;
  document.getElementById('st-threat').textContent = (data.latest_threat_score ?? 0).toFixed(2);
  document.getElementById('st-conf').textContent = (data.latest_confidence ?? 0).toFixed(2);
  document.getElementById('st-nodes').textContent = graph.nodes.length;
  document.getElementById('st-edges').textContent = graph.edges.length;
  document.getElementById('last-refresh').textContent = 'Updated: ' + new Date().toLocaleTimeString();

  drawGraph(graph);

  const tb = document.getElementById('chains-tbody');
  tb.innerHTML = chains.length ? chains.map(c => `
    <tr>
      <td><b>${c.chain_id}</b></td>
      <td>${c.vgw_id}</td>
      <td>${c.source_id}</td>
      <td>${(c.stages || []).map((s, i) => (i > 0 ? '<span class="stage-arrow">&rarr;</span>' : '') + `<span class="stage-pill">${s}</span>`).join('')}</td>
      <td>${c.event_count}</td>
      <td><b>${(c.threat_score ?? c.max_risk ?? 0).toFixed(2)}</b></td>
      <td><b>${(c.confidence ?? 0).toFixed(2)}</b></td>
      <td>${c.min_trust}</td>
      <td><b>${c.latest_action}</b></td>
      <td>${(c.last_ts || '').slice(0, 19).replace('T', ' ')}</td>
    </tr>
  `).join('') : '<tr><td colspan="10" style="color:var(--muted);">No multi-stage incident chains recorded yet.</td></tr>';
}

loadChains();
setInterval(loadChains, 5000);

(function initMatrixBg() {
  const canvas = document.getElementById('matrix-bg');
  const wrap = document.getElementById('graph-wrap');
  if (!canvas || !wrap) return;
  const ctx = canvas.getContext('2d');
  const chars = '01アイウエオカキクケコサシスセソタチツテトナニヌネノABCDEF';
  const fontSize = 13;
  let drops = [];

  function resize() {
    canvas.width = wrap.clientWidth || 980;
    canvas.height = wrap.clientHeight || 410;
    const cols = Math.max(1, Math.floor(canvas.width / fontSize));
    drops = Array.from({ length: cols }, () => Math.floor(Math.random() * -30));
  }
  resize();
  window.addEventListener('resize', resize);

  setInterval(() => {
    const isLight = (document.documentElement.getAttribute('data-theme') || 'dark') === 'light';
    ctx.fillStyle = isLight ? 'rgba(236, 253, 245, 0.14)' : 'rgba(3, 11, 13, 0.14)';
    ctx.fillRect(0, 0, canvas.width, canvas.height);
    ctx.font = fontSize + 'px monospace';
    for (let i = 0; i < drops.length; i++) {
      const ch = chars[Math.floor(Math.random() * chars.length)];
      const y = drops[i] * fontSize;
      if (y > 0) {
        ctx.fillStyle = isLight
          ? (Math.random() > 0.9 ? 'rgba(13, 148, 136, 0.55)' : 'rgba(16, 185, 129, 0.28)')
          : (Math.random() > 0.9 ? 'rgba(110, 231, 183, 0.72)' : 'rgba(16, 185, 129, 0.34)');
        ctx.fillText(ch, i * fontSize, y);
      }
      if (y > canvas.height && Math.random() > 0.975) drops[i] = 0;
      drops[i]++;
    }
  }, 55);
})();
</script>
</body>
</html>
"""


# [Function] _classify_app_state: handles classify app state
def _classify_app_state(row) -> str:
    """Maps the latest audit verdict/action for a station to NORMAL, FAULT, ATTACK, or ABSTAIN."""
    # Check: if row is None
    if row is None:
        return "ABSTAIN"
    verdict = (row["fused_verdict"] or "").upper()
    action = (row["decision_action"] or "").upper()
    # Check: if 'ABSTAIN' in verdict or action == 'ABSTAIN'
    if "ABSTAIN" in verdict or action == "ABSTAIN":
        return "ABSTAIN"
    # Check: if action == 'MAINTENANCE_ALERT' or 'FAULT' in verdict
    if action == "MAINTENANCE_ALERT" or "FAULT" in verdict:
        return "FAULT"
    # Check: if action in ('THROTTLE', 'ISOLATE', 'BLOCK') or verdict not in ('NORMAL', 'SU...
    if action in ("THROTTLE", "ISOLATE", "BLOCK") or verdict not in ("NORMAL", "SUSPICIOUS_LOW_CONF", ""):
        return "ATTACK"
    return "NORMAL"


# [Function] make_handler: handles make handler
def make_handler(db_path: str):
    """Execute make_handler (db_path) — handles make handler. Called by: federated/fl_http_server.py."""
    store = AuditStore(db_path=db_path)
    explainer = LLMExplainer()

    # [Class] Handler: defines component state and methods
    class Handler(BaseHTTPRequestHandler):
        """Handler component in audit/dashboard_server.py. Internal helper / entry point."""
        # [Function] log_message: handles log message
        def log_message(self, format, *args):
            """Suppress default BaseHTTPRequestHandler stderr request logging. Internal helper / entry point."""
            pass

        # [Function] _send: handles send
        def _send(self, code: int, body: bytes, ctype: str, extra_headers=None):
            """Serialize and send an HTTP response with status code and headers. Called by: federated/fl_http_server.py."""
            self.send_response(code)
            self.send_header("Content-Type", ctype)
            self.send_header("Content-Length", str(len(body)))
            # Check: if extra_headers
            if extra_headers:
                for k, v in extra_headers.items():
                    self.send_header(k, v)
            self.end_headers()
            self.wfile.write(body)

        # [Function] _redirect: handles redirect
        def _redirect(self, loc: str):
            """Send an HTTP 302 redirect response to the target location. Internal helper / entry point."""
            self.send_response(302)
            self.send_header("Location", loc)
            self.send_header("Content-Length", "0")
            self.end_headers()

        # [Function] _current_user: handles current user
        def _current_user(self):
            """Execute Handler._current_user — handles current user. Internal helper / entry point."""
            cookie_hdr = self.headers.get("Cookie", "")
            # Check: if not cookie_hdr
            if not cookie_hdr:
                return None
            c = SimpleCookie()
            try:
                c.load(cookie_hdr)
            except Exception:
                return None
            # Check: if 'obj3_session' not in c
            if "obj3_session" not in c:
                return None
            return _verify_session_token(c["obj3_session"].value)

        # [Function] do_GET: handles do GET
        def do_GET(self):
            """Handle HTTP GET requests for status, pages, and API endpoints. Internal helper / entry point."""
            path, _, _ = self.path.partition("?")
            # Check: if path == '/login_bg.jpg'
            if path == "/login_bg.jpg":
                bg_path = os.path.join(os.path.dirname(__file__), "login_bg.jpg")
                # Check: if os.path.exists(bg_path)
                if os.path.exists(bg_path):
                    with open(bg_path, "rb") as bf:
                        self._send(200, bf.read(), "image/jpeg")
                else:
                    self._send(404, b"", "image/jpeg")
                return
            # Check: if path == '/logo.png'
            if path == "/logo.png":
                logo_path = os.path.join(os.path.dirname(__file__), "csrl_logo.png")
                # Check: if os.path.exists(logo_path)
                if os.path.exists(logo_path):
                    with open(logo_path, "rb") as lf:
                        self._send(200, lf.read(), "image/png")
                else:
                    self._send(404, b"", "image/png")
                return
            # Check: if path == '/chains'
            if path == "/chains":
                # Check: if not self._current_user()
                if not self._current_user():
                    self._redirect("/login")
                    return
                self._send(200, CHAINS_PAGE.encode("utf-8"), "text/html; charset=utf-8")
                return
            # Check: if path == '/login'
            if path == "/login":
                # Check: if self._current_user()
                if self._current_user():
                    self._redirect("/")
                    return
                self._send(200, LOGIN_PAGE.encode("utf-8"), "text/html; charset=utf-8")
                return

            user = self._current_user()
            # Check: if path in ('/', '/index.html')
            if path in ("/", "/index.html"):
                # Check: if not user
                if not user:
                    self._redirect("/login")
                    return
                self._send(200, HTML_PAGE.encode("utf-8"), "text/html; charset=utf-8")
                return

            # Check: if not user
            if not user:
                self._send(401, b'{"error":"unauthorized"}', "application/json")
                return

            stations = []
            # Check: if os.path.exists(STATIONS_FILE)
            if os.path.exists(STATIONS_FILE):
                try:
                    with open(STATIONS_FILE, "r", encoding="utf-8") as f:
                        stations = json.load(f)
                except Exception:
                    stations = []

            with sqlite3.connect(db_path) as conn:
                conn.row_factory = sqlite3.Row
                # Check: if path == '/api/app_states'
                if path == "/api/app_states":
                    out = []
                    for st in stations:
                        sid = st["station_id"]
                        row = conn.execute(
                            "SELECT fused_verdict, decision_action FROM security_events WHERE source_id=? ORDER BY id DESC LIMIT 1",
                            (sid,),
                        ).fetchone()
                        out.append({
                            "name": sid,
                            "domain": st.get("domain", ""),
                            "last_ts": st.get("last_ts_str", ""),
                            "state": _classify_app_state(row),
                        })
                    self._send(200, json.dumps(out).encode("utf-8"), "application/json")
                # Else-if: if path == '/api/recent_windows'
                elif path == "/api/recent_windows":
                    rows = conn.execute("SELECT window_id, fused_verdict FROM security_events ORDER BY id DESC LIMIT 25").fetchall()
                    self._send(200, json.dumps([dict(r) for r in rows]).encode("utf-8"), "application/json")
                # Else-if: if path == '/api/feedback'
                elif path == "/api/feedback":
                    rows = conn.execute("SELECT window_id, system_verdict, analyst_label, note, timestamp_utc FROM analyst_feedback ORDER BY id DESC LIMIT 15").fetchall()
                    self._send(200, json.dumps([dict(r) for r in rows]).encode("utf-8"), "application/json")
                # Else-if: if path == '/api/explain'
                elif path == "/api/explain":
                    from urllib.parse import parse_qs
                    _, _, qs_raw = self.path.partition("?")
                    wid = (parse_qs(qs_raw).get("window_id") or [""])[0]
                    row = conn.execute(
                        "SELECT * FROM security_events WHERE window_id=? ORDER BY id DESC LIMIT 1",
                        (wid,),
                    ).fetchone() if wid else conn.execute("SELECT * FROM security_events ORDER BY id DESC LIMIT 1").fetchone()
                    # Check: if not row
                    if not row:
                        self._send(404, b'{"error":"window not found"}', "application/json")
                    else:
                        ev = {
                            "window_id": row["window_id"],
                            "source_id": row["source_id"],
                            "vgw_id": row["vgw_id"],
                            "fused_verdict": row["fused_verdict"],
                            "fused_risk": row["fused_risk"],
                            "trust_score": row["trust_score"],
                            "autonomy_level": row["autonomy_level"],
                            "decision_action": row["decision_action"],
                            "recommended_action": row["recommended_action"],
                            "layer1": json.loads(row["layer1_json"] or "{}"),
                            "layer2": json.loads(row["layer2_json"] or "{}"),
                            "layer3_4": json.loads(row["layer3_4_json"] or "{}"),
                        }
                        self._send(200, json.dumps(explainer.explain_event(ev)).encode("utf-8"), "application/json")
                # Else-if: if path == '/api/incident_chains'
                elif path == "/api/incident_chains":
                    rows = conn.execute(
                        "SELECT timestamp_utc, vgw_id, source_id, fused_verdict, fused_risk, trust_score, "
                        "decision_action, incident_chain_id, layer2_json, layer3_4_json "
                        "FROM security_events ORDER BY id DESC LIMIT 250"
                    ).fetchall()
                    chains_map = {}
                    nodes = {}
                    edges = {}
                    latest_threat = 0.0
                    latest_conf = 0.0
                    for idx_r, r in enumerate(rows):
                        vgw = r["vgw_id"] or "vGW-3"
                        src_id = r["source_id"] or "unknown"
                        verd = r["fused_verdict"] or "NORMAL"
                        act = r["decision_action"] or "ALLOW"
                        risk = float(r["fused_risk"] or 0.0)
                        trust = float(r["trust_score"] if r["trust_score"] is not None else 1.0)
                        cid = r["incident_chain_id"] or "NONE"
                        l2_obj = json.loads(r["layer2_json"] or "{}")
                        conf = float((l2_obj.get("engine_c") or {}).get("confidence", 0.0))
                        # Check: if idx_r == 0
                        if idx_r == 0:
                            latest_threat = round(risk, 4)
                            latest_conf = round(conf, 4)
                        is_threat = verd not in ("NORMAL", "")

                        vgw_roles = {
                            "vGW-1": "Field Wi-Fi Sensors (ESP32/Arduino)",
                            "vGW-2": "Edge Compute / Vision / OPC-UA",
                            "vGW-3": "Core Broker / Infra / Digital Twin",
                        }
                        vn = nodes.setdefault(f"v:{vgw}", {
                            "id": f"v:{vgw}", "label": vgw, "col": 0, "kind": "vgw",
                            "_sources": set(), "_events": 0, "_threats": 0,
                            "info": {"Zone Role": vgw_roles.get(vgw, "Virtual Gateway"), "Sources": 0, "Events": 0, "Threats": 0}
                        })
                        vn["_sources"].add(src_id)
                        vn["_events"] += 1
                        # Check: if is_threat
                        if is_threat:
                            vn["_threats"] += 1
                        vn["info"]["Sources"] = len(vn["_sources"])
                        vn["info"]["Events"] = vn["_events"]
                        vn["info"]["Threats"] = vn["_threats"]

                        sn = nodes.setdefault(f"s:{src_id}", {
                            "id": f"s:{src_id}", "label": src_id, "col": 1, "kind": "source",
                            "_events": 0, "_threats": 0,
                            "info": {"Gateway": vgw, "Latest Verdict": verd, "Trust": round(trust, 2), "Threat Score": round(risk, 2), "Events": 0}
                        })
                        sn["_events"] += 1
                        # Check: if is_threat
                        if is_threat:
                            sn["_threats"] += 1
                        sn["info"]["Events"] = sn["_events"]

                        v_kind = "verdict_normal" if verd == "NORMAL" else ("verdict_fault" if "FAULT" in verd else "verdict_attack")
                        dn = nodes.setdefault(f"d:{verd}", {
                            "id": f"d:{verd}", "label": verd, "col": 2, "kind": v_kind,
                            "_events": 0, "_max_risk": 0.0, "_max_conf": 0.0,
                            "info": {"Category": "Normal" if not is_threat else ("Fault" if "FAULT" in verd else "Attack"), "Occurrences": 0, "Max Threat": 0.0, "Max Conf": 0.0}
                        })
                        dn["_events"] += 1
                        dn["_max_risk"] = max(dn["_max_risk"], risk)
                        dn["_max_conf"] = max(dn["_max_conf"], conf)
                        dn["info"]["Occurrences"] = dn["_events"]
                        dn["info"]["Max Threat"] = round(dn["_max_risk"], 2)
                        dn["info"]["Max Conf"] = round(dn["_max_conf"], 2)

                        an = nodes.setdefault(f"a:{act}", {
                            "id": f"a:{act}", "label": act, "col": 3, "kind": "action",
                            "_events": 0,
                            "info": {"Action": act, "Triggered": 0}
                        })
                        an["_events"] += 1
                        an["info"]["Triggered"] = an["_events"]

                        for u, v in [(f"v:{vgw}", f"s:{src_id}"), (f"s:{src_id}", f"d:{verd}"), (f"d:{verd}", f"a:{act}")]:
                            ek = (u, v)
                            # Check: if ek not in edges
                            if ek not in edges:
                                edges[ek] = {"from": u, "to": v, "count": 0, "is_threat": is_threat}
                            edges[ek]["count"] += 1
                            edges[ek]["is_threat"] = edges[ek]["is_threat"] or is_threat

                        # Check: if cid != 'NONE'
                        if cid != "NONE":
                            # Check: if cid not in chains_map
                            if cid not in chains_map:
                                l34 = json.loads(r["layer3_4_json"] or "{}")
                                chains_map[cid] = {
                                    "chain_id": cid, "vgw_id": vgw, "source_id": src_id,
                                    "stages": l34.get("chain_stages") or [verd],
                                    "event_count": 0, "max_risk": risk, "threat_score": risk,
                                    "confidence": conf, "min_trust": trust,
                                    "latest_action": act, "last_ts": r["timestamp_utc"],
                                }
                            ch = chains_map[cid]
                            ch["event_count"] += 1
                            ch["max_risk"] = round(max(ch["max_risk"], risk), 3)
                            ch["threat_score"] = ch["max_risk"]
                            ch["confidence"] = round(max(ch["confidence"], conf), 3)
                            ch["min_trust"] = round(min(ch["min_trust"], trust), 3)

                    payload = {
                        "latest_threat_score": latest_threat,
                        "latest_confidence": latest_conf,
                        "chains": list(chains_map.values())[:30],
                        "graph": {
                            "nodes": [{k: v for k, v in n.items() if not k.startswith("_")} for n in list(nodes.values())[:32]],
                            "edges": list(edges.values())[:60],
                        },
                    }
                    self._send(200, json.dumps(payload).encode("utf-8"), "application/json")
                # Else-if: if path == '/api/summary'
                elif path == "/api/summary":
                    self._send(200, json.dumps(store.get_summary()).encode("utf-8"), "application/json")
                else:
                    self._send(404, b'{"error":"not found"}', "application/json")

        # [Function] do_POST: handles do POST
        def do_POST(self):
            """Handle HTTP POST requests and dispatch JSON payloads. Internal helper / entry point."""
            # Check: if self.path == '/api/login'
            if self.path == "/api/login":
                length = int(self.headers.get("Content-Length", 0))
                payload = json.loads(self.rfile.read(length).decode("utf-8"))
                uid = str(payload.get("user_id", "")).strip()
                pwd = str(payload.get("password", ""))
                # Check: if _verify_pg_user(uid, pwd)
                if _verify_pg_user(uid, pwd):
                    tok = _make_session_token(uid)
                    self._send(
                        200,
                        json.dumps({"ok": True, "user_id": uid}).encode("utf-8"),
                        "application/json",
                        extra_headers={"Set-Cookie": f"obj3_session={tok}; Path=/; HttpOnly; SameSite=Lax; Max-Age={SESSION_TTL_SEC}"},
                    )
                else:
                    self._send(401, b'{"ok":false,"error":"Invalid User ID or Password"}', "application/json")
                return

            # Check: if self.path == '/api/logout'
            if self.path == "/api/logout":
                self._send(
                    200,
                    b'{"ok":true}',
                    "application/json",
                    extra_headers={"Set-Cookie": "obj3_session=; Path=/; HttpOnly; SameSite=Lax; Max-Age=0"},
                )
                return

            # Check: if not self._current_user()
            if not self._current_user():
                self._send(401, b'{"error":"unauthorized"}', "application/json")
                return

            # Check: if self.path == '/api/feedback'
            if self.path == "/api/feedback":
                length = int(self.headers.get("Content-Length", 0))
                payload = json.loads(self.rfile.read(length).decode("utf-8"))
                saved = store.log_feedback(
                    window_id=payload.get("window_id", "NONE"),
                    system_verdict=payload.get("system_verdict", "UNKNOWN"),
                    analyst_label=payload.get("analyst_label", "ABSTAIN_REVIEW"),
                    note=payload.get("note", ""),
                )
                # Check: if payload.get('analyst_label') == 'APPROVE_L2_ACTION' and payload.get('window...
                if payload.get("analyst_label") == "APPROVE_L2_ACTION" and payload.get("window_id"):
                    try:
                        import psycopg2
                        with sqlite3.connect(db_path) as conn:
                            conn.execute("UPDATE security_events SET pep_status='L2_APPROVED_BY_ANALYST' WHERE window_id=?", (payload["window_id"],))
                        with psycopg2.connect(PG_DSN) as pg:
                            with pg.cursor() as cur:
                                cur.execute("UPDATE obj3_security_events SET pep_status='L2_APPROVED_BY_ANALYST' WHERE window_id=%s", (payload["window_id"],))
                    except Exception:
                        pass
                self._send(200, json.dumps(saved).encode("utf-8"), "application/json")
            else:
                self._send(404, b'{"error":"not found"}', "application/json")
    return Handler


# [Function] main: handles main
def main():
    """CLI entry point for audit/dashboard_server.py. Called by: detectors/ml_anomaly.py, detectors/predict_session.py, detectors/process_rules.py, eval_agent_ablation.py."""
    parser = argparse.ArgumentParser()
    parser.add_argument("--host", default=CONFIG.dashboard_host)
    parser.add_argument("--port", type=int, default=CONFIG.dashboard_port)
    parser.add_argument("--db", default=DEFAULT_DB)
    args = parser.parse_args()

    ThreadingHTTPServer.allow_reuse_address = True
    srv = ThreadingHTTPServer((args.host, args.port), make_handler(args.db))
    print(f"[LAYER6-DASHBOARD] Serving on http://{args.host}:{args.port} (db={args.db})", flush=True)
    srv.serve_forever()


# Check: if __name__ == '__main__'
if __name__ == "__main__":
    main()

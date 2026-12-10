"""
Layer 6: Neat Application Status, Grafana & Analyst Feedback Dashboard (192.168.0.21:8500).
Displays live Objective 1 semantic stations discovered from Kafka `city.telemetry.semantic`,
plus Grafana (:3005 ?kiosk) and Analyst Feedback.
"""

import os
import sys
import json
import sqlite3
import argparse
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer

PROJECT_ROOT = os.path.abspath(os.path.join(os.path.dirname(__file__), "..", ".."))
if PROJECT_ROOT not in sys.path:
    sys.path.insert(0, PROJECT_ROOT)

from src.audit.audit_store import AuditStore, DEFAULT_DB

STATIONS_FILE = os.path.join(PROJECT_ROOT, "data", "audit", "semantic_stations.json")

HTML_PAGE = """<!DOCTYPE html>
<html lang="en">
<head>
<meta charset="utf-8" />
<title>Objective 3 — Layer 6 Dashboard</title>
<style>
  :root {
    --bg: #0b1120; --panel: #131c31; --border: #24324d;
    --text: #e2e8f0; --muted: #94a3b8;
    --normal: #10b981; --fault: #f59e0b; --attack: #ef4444; --abstain: #64748b;
  }
  * { box-sizing: border-box; }
  body { font-family: 'Segoe UI', system-ui, sans-serif; background: var(--bg); color: var(--text); margin: 0; padding: 24px; }
  header { display: flex; justify-content: space-between; align-items: center; margin-bottom: 22px; }
  h1 { font-size: 20px; margin: 0; font-weight: 600; }
  .pill { font-size: 12px; color: var(--muted); background: var(--panel); border: 1px solid var(--border); padding: 6px 12px; border-radius: 999px; }
  .panel { background: var(--panel); border: 1px solid var(--border); border-radius: 12px; padding: 18px 20px; margin-bottom: 20px; }
  .panel-head { display: flex; justify-content: space-between; align-items: center; margin-bottom: 14px; }
  .panel-head h2 { font-size: 15px; margin: 0; font-weight: 600; color: #f8fafc; }

  .apps-grid { display: grid; grid-template-columns: repeat(auto-fit, minmax(220px, 1fr)); gap: 18px; perspective: 900px; }
  .app-card {
    background: linear-gradient(160deg, #18233c 0%, #0f172a 100%);
    border: 1px solid var(--border); border-radius: 12px; padding: 22px 16px;
    text-align: center; cursor: default;
    transition: transform 0.35s cubic-bezier(.22,.61,.36,1), box-shadow 0.35s ease, border-color 0.35s ease;
    transform-style: preserve-3d;
  }
  .app-card:hover { transform: translateY(-7px) rotateX(8deg) rotateY(-6deg) scale(1.03); }
  .app-card.NORMAL:hover  { border-color: var(--normal);  box-shadow: 0 14px 28px rgba(16, 185, 129, 0.22); }
  .app-card.FAULT:hover   { border-color: var(--fault);   box-shadow: 0 14px 28px rgba(245, 158, 11, 0.24); }
  .app-card.ATTACK:hover  { border-color: var(--attack);  box-shadow: 0 14px 28px rgba(239, 68, 68, 0.28); }
  .app-card.ABSTAIN:hover { border-color: var(--abstain); box-shadow: 0 14px 28px rgba(100, 116, 139, 0.22); }

  .scene-3d { width: 68px; height: 68px; margin: 6px auto 18px; perspective: 400px; }
  .cube { width: 100%; height: 100%; position: relative; transform-style: preserve-3d; transform: rotateX(-22deg) rotateY(32deg); transition: transform 0.55s cubic-bezier(.22,.61,.36,1); }
  .app-card:hover .cube { transform: rotateX(-12deg) rotateY(212deg) scale(1.08); }
  .face { position: absolute; width: 68px; height: 68px; border-radius: 8px; border: 2px solid rgba(255,255,255,0.22); opacity: 0.88; }
  .face.front  { transform: translateZ(34px); }
  .face.back   { transform: rotateY(180deg) translateZ(34px); }
  .face.right  { transform: rotateY(90deg) translateZ(34px); }
  .face.left   { transform: rotateY(-90deg) translateZ(34px); }
  .face.top    { transform: rotateX(90deg) translateZ(34px); }
  .face.bottom { transform: rotateX(-90deg) translateZ(34px); }

  .NORMAL .face  { background: radial-gradient(circle at 30% 30%, #34d399, #065f46); box-shadow: inset 0 0 14px rgba(16,185,129,0.5); }
  .FAULT .face   { background: radial-gradient(circle at 30% 30%, #fbbf24, #92400e); box-shadow: inset 0 0 14px rgba(245,158,11,0.5); }
  .ATTACK .face  { background: radial-gradient(circle at 30% 30%, #f87171, #991b1b); box-shadow: inset 0 0 16px rgba(239,68,68,0.65); animation: pulseAttack 1.4s infinite alternate; }
  .ABSTAIN .face { background: radial-gradient(circle at 30% 30%, #94a3b8, #334155); box-shadow: inset 0 0 12px rgba(148,163,184,0.35); }
  @keyframes pulseAttack { from { filter: brightness(1); } to { filter: brightness(1.3); } }

  .app-name { font-size: 14px; font-weight: 600; margin-bottom: 4px; color: #f1f5f9; }
  .app-sub { font-size: 11px; color: var(--muted); margin-bottom: 10px; }
  .status-badge { display: inline-block; padding: 4px 12px; border-radius: 999px; font-size: 11px; font-weight: 700; letter-spacing: 0.7px; }
  .badge-NORMAL  { background: rgba(16,185,129,0.16); color: #34d399; border: 1px solid rgba(16,185,129,0.4); }
  .badge-FAULT   { background: rgba(245,158,11,0.16); color: #fbbf24; border: 1px solid rgba(245,158,11,0.4); }
  .badge-ATTACK  { background: rgba(239,68,68,0.18);  color: #f87171; border: 1px solid rgba(239,68,68,0.45); }
  .badge-ABSTAIN { background: rgba(100,116,139,0.2); color: #cbd5e1; border: 1px solid rgba(148,163,184,0.35); }

  .split { display: grid; grid-template-columns: 1fr; gap: 20px; }
  iframe { width: 100%; height: 62vh; min-height: 540px; border: 1px solid var(--border); border-radius: 8px; background: #0b1120; }
  .btn { background: #0284c7; color: #fff; border: none; padding: 7px 14px; border-radius: 6px; font-size: 12px; font-weight: 600; cursor: pointer; text-decoration: none; }
  .btn:hover { background: #0369a1; }
  .fb-form { display: grid; gap: 10px; margin-bottom: 14px; }
  .fb-row { display: grid; grid-template-columns: 1fr 1fr; gap: 10px; }
  input, select { width: 100%; background: #0b1120; color: var(--text); border: 1px solid var(--border); border-radius: 6px; padding: 8px 10px; font-size: 13px; }
  table { width: 100%; border-collapse: collapse; font-size: 12px; }
  th, td { padding: 7px 8px; border-bottom: 1px solid var(--border); text-align: left; }
  th { color: var(--muted); font-weight: 600; }
</style>
</head>
<body>
  <header>
    <h1>Objective 3 — Layer 6 Operations Dashboard</h1>
    <div class="pill">Obj 1 Source: Kafka city.telemetry.semantic (:9092)</div>
  </header>

  <section class="panel">
    <div class="panel-head">
      <h2>Applications Health (Obj 1 Semantic Streams — 3D Status Models)</h2>
      <span style="font-size:12px;color:var(--muted);">States: NORMAL &middot; FAULT &middot; ATTACK &middot; ABSTAIN</span>
    </div>
    <div class="apps-grid" id="apps-grid"></div>
  </section>

  <div class="split">
    <section class="panel">
      <div class="panel-head">
        <h2>Grafana Telemetry &amp; Security Dashboard</h2>
        <a id="grafana-link" class="btn" href="#" target="_blank" rel="noopener">Open Grafana (:3005)</a>
      </div>
      <iframe id="grafana-frame" title="Grafana Dashboard"></iframe>
    </section>

    <section class="panel">
      <div class="panel-head">
        <h2>Analyst Feedback</h2>
        <span id="fb-status" style="font-size:12px;color:#34d399;"></span>
      </div>
      <form class="fb-form" onsubmit="submitFeedback(event)">
        <div class="fb-row">
          <select id="fb-window"></select>
          <select id="fb-label">
            <option value="APPROVE_L2_ACTION">Approve L2 PEP Action</option>
            <option value="CONFIRM_ATTACK">Confirm Attack</option>
            <option value="CONFIRM_FAULT">Confirm Sensor Fault</option>
            <option value="FALSE_POSITIVE">False Positive (Normal)</option>
            <option value="ABSTAIN_REVIEW">Abstain / Needs Review</option>
          </select>
        </div>
        <input id="fb-note" type="text" placeholder="Analyst observation or action note..." />
        <button class="btn" type="submit">Submit Feedback</button>
      </form>
      <table>
        <thead><tr><th>Window</th><th>System</th><th>Analyst Label</th><th>Note</th></tr></thead>
        <tbody id="fb-table"></tbody>
      </table>
    </section>
  </div>

<script>
const grafanaUrl = window.location.protocol + '//' + window.location.hostname + ':3005/d/obj3-security/objective-3-security-and-federated-learning?orgId=1&refresh=5s&kiosk';
document.getElementById('grafana-frame').src = grafanaUrl;
document.getElementById('grafana-link').href = grafanaUrl;

function renderApps(apps) {
  if (!apps.length) {
    document.getElementById('apps-grid').innerHTML = '<div style="padding:18px;color:var(--muted);font-size:13px;">No active testbeds currently streaming from Objective 1 (Kafka: city.telemetry.semantic) &amp; Objective 2. New testbeds appear automatically when data arrives and are removed when offline.</div>';
    return;
  }
  document.getElementById('apps-grid').innerHTML = apps.map(a => `
    <div class="app-card ${a.state}">
      <div class="scene-3d">
        <div class="cube">
          <div class="face front"></div><div class="face back"></div>
          <div class="face right"></div><div class="face left"></div>
          <div class="face top"></div><div class="face bottom"></div>
        </div>
      </div>
      <div class="app-name">${a.name}</div>
      <div class="app-sub">${a.domain} &middot; ${a.last_ts || 'no recent data'}</div>
      <span class="status-badge badge-${a.state}">${a.state}</span>
    </div>
  `).join('');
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


def _classify_app_state(row) -> str:
    if row is None:
        return "ABSTAIN"
    verdict = (row["fused_verdict"] or "").upper()
    action = (row["decision_action"] or "").upper()
    if "ABSTAIN" in verdict or action == "ABSTAIN":
        return "ABSTAIN"
    if action == "MAINTENANCE_ALERT" or "FAULT" in verdict:
        return "FAULT"
    if action in ("THROTTLE", "ISOLATE", "BLOCK") or verdict not in ("NORMAL", "SUSPICIOUS_LOW_CONF", ""):
        return "ATTACK"
    return "NORMAL"


def make_handler(db_path: str):
    store = AuditStore(db_path=db_path)

    class Handler(BaseHTTPRequestHandler):
        def log_message(self, format, *args):
            pass

        def _send(self, code: int, body: bytes, ctype: str):
            self.send_response(code)
            self.send_header("Content-Type", ctype)
            self.send_header("Content-Length", str(len(body)))
            self.end_headers()
            self.wfile.write(body)

        def do_GET(self):
            path, _, _ = self.path.partition("?")
            if path in ("/", "/index.html"):
                self._send(200, HTML_PAGE.encode("utf-8"), "text/html; charset=utf-8")
                return

            stations = []
            if os.path.exists(STATIONS_FILE):
                try:
                    with open(STATIONS_FILE, "r", encoding="utf-8") as f:
                        stations = json.load(f)
                except Exception:
                    stations = []

            with sqlite3.connect(db_path) as conn:
                conn.row_factory = sqlite3.Row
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
                elif path == "/api/recent_windows":
                    rows = conn.execute("SELECT window_id, fused_verdict FROM security_events ORDER BY id DESC LIMIT 25").fetchall()
                    self._send(200, json.dumps([dict(r) for r in rows]).encode("utf-8"), "application/json")
                elif path == "/api/feedback":
                    rows = conn.execute("SELECT window_id, system_verdict, analyst_label, note, timestamp_utc FROM analyst_feedback ORDER BY id DESC LIMIT 15").fetchall()
                    self._send(200, json.dumps([dict(r) for r in rows]).encode("utf-8"), "application/json")
                elif path == "/api/summary":
                    self._send(200, json.dumps(store.get_summary()).encode("utf-8"), "application/json")
                else:
                    self._send(404, b'{"error":"not found"}', "application/json")

        def do_POST(self):
            if self.path == "/api/feedback":
                length = int(self.headers.get("Content-Length", 0))
                payload = json.loads(self.rfile.read(length).decode("utf-8"))
                saved = store.log_feedback(
                    window_id=payload.get("window_id", "NONE"),
                    system_verdict=payload.get("system_verdict", "UNKNOWN"),
                    analyst_label=payload.get("analyst_label", "ABSTAIN_REVIEW"),
                    note=payload.get("note", ""),
                )
                if payload.get("analyst_label") == "APPROVE_L2_ACTION" and payload.get("window_id"):
                    try:
                        import psycopg2
                        with sqlite3.connect(db_path) as conn:
                            conn.execute("UPDATE security_events SET pep_status='L2_APPROVED_BY_ANALYST' WHERE window_id=?", (payload["window_id"],))
                        with psycopg2.connect("dbname=Digital_twin_dev_11 user=obj3_user password=obj3_pass host=127.0.0.1") as pg:
                            with pg.cursor() as cur:
                                cur.execute("UPDATE obj3_security_events SET pep_status='L2_APPROVED_BY_ANALYST' WHERE window_id=%s", (payload["window_id"],))
                    except Exception:
                        pass
                self._send(200, json.dumps(saved).encode("utf-8"), "application/json")
            else:
                self._send(404, b'{"error":"not found"}', "application/json")
    return Handler


def main():
    parser = argparse.ArgumentParser()
    parser.add_argument("--host", default="0.0.0.0")
    parser.add_argument("--port", type=int, default=8500)
    parser.add_argument("--db", default=DEFAULT_DB)
    args = parser.parse_args()

    ThreadingHTTPServer.allow_reuse_address = True
    srv = ThreadingHTTPServer((args.host, args.port), make_handler(args.db))
    print(f"[LAYER6-DASHBOARD] Serving on http://{args.host}:{args.port} (db={args.db})", flush=True)
    srv.serve_forever()


if __name__ == "__main__":
    main()

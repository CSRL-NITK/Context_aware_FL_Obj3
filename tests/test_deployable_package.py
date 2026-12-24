import os
import sys
import subprocess
import tempfile
import time
import urllib.request
import numpy as np

from src.config import CONFIG, detect_default_iface
from src.bootstrap import verify_or_bootstrap_models
from src.federated.live_harvester import harvest_live_dataset


def test_config_and_iface_detection():
    iface = detect_default_iface()
    assert isinstance(iface, str) and len(iface) > 0
    assert CONFIG.capture_iface != "auto"
    assert CONFIG.db_type in ("postgres", "sqlite")


def test_models_verified():
    res = verify_or_bootstrap_models()
    assert res["status"] == "READY"
    assert res["missing"] == []


def test_live_harvester_extracts_windows():
    X, y = harvest_live_dataset(max_rows=500, max_per_class=100)
    assert X.ndim == 2 and X.shape[1] == 16
    assert len(X) == len(y)


def test_setup_wizard_non_interactive():
    import json
    with tempfile.NamedTemporaryFile(suffix=".env", delete=False) as tf:
        env_path = tf.name
    with tempfile.NamedTemporaryFile(suffix=".json", delete=False) as tf2:
        topo_path = tf2.name
    try:
        rc = subprocess.run(
            [sys.executable, "scripts/setup_wizard.py", "--non-interactive",
             "--env-file", env_path, "--topology-file", topo_path],
            check=True,
        )
        assert rc.returncode == 0
        txt = open(env_path, encoding="utf-8").read()
        assert "KAFKA_BOOTSTRAP=" in txt
        assert "OBJ2_EVENTS_LOG=" in txt
        assert "FL_TOPOLOGY=" in txt
        assert "FL_ALGORITHM=" in txt
        assert "ADMIN_USER=" in txt
        topo = json.loads(open(topo_path, encoding="utf-8").read())
        assert topo["topology"] in ("horizontal", "hierarchical")
        assert "coordinator" in topo
        assert os.path.exists("scripts/start_all.sh")
        assert os.path.exists("scripts/stop_all.sh")
    finally:
        for p in (env_path, topo_path):
            if os.path.exists(p):
                os.remove(p)


def test_hierarchical_fl_3tier_round():
    env = os.environ.copy()
    env["OMP_NUM_THREADS"] = "1"
    env["MKL_NUM_THREADS"] = "1"

    tmp_fl_dir = tempfile.mkdtemp()
    # Tier-3 Global Coordinator (isolated temp DB & model path so pytest never pollutes live Grafana)
    t3 = subprocess.Popen(
        [sys.executable, "src/federated/fl_http_server.py", "--mode", "coordinator",
         "--port", "8775", "--clients", "1", "--rounds", "1", "--mu", "0.01", "--topk", "0.25",
         "--audit-db", os.path.join(tmp_fl_dir, "test_audit.db"),
         "--save-path", os.path.join(tmp_fl_dir, "test_fl.pt")],
        stdout=subprocess.PIPE, stderr=subprocess.STDOUT, text=True, env=env,
    )
    for _ in range(40):
        time.sleep(0.4)
        try:
            urllib.request.urlopen("http://127.0.0.1:8775/global_model", timeout=2).read()
            break
        except Exception:
            pass

    # Tier-2 Zone EdgeAggregator (expects 2 Tier-1 clients, 2 local edge rounds -> 1 global round)
    t2 = subprocess.Popen(
        [sys.executable, "src/federated/fl_http_server.py", "--mode", "edge_aggregator",
         "--port", "8776", "--upstream", "http://127.0.0.1:8775", "--zone-id", "vGW-1",
         "--clients", "2", "--rounds", "1", "--edge-rounds", "2", "--mu", "0.01", "--topk", "0.25"],
        stdout=subprocess.PIPE, stderr=subprocess.STDOUT, text=True, env=env,
    )
    for _ in range(40):
        time.sleep(0.4)
        try:
            urllib.request.urlopen("http://127.0.0.1:8776/global_model", timeout=2).read()
            break
        except Exception:
            pass

    # Tier-1 Clients (2 rounds matching 1 global * 2 edge rounds)
    c1 = subprocess.Popen(
        [sys.executable, "src/federated/fl_http_client.py", "--server", "http://127.0.0.1:8776",
         "--client-id", "node-1", "--data-source", "npz", "--data-npz", "data/fl_partitions/vgw1.npz",
         "--epochs", "1", "--rounds", "2"],
        env=env,
    )
    c2 = subprocess.Popen(
        [sys.executable, "src/federated/fl_http_client.py", "--server", "http://127.0.0.1:8776",
         "--client-id", "node-2", "--data-source", "npz", "--data-npz", "data/fl_partitions/vgw2.npz",
         "--epochs", "1", "--rounds", "2"],
        env=env,
    )

    c1.wait(timeout=60)
    c2.wait(timeout=60)
    t2.wait(timeout=30)
    t3.wait(timeout=30)
    assert c1.returncode == 0
    assert c2.returncode == 0
    assert t2.returncode == 0
    assert t3.returncode == 0


def test_fl_model_hot_reload_in_engine_c():
    from src.detectors.layer2_pipeline import Layer2Pipeline
    pipe = Layer2Pipeline()
    assert pipe.fl_model is not None
    res = pipe.evaluate_window({
        "window_id": "test_fl_reload",
        "pkt_rate": 25.0, "byte_rate": 3200.0, "avg_pkt_size": 128.0,
        "iat_mean_ms": 40.0, "iat_std_ms": 5.0,
        "pct_mqtt": 1.0, "pct_http": 0.0, "pct_coap": 0.0,
        "val_ph": 7.1, "val_tds": 350.0, "ph_delta": 0.0, "tds_delta": 0.0,
        "is_out_of_bounds": 0, "process_deviation_score": 0.0,
        "cross_delay_ms": 10.0, "missing_sensor_flag": 0,
    })
    assert res["engine_c"]["fl_model_active"] is True
    assert "+FL_MLP" in res["engine_c"]["model"]


def test_dynamic_external_playbook_for_new_iot_env():
    import json
    from src.controller.playbook_resolver import PlaybookResolver
    with tempfile.TemporaryDirectory() as tmpdir:
        # Copy default playbooks + add a brand-new unseen IoT domain playbook
        pb_new = {
            "playbooks": [
                {
                    "id": "PB-SMARTGRID-DOS-99",
                    "name": "Smart Grid Substation Flood Containment",
                    "match": {"verdicts": ["DOS_FLOOD"], "domains": ["smart_grid"], "protocols": ["OPCUA"], "min_risk": 0.5},
                    "recommended_action": "ISOLATE_SUBSTATION_BREAKER_FLOW",
                    "steps": ["throttle_opcua_port", "failover_backup_relay"]
                }
            ]
        }
        with open(os.path.join(tmpdir, "smart_grid.json"), "w", encoding="utf-8") as f:
            json.dump(pb_new, f)
        resolver = PlaybookResolver(playbook_dir=tmpdir)
        match = resolver.resolve(verdict="DOS_FLOOD", risk=0.92, domain="smart_grid", protocol="OPCUA")
        assert match is not None
        assert match["playbook_id"] == "PB-SMARTGRID-DOS-99"
        assert match["recommended_action"] == "ISOLATE_SUBSTATION_BREAKER_FLOW"


def test_external_opa_client_and_fallback():
    import json, threading
    from http.server import BaseHTTPRequestHandler, HTTPServer
    from src.controller.decision_engine import DecisionEngine

    class MockOPA(BaseHTTPRequestHandler):
        def log_message(self, *args): pass
        def do_POST(self):
            resp = json.dumps({"result": {
                "autonomy_level": "L2",
                "decision_action": "BLOCK",
                "policy_check": "PASSED_OPA_CUSTOM_RULE",
                "recommended_action": "SDN_DROP_BLOCK"
            }}).encode("utf-8")
            self.send_response(200)
            self.send_header("Content-Type", "application/json")
            self.send_header("Content-Length", str(len(resp)))
            self.end_headers()
            self.wfile.write(resp)

    srv = HTTPServer(("127.0.0.1", 0), MockOPA)
    port = srv.server_address[1]
    t = threading.Thread(target=srv.serve_forever, daemon=True)
    t.start()
    try:
        de = DecisionEngine(opa_url=f"http://127.0.0.1:{port}/v1/data/obj3/policy/decision")
        out = de.decide({
            "window_id": "w_opa", "vgw_id": "vGW-1", "source_id": "grid_01",
            "engine_a": {"state": "NORMAL", "is_anomaly": False, "is_fault": False},
            "engine_b": {"state": "DOS_BURST_DETECTED", "is_anomaly": True, "severity": 0.95},
            "engine_c": {"label": "DOS", "is_anomaly": True, "confidence": 0.96},
        }, domain="smart_grid", protocol="MQTT")
        assert out["policy_source"] == "OPA_EXTERNAL"
        assert out["policy_check"] == "PASSED_OPA_CUSTOM_RULE"
    finally:
        srv.shutdown()


def test_llm_explainer_and_fallback():
    from src.audit.llm_explainer import LLMExplainer
    exp = LLMExplainer(provider="off")
    out = exp.explain_event({
        "window_id": "test_fdi_01", "source_id": "water_star", "vgw_id": "vGW-1",
        "fused_verdict": "CRITICAL_FDI", "fused_risk": 0.98, "trust_score": 0.25,
        "autonomy_level": "L2", "decision_action": "BLOCK", "recommended_action": "SDN_DROP_BLOCK",
        "layer1": {"val_ph": 2.1, "val_tds": 350.0, "pkt_rate": 45.0},
        "layer2": {
            "engine_a": {"state": "CRITICAL_FDI", "triggered_rules": ["CRITICAL_FDI"]},
            "engine_b": {"state": "NORMAL", "triggered_rules": []},
            "engine_c": {"label": "FDI", "confidence": 0.97, "iso_outlier": False, "model": "hist_gradient_boosting.joblib+FL_MLP"},
        },
        "layer3_4": {"playbook_id": "PB-WATER-FDI-01", "playbook_steps": ["require_l2_approval", "drop_spoofed_telemetry_flow"], "policy_source": "OPA_EXTERNAL"},
    })
    assert out["explainer_source"] == "TEMPLATE_FALLBACK"
    assert "CRITICAL_FDI" in out["explanation"]
    assert "PB-WATER-FDI-01" in out["explanation"]

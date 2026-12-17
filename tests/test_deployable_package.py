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
    with tempfile.NamedTemporaryFile(suffix=".env", delete=False) as tf:
        env_path = tf.name
    try:
        rc = subprocess.run(
            [sys.executable, "scripts/setup_wizard.py", "--non-interactive", "--env-file", env_path],
            check=True,
        )
        assert rc.returncode == 0
        txt = open(env_path, encoding="utf-8").read()
        assert "KAFKA_BOOTSTRAP=" in txt
        assert "FL_TOPOLOGY=" in txt
        assert "ADMIN_USER=" in txt
    finally:
        if os.path.exists(env_path):
            os.remove(env_path)


def test_hierarchical_fl_3tier_round():
    env = os.environ.copy()
    env["OMP_NUM_THREADS"] = "1"
    env["MKL_NUM_THREADS"] = "1"

    # Tier-3 Global Coordinator (expects 1 Tier-2 EdgeAggregator, 1 global round)
    t3 = subprocess.Popen(
        [sys.executable, "src/federated/fl_http_server.py", "--mode", "coordinator",
         "--port", "8775", "--clients", "1", "--rounds", "1", "--mu", "0.01", "--topk", "0.25"],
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

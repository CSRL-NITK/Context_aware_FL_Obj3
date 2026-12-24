"""
Objective 2 Live QoS & Delivery-State Tailer Agent.
Continuously tails:
  1. ~/objective2_qos_phase1/logs/delivery_events/delivery_events.jsonl
  2. ~/objective2_qos_phase1/logs/delivery_state_updates.jsonl
Extracts real protocol mix (MQTT/HTTP/CoAP), latency_ms, payload_size_bytes,
failure_rate, and eno1 rx/tx counters for Layer 1 feature engineering.
"""

import os
import json
import time
from datetime import datetime
from collections import defaultdict
from typing import Dict, Any, Optional
import numpy as np
from src.config import CONFIG

DEFAULT_EVENTS_LOG = CONFIG.obj2_events_log
DEFAULT_STATES_LOG = CONFIG.obj2_states_log


# [Function] _parse_ts: handles parse ts
def _parse_ts(ts_str: str) -> float:
    """Converts an Objective 2 ISO/space timestamp string into a UTC epoch float."""
    # Check: if not ts_str
    if not ts_str:
        return 0.0
    try:
        return datetime.fromisoformat(ts_str.replace("Z", "+00:00")).timestamp()
    except Exception:
        return 0.0


# [Class] Obj2QoSReader: defines component state and methods
class Obj2QoSReader:
    """Reads real-time packet rate, byte rate, IAT, and protocol shares from Objective 2 QoS SQLite DB."""
    # [Function] __init__: handles init  
    def __init__(
        self,
        events_log: str = DEFAULT_EVENTS_LOG,
        states_log: str = DEFAULT_STATES_LOG,
        bootstrap_tail_bytes: int = 65536,
    ):
        """Initialize Obj2QoSReader state, configuration, and runtime dependencies. Called by: federated/fl_http_client.py, federated/fl_http_server.py, federated/fl_model.py."""
        self.events_log = events_log
        self.states_log = states_log
        self.offsets: Dict[str, int] = {}
        self.inodes: Dict[str, int] = {}
        self.bootstrap_tail_bytes = bootstrap_tail_bytes
        self.prev_eno1_rx_pkts: Optional[int] = None
        self.prev_eno1_rx_bytes: Optional[int] = None
        self.prev_poll_ts: Optional[float] = None
        self.last_state_ts_epoch: float = 0.0
        self.last_state_ts_str: str = ""

    # [Function] _read_new_lines: handles read new lines
    def _read_new_lines(self, path: str):
        """Execute Obj2QoSReader._read_new_lines (path) — handles read new lines. Internal helper / entry point."""
        # Check: if not os.path.exists(path)
        if not os.path.exists(path):
            return []
        st = os.stat(path)
        ino = st.st_ino
        size = st.st_size
        # Check: if path not in self.offsets or self.inodes.get(path) != ino or size < self.off...
        if path not in self.offsets or self.inodes.get(path) != ino or size < self.offsets[path]:
            start = max(0, size - self.bootstrap_tail_bytes)
            self.offsets[path] = start
            self.inodes[path] = ino

        lines = []
        with open(path, "r", encoding="utf-8", errors="replace") as f:
            f.seek(self.offsets[path])
            # Check: if self.offsets[path] > 0
            if self.offsets[path] > 0:
                f.readline()  # align to next complete line boundary
            for line in f:
                s = line.strip()
                # Check: if s
                if s:
                    lines.append(s)
            self.offsets[path] = f.tell()
        return lines

    # [Function] poll_metrics: handles poll metrics
    def poll_metrics(self, freshness_sec: int = 300) -> Dict[str, Any]:
        """Execute Obj2QoSReader.poll_metrics (freshness_sec) — handles poll metrics. Called by: live_detector_daemon.py."""
        now = time.time()
        proto_counts = defaultdict(int)
        latencies = []
        payload_sizes = []
        failures = 0
        attempts = 0
        domain_stats = defaultdict(lambda: {"count": 0, "failures": 0, "latencies": [], "last_ts": 0.0})

        eno1_rx_pkts = None
        eno1_rx_bytes = None

        # 1. Tail delivery_events.jsonl
        for line in self._read_new_lines(self.events_log):
            try:
                d = json.loads(line)
                meta = d.get("metadata", {})
                proto = (meta.get("transport") or "UNKNOWN").upper()
                proto_counts[proto] += 1
                dr = meta.get("delivery_result", {})
                # Check: if dr
                if dr:
                    attempts += 1
                    # Check: if not dr.get('success', True)
                    if not dr.get("success", True):
                        failures += 1
                    # Check: if dr.get('latency_ms') is not None
                    if dr.get("latency_ms") is not None:
                        latencies.append(float(dr["latency_ms"]))
                ts_ep = _parse_ts(d.get("timestamp", ""))
                # Check: if ts_ep > self.last_state_ts_epoch
                if ts_ep > self.last_state_ts_epoch:
                    self.last_state_ts_epoch = ts_ep
                    self.last_state_ts_str = d.get("timestamp", "")
            except Exception:
                pass

        # 2. Tail delivery_state_updates.jsonl
        for line in self._read_new_lines(self.states_log):
            try:
                rec = json.loads(line)
                ts_str = rec.get("recorded_at", "")
                ts_ep = _parse_ts(ts_str)
                # Check: if ts_ep > self.last_state_ts_epoch
                if ts_ep > self.last_state_ts_epoch:
                    self.last_state_ts_epoch = ts_ep
                    self.last_state_ts_str = ts_str

                state = rec.get("state", {})
                ms = state.get("message_state", {})
                dom = ms.get("domain", "unknown")
                domain_stats[dom]["count"] += 1
                # Check: if ts_ep > domain_stats[dom]['last_ts']
                if ts_ep > domain_stats[dom]["last_ts"]:
                    domain_stats[dom]["last_ts"] = ts_ep
                # Check: if ms.get('payload_size_bytes') is not None
                if ms.get("payload_size_bytes") is not None:
                    payload_sizes.append(float(ms["payload_size_bytes"]))

                ds = state.get("delivery_state", {})
                # Check: if ds.get('latency_ms') is not None
                if ds.get("latency_ms") is not None:
                    latencies.append(float(ds["latency_ms"]))
                    domain_stats[dom]["latencies"].append(float(ds["latency_ms"]))

                fs = state.get("failure_state", {})
                # Check: if int(fs.get('consecutive_failures', 0)) > 0 or float(fs.get('failure_rate', ...
                if int(fs.get("consecutive_failures", 0)) > 0 or float(fs.get("failure_rate", 0.0)) > 0.0:
                    failures += 1
                    domain_stats[dom]["failures"] += 1

                ns = state.get("network_state", {})
                ifaces = ns.get("interfaces", {}).get("interfaces", [])
                target_iface = CONFIG.capture_iface
                for iface in ifaces:
                    # Prefer configured capture interface; fall back to eno1 if present
                    if iface.get("name") in (target_iface, "eno1"):
                        eno1_rx_pkts = int(iface.get("rx_packets_total", 0))
                        eno1_rx_bytes = int(iface.get("rx_bytes_total", 0))
                        if iface.get("name") == target_iface:
                            break
            except Exception:
                pass

        # Compute eno1 rate deltas if available
        pkt_rate = 0.0
        byte_rate = 0.0
        # Check: if eno1_rx_pkts is not None and self.prev_eno1_rx_pkts is not None and (self.p...
        if eno1_rx_pkts is not None and self.prev_eno1_rx_pkts is not None and self.prev_poll_ts is not None:
            dt = max(0.5, now - self.prev_poll_ts)
            pkt_rate = max(0.0, (eno1_rx_pkts - self.prev_eno1_rx_pkts) / dt)
            byte_rate = max(0.0, (eno1_rx_bytes - self.prev_eno1_rx_bytes) / dt)
        # Check: if eno1_rx_pkts is not None
        if eno1_rx_pkts is not None:
            self.prev_eno1_rx_pkts = eno1_rx_pkts
            self.prev_eno1_rx_bytes = eno1_rx_bytes
            self.prev_poll_ts = now

        tot_p = max(1, proto_counts["MQTT"] + proto_counts["HTTP"] + proto_counts["COAP"])
        is_fresh = (now - self.last_state_ts_epoch) <= freshness_sec if self.last_state_ts_epoch > 0 else False

        return {
            "is_fresh": is_fresh,
            "last_ts_str": self.last_state_ts_str,
            "age_sec": round(now - self.last_state_ts_epoch, 1) if self.last_state_ts_epoch > 0 else None,
            "proto_counts": dict(proto_counts),
            "pct_mqtt": round(proto_counts["MQTT"] / tot_p, 4),
            "pct_http": round(proto_counts["HTTP"] / tot_p, 4),
            "pct_coap": round(proto_counts["COAP"] / tot_p, 4),
            "mean_latency_ms": round(float(np.mean(latencies)), 3) if latencies else 0.0,
            "std_latency_ms": round(float(np.std(latencies)), 3) if len(latencies) > 1 else 0.0,
            "avg_payload_bytes": round(float(np.mean(payload_sizes)), 1) if payload_sizes else 120.0,
            "failure_count": failures,
            "attempt_count": attempts,
            "eno1_pkt_rate": round(pkt_rate, 2),
            "eno1_byte_rate": round(byte_rate, 2),
            "domain_stats": {k: {"count": v["count"], "failures": v["failures"]} for k, v in domain_stats.items()},
        }

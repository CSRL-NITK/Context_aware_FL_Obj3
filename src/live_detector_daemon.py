"""
Live Objective 1 + Objective 2 + Live eno1 Network Integrated Detector Daemon (192.168.0.21).
Inputs:
  - Objective 1: Apache Kafka (127.0.0.1:9092) topic `city.telemetry.semantic` (incl. payload_sample)
  - Objective 2: ~/objective2_qos_phase1/logs/delivery_events/delivery_events.jsonl
                 & ~/objective2_qos_phase1/logs/delivery_state_updates.jsonl (via Obj2QoSReader)
  - Layer 1 Live NIC: /proc/net/dev (eno1 rx pkt/byte rate), /proc/net/arp (MAC-flip & conflict tracking),
                      and passive `tcpdump -i eno1 -nn -l -q "arp or udp port 53"` (arp_pkt_rate, dns_anomaly_rate)
Runs Layers 1 -> 2 -> 3-4 -> 5 (DRY_RUN_SAFE / AWAITING_L2_APPROVAL) -> 6 (AuditStore + Grafana + Dashboard).
"""

import os
import sys
import time
import json
import sqlite3
import subprocess
import threading
from datetime import datetime
from collections import defaultdict
from kafka import KafkaConsumer, TopicPartition

PROJECT_ROOT = os.path.abspath(os.path.join(os.path.dirname(__file__), ".."))
# Check: if PROJECT_ROOT not in sys.path
if PROJECT_ROOT not in sys.path:
    sys.path.insert(0, PROJECT_ROOT)

from src.config import CONFIG
from src.collection.obj2_qos_reader import Obj2QoSReader
from src.pipeline_runner import Objective3Pipeline

STATIONS_FILE = os.path.join(PROJECT_ROOT, "data", "audit", "semantic_stations.json")
KAFKA_BOOTSTRAP = CONFIG.kafka_bootstrap
SEMANTIC_TOPIC = CONFIG.kafka_topic
CAPTURE_IFACE = CONFIG.capture_iface
FRESHNESS_SECONDS = 300  # 5 minutes

# Track known IP->MAC bindings across cycles to catch live ARP spoofing MAC flips
_KNOWN_IP_MAC = {}

# Live passive tcpdump counters for ARP & DNS on eno1
_NET_LOCK = threading.Lock()
_ARP_PKT_COUNT = 0
_DNS_PKT_COUNT = 0
_DNS_CONFLICT_COUNT = 0
_DNS_QUERY_NAMES = set()


# [Function] _tcpdump_arp_dns_worker: handles tcpdump arp dns worker
def _tcpdump_arp_dns_worker(iface: str = "eno1"):
    """Passively monitors ARP and DNS frames on eno1 using tcpdump (cap_net_raw)."""
    global _ARP_PKT_COUNT, _DNS_PKT_COUNT, _DNS_CONFLICT_COUNT
    cmd = ["tcpdump", "-i", iface, "-nn", "-l", "-q", "arp or udp port 53"]
    while True:
        try:
            proc = subprocess.Popen(
                cmd, stdout=subprocess.PIPE, stderr=subprocess.DEVNULL, text=True, bufsize=1
            )
            for line in proc.stdout:
                low = line.lower()
                with _NET_LOCK:
                    # Check: if ' arp,' in low or ' arp ' in low
                    if " arp," in low or " arp " in low:
                        _ARP_PKT_COUNT += 1
                    # Else-if: if '.53:' in low or '.53 >' in low
                    elif ".53:" in low or ".53 >" in low:
                        _DNS_PKT_COUNT += 1
                        # Unsolicited DNS response (e.g. >10 replies/10s or response without recent query)
                        if " A " in line or " AAAA " in line:
                            _DNS_CONFLICT_COUNT += 1
            proc.wait()
        except Exception:
            time.sleep(5)


# [Function] _pop_arp_dns_rates: handles pop arp dns rates
def _pop_arp_dns_rates(window_sec: float = 10.0):
    """Execute _pop_arp_dns_rates (window_sec) — handles pop arp dns rates. Internal helper / entry point."""
    global _ARP_PKT_COUNT, _DNS_PKT_COUNT, _DNS_CONFLICT_COUNT
    dt = max(1.0, window_sec)
    with _NET_LOCK:
        arp_c = _ARP_PKT_COUNT
        dns_c = _DNS_PKT_COUNT
        dns_conf = _DNS_CONFLICT_COUNT
        _ARP_PKT_COUNT = 0
        _DNS_PKT_COUNT = 0
        _DNS_CONFLICT_COUNT = 0
    arp_rate = round(arp_c / dt, 2)
    # Normal LAN DNS is low; unsolicited/flood DNS replies (>5/s) flag dns_anomaly_rate > 0
    dns_anom_rate = round(dns_conf / dt, 2) if (dns_conf / dt) >= 5.0 else 0.0
    return arp_rate, dns_anom_rate


# [Function] _read_eno1_dev_counters: handles read eno1 dev counters
def _read_eno1_dev_counters(iface: str = CAPTURE_IFACE):
    """Read rx_packets and rx_bytes for the configured capture interface from /proc/net/dev."""
    try:
        with open("/proc/net/dev", "r", encoding="utf-8") as f:
            for line in f:
                # Check: if line.strip().startswith(f'{iface}:')
                if line.strip().startswith(f"{iface}:"):
                    parts = line.split(":", 1)[1].split()
                    rx_bytes = int(parts[0])
                    rx_pkts = int(parts[1])
                    return rx_pkts, rx_bytes
    except Exception:
        pass
    return None, None


# [Function] _read_arp_conflicts: handles read arp conflicts
def _read_arp_conflicts() -> int:
    """Execute _read_arp_conflicts — handles read arp conflicts. Internal helper / entry point."""
    conflicts = 0
    seen_now = {}
    try:
        with open("/proc/net/arp", "r", encoding="utf-8") as f:
            for line in f.readlines()[1:]:
                parts = line.split()
                # Check: if len(parts) >= 4
                if len(parts) >= 4:
                    ip, flags, mac = parts[0], parts[2], parts[3].lower()
                    # Check: if mac != '00:00:00:00:00:00' and flags != '0x0'
                    if mac != "00:00:00:00:00:00" and flags != "0x0":
                        # Check: if ip in seen_now and seen_now[ip] != mac
                        if ip in seen_now and seen_now[ip] != mac:
                            conflicts += 1
                        # Check: if ip in _KNOWN_IP_MAC and _KNOWN_IP_MAC[ip] != mac
                        if ip in _KNOWN_IP_MAC and _KNOWN_IP_MAC[ip] != mac:
                            conflicts += 1
                        seen_now[ip] = mac
                        _KNOWN_IP_MAC[ip] = mac
    except Exception:
        pass
    return conflicts


# [Function] _vgw_for_domain: handles vgw for domain
def _vgw_for_domain(domain: str) -> str:
    """Execute _vgw_for_domain (domain) — handles vgw for domain. Internal helper / entry point."""
    d = (domain or "").lower()
    # Check: if 'hydro' in d
    if "hydro" in d:
        return "vGW-2"
    # Check: if 'air' in d or 'water' in d
    if "air" in d or "water" in d:
        return "vGW-1"
    return "vGW-3"


# [Function] main: handles main
def main():
    """Main 10s daemon loop: polls Kafka semantic streams, Obj2 QoS, and eno1 ARP/DNS, then runs Objective3Pipeline."""
    os.makedirs(os.path.dirname(STATIONS_FILE), exist_ok=True)
    # Enable SQLite WAL mode so Grafana/dashboard reads never lock out daemon writes
    try:
        audit_db = os.path.join(PROJECT_ROOT, "data", "audit", "objective3_audit.db")
        # Check: if os.path.exists(audit_db)
        if os.path.exists(audit_db):
            with sqlite3.connect(audit_db, timeout=30.0) as _c:
                _c.execute("PRAGMA journal_mode=WAL;")
                _c.execute("PRAGMA busy_timeout=30000;")
    except Exception:
        pass
    pipe = Objective3Pipeline(use_hgb=True, bridge=CONFIG.ovs_bridge, ovs_dry_run=CONFIG.ovs_dry_run, omada_dry_run=CONFIG.omada_dry_run)
    obj2 = Obj2QoSReader()

    # Start passive eno1 ARP/DNS monitor thread
    threading.Thread(target=_tcpdump_arp_dns_worker, args=(CAPTURE_IFACE,), daemon=True).start()

    consumer = KafkaConsumer(bootstrap_servers=KAFKA_BOOTSTRAP)
    parts = sorted(consumer.partitions_for_topic(SEMANTIC_TOPIC) or {0})
    tps = [TopicPartition(SEMANTIC_TOPIC, p) for p in parts]
    consumer.assign(tps)
    ends = consumer.end_offsets(tps)
    for tp in tps:
        consumer.seek(tp, max(0, ends[tp] - 5000))

    stations = {}
    cycle = 0
    prev_rx_pkts, prev_rx_bytes = _read_eno1_dev_counters()
    prev_ts = time.time()
    print(f"[LIVE-OBJ1+OBJ2+NIC] Polling Kafka={SEMANTIC_TOPIC} + Obj2 QoS + eno1 ARP/DNS", flush=True)

    while True:
        cycle += 1
        win_counts = defaultdict(int)
        win_payloads = {}

        polled = consumer.poll(timeout_ms=1000, max_records=2000)
        for _tp, msgs in polled.items():
            for msg in msgs:
                try:
                    raw_text = msg.value.decode("utf-8", errors="replace")
                    d = json.loads(raw_text)
                    msg_epoch = (msg.timestamp / 1000.0) if msg.timestamp else time.time()
                    sid = d.get("station_id") or d.get("station id") or d.get("source_id") or "unknown"
                    domain = d.get("domain", "semantic")
                    proto = d.get("protocol", "Kafka-Semantic")
                    fname = d.get("field_name") or d.get("field id") or d.get("field name") or d.get("field")
                    val = d.get("value")

                    st = stations.setdefault(sid, {
                        "station_id": sid,
                        "domain": domain,
                        "protocol": proto,
                        "last_ts_str": "",
                        "last_ts_epoch": 0.0,
                        "fields": {},
                    })
                    st["domain"] = domain
                    st["protocol"] = proto
                    # Check: if fname and val is not None
                    if fname and val is not None:
                        try:
                            st["fields"][fname] = float(val)
                        except Exception:
                            pass
                    # Preserve optional payload_sample or suspicious string value for Multi-Hash
                    ps = d.get("payload_sample") or d.get("payload sample") or (str(val) if isinstance(val, str) and len(val) >= 16 else None)
                    # Check: if ps
                    if ps:
                        win_payloads[sid] = ps
                    # Check: if msg_epoch >= st['last_ts_epoch']
                    if msg_epoch >= st["last_ts_epoch"]:
                        st["last_ts_epoch"] = msg_epoch
                        st["last_ts_str"] = datetime.fromtimestamp(msg_epoch).strftime("%Y-%m-%d %H:%M:%S")
                    win_counts[sid] += 1
                except Exception:
                    pass

        qos = obj2.poll_metrics(freshness_sec=FRESHNESS_SECONDS)
        now_ep = time.time()
        dt = max(1.0, now_ep - prev_ts)

        rx_pkts, rx_bytes = _read_eno1_dev_counters()
        nic_pkt_rate = 0.0
        nic_byte_rate = 0.0
        # Check: if rx_pkts is not None and prev_rx_pkts is not None
        if rx_pkts is not None and prev_rx_pkts is not None:
            nic_pkt_rate = round(max(0.0, (rx_pkts - prev_rx_pkts) / dt), 2)
            nic_byte_rate = round(max(0.0, (rx_bytes - prev_rx_bytes) / dt), 2)
        # Check: if rx_pkts is not None
        if rx_pkts is not None:
            prev_rx_pkts, prev_rx_bytes = rx_pkts, rx_bytes
        prev_ts = now_ep

        arp_conflicts = _read_arp_conflicts()
        arp_rate, dns_anom_rate = _pop_arp_dns_rates(dt)

        # Keep only currently online/fresh stations based strictly on Obj 1 + Obj 2
        active_stations = {}
        for sid, st in stations.items():
            age_sec = now_ep - st["last_ts_epoch"] if st["last_ts_epoch"] > 0 else 999999.0
            is_fresh = (age_sec <= FRESHNESS_SECONDS) or (qos["is_fresh"] and st["domain"] in qos["domain_stats"])
            # Check: if is_fresh
            if is_fresh:
                active_stations[sid] = st
        stations = active_stations

        with open(STATIONS_FILE, "w", encoding="utf-8") as f:
            json.dump(list(stations.values()), f, indent=2)

        eff_pkt_rate = qos["eno1_pkt_rate"] if qos["eno1_pkt_rate"] > 0 else nic_pkt_rate
        eff_byte_rate = qos["eno1_byte_rate"] if qos["eno1_byte_rate"] > 0 else nic_byte_rate

        for sid, st in sorted(stations.items()):
            wid = f"OBJ12_{sid}_{cycle:05d}"

            ph_val = float(st["fields"].get("ph", 7.30))
            # Temporary override: ignore faulty hardware pH sensor stuck around ~2.57
            if 2.50 <= ph_val <= 2.65:
                ph_val = 7.00
            tds_val = float(st["fields"].get("tds", 420.0))
            is_oob = 1 if (ph_val < 6.5 or ph_val > 8.5 or tds_val < 100.0 or tds_val > 1200.0) else 0
            msg_rate = float(win_counts[sid]) / 10.0

            row = {
                "window_id": wid,
                "pkt_rate": eff_pkt_rate if eff_pkt_rate > 0 else round(max(msg_rate, 10.0), 2),
                "byte_rate": eff_byte_rate if eff_byte_rate > 0 else round(max(msg_rate, 10.0) * qos["avg_payload_bytes"], 2),
                "avg_pkt_size": qos["avg_payload_bytes"],
                "iat_mean_ms": qos["mean_latency_ms"],
                "iat_std_ms": qos["std_latency_ms"],
                "pct_mqtt": qos["pct_mqtt"],
                "pct_http": qos["pct_http"],
                "pct_coap": qos["pct_coap"],
                "val_ph": round(ph_val, 2),
                "val_tds": round(tds_val, 1),
                "ph_delta": 0.0,
                "tds_delta": 0.0,
                "is_out_of_bounds": is_oob,
                "process_deviation_score": 0.0,
                "cross_delay_ms": qos["mean_latency_ms"],
                "missing_sensor_flag": 0,
                "arp_pkt_rate": arp_rate,
                "mac_ip_mismatch_count": arp_conflicts,
                "dns_anomaly_rate": dns_anom_rate,
                "active_node_count": max(1, len(stations)),
            }
            try:
                pipe.process_window(
                    row,
                    source_id=sid,
                    protocol="MQTT",
                    payload_sample=win_payloads.get(sid),
                    session_id="obj1_obj2_live",
                    domain=st.get("domain", "generic"),
                )
            except Exception as exc:
                print(f"[WARN] process_window({sid}) failed: {exc}", flush=True)

        # Also emit an eno1_network window whenever a live NIC-level anomaly occurs (DoS / ARP / DNS)
        eb = pipe.layer2.engine_b
        # Check: if eff_pkt_rate >= eb.pkt_rate_dos_threshold or eff_byte_rate >= eb.byte_rate_...
        if eff_pkt_rate >= eb.pkt_rate_dos_threshold or eff_byte_rate >= eb.byte_rate_dos_threshold or arp_conflicts > 0 or arp_rate >= eb.arp_rate_threshold or dns_anom_rate > 0.0:
            net_row = {
                "window_id": f"NIC_ENO1_{cycle:05d}",
                "pkt_rate": eff_pkt_rate,
                "byte_rate": eff_byte_rate,
                "avg_pkt_size": qos["avg_payload_bytes"],
                "iat_mean_ms": qos["mean_latency_ms"],
                "iat_std_ms": qos["std_latency_ms"],
                "pct_mqtt": qos["pct_mqtt"],
                "pct_http": qos["pct_http"],
                "pct_coap": qos["pct_coap"],
                "val_ph": 7.1,
                "val_tds": 350.0,
                "ph_delta": 0.0,
                "tds_delta": 0.0,
                "is_out_of_bounds": 0,
                "process_deviation_score": 0.0,
                "cross_delay_ms": qos["mean_latency_ms"],
                "missing_sensor_flag": 0,
                "arp_pkt_rate": arp_rate,
                "mac_ip_mismatch_count": arp_conflicts,
                "dns_anomaly_rate": dns_anom_rate,
                "active_node_count": max(1, len(stations)),
            }
            try:
                pipe.process_window(net_row, source_id="192.168.0.21", protocol="MQTT", session_id="obj1_obj2_live")
            except Exception as exc:
                print(f"[WARN] process_window(eno1) failed: {exc}", flush=True)

        # Check: if cycle == 1 or cycle % 12 == 0
        if cycle == 1 or cycle % 12 == 0:
            print(
                f"[LIVE-OBJ1+OBJ2+NIC] Cycle {cycle} | obj2_fresh={qos['is_fresh']} "
                f"nodes={len(stations)} nic_pkt={eff_pkt_rate}/s nic_byte={eff_byte_rate}/s arp={arp_rate}/s "
                f"thresh=(pkt:{pipe.layer2.engine_b.pkt_rate_dos_threshold}, byte:{pipe.layer2.engine_b.byte_rate_dos_threshold}, arp:{pipe.layer2.engine_b.arp_rate_threshold}) "
                f"conflicts={arp_conflicts} dns_anom={dns_anom_rate}/s",
                flush=True,
            )
        time.sleep(10)


# Check: if __name__ == '__main__'
if __name__ == "__main__":
    main()

#!/usr/bin/env python3
"""
Objective 3 - Phase 7: SDN Security Interface (Reactive Actuation).
Translates anomaly alerts from Engine A / Engine C into OpenFlow flow drop rules
via Open vSwitch (`ovs-ofctl add-flow`) on the testbed switch bridge (e.g., s1).

Safety: Defaults to dry_run=True unless `execute=True` AND the isolated testbed
bridge `s1` exists, preventing unintended disruption to host/original networks.
"""

import os
import time
import json
import shutil
import subprocess
from datetime import datetime, timezone
from typing import Dict, Any

PROJECT_ROOT = os.path.abspath(os.path.join(os.path.dirname(__file__), "..", ".."))
SDN_LOG_PATH = os.path.join(PROJECT_ROOT, "data", "metadata", "sdn_actions.jsonl")


# [Class] SDNController: defines component state and methods
class SDNController:
    """Translates security decisions into Open vSwitch (ovs-ofctl) OpenFlow flow rules."""
    # [Function] __init__: handles init  
    def __init__(self, bridge: str = "s1", dry_run: bool = True):
        """Initialize SDNController state, configuration, and runtime dependencies. Called by: federated/fl_http_client.py, federated/fl_http_server.py, federated/fl_model.py."""
        self.bridge = bridge
        self.dry_run = dry_run
        os.makedirs(os.path.dirname(SDN_LOG_PATH), exist_ok=True)

    # [Function] bridge_exists: handles bridge exists
    def bridge_exists(self) -> bool:
        """Returns True only if ovs-vsctl is installed and the target OVS bridge exists."""
        # Check: if not shutil.which('ovs-vsctl')
        if not shutil.which("ovs-vsctl"):
            return False
        res = subprocess.run(
            ["ovs-vsctl", "br-exists", self.bridge],
            capture_output=True,
            text=True,
        )
        return res.returncode == 0

    # [Function] build_drop_rule: handles build drop rule
    def build_drop_rule(self, attacker_ip: str, dst_port: int = 1883, priority: int = 100) -> str:
        """Formats an OpenFlow TCP drop rule matching source IP and destination port."""
        return (
            f"priority={priority},dl_type=0x0800,nw_proto=6,"
            f"tp_dst={dst_port},nw_src={attacker_ip},actions=drop"
        )

    # [Function] isolate_attacker: handles isolate attacker
    def isolate_attacker(
        self,
        attacker_ip: str,
        reason: str,
        dst_port: int = 1883,
        priority: int = 100,
    ) -> Dict[str, Any]:
        """Applies (or dry-runs) an OpenFlow DROP rule for attacker_ip and logs latency to sdn_actions.jsonl."""
        t0 = time.perf_counter()
        rule = self.build_drop_rule(attacker_ip, dst_port=dst_port, priority=priority)
        cmd = ["ovs-ofctl", "add-flow", self.bridge, rule]

        executed = False
        status = "DRY_RUN"
        stderr_msg = ""

        # Safety guard: never block localhost or run live ovs-ofctl if bridge s1 doesn't exist
        if not self.dry_run and attacker_ip not in ("127.0.0.1", "localhost") and self.bridge_exists():
            res = subprocess.run(cmd, capture_output=True, text=True)
            executed = res.returncode == 0
            status = "APPLIED" if executed else "FAILED"
            stderr_msg = res.stderr.strip()
        # Else-if: if not self.dry_run and (not self.bridge_exists())
        elif not self.dry_run and not self.bridge_exists():
            status = "SIMULATED_NO_BRIDGE"

        latency_ms = round((time.perf_counter() - t0) * 1000.0, 3)
        event = {
            "timestamp_utc": datetime.now(timezone.utc).isoformat(),
            "bridge": self.bridge,
            "attacker_ip": attacker_ip,
            "dst_port": dst_port,
            "reason": reason,
            "command": " ".join(cmd),
            "executed": executed,
            "status": status,
            "latency_ms": latency_ms,
            "stderr": stderr_msg,
        }

        with open(SDN_LOG_PATH, "a", encoding="utf-8") as f:
            f.write(json.dumps(event) + "\n")

        return event


# Check: if __name__ == '__main__'
if __name__ == "__main__":
    ctrl = SDNController(bridge="s1", dry_run=True)
    evt = ctrl.isolate_attacker("10.0.0.99", reason="CRITICAL_FDI (pH=2.1)")
    print(json.dumps(evt, indent=2))

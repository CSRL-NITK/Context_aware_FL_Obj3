"""
Layer 5: Omada Hardware PEP Adapter (Safe Dry-Run by Default).
Builds Omada Controller v2 enforcement payloads for Switch 192.168.0.11 / Gateway 192.168.0.10
via 192.168.0.25:8043. Strictly defaults to dry_run=True so live CSRL lab devices are never blocked.
"""

import json
import ssl
import urllib.request
from typing import Dict, Any
from src.config import CONFIG

OMADA_BASE = CONFIG.omada_url
OMADAC_ID = CONFIG.omadac_id
SITE_ID = CONFIG.omada_site_id


# [Class] OmadaPEPAdapter: defines component state and methods
class OmadaPEPAdapter:
    """Builds Omada Controller v2 REST API payloads for client block or rate-limit enforcement."""
    # [Function] __init__: handles init  
    def __init__(self, base_url: str = OMADA_BASE, omadac_id: str = OMADAC_ID, site_id: str = SITE_ID, dry_run: bool = True):
        """Initialize OmadaPEPAdapter state, configuration, and runtime dependencies. Called by: federated/fl_http_client.py, federated/fl_http_server.py, federated/fl_model.py."""
        self.base_url = base_url
        self.omadac_id = omadac_id
        self.site_id = site_id
        self.dry_run = dry_run

    # [Function] check_controller_reachable: handles check controller reachable
    def check_controller_reachable(self) -> Dict[str, Any]:
        """Pings Omada /api/info with self-signed TLS tolerance to verify controller reachability."""
        ctx = ssl._create_unverified_context()
        try:
            with urllib.request.urlopen(f"{self.base_url}/api/info", context=ctx, timeout=4) as resp:
                data = json.loads(resp.read().decode())
                res = data.get("result", {})
                return {
                    "reachable": True,
                    "controllerVer": res.get("controllerVer"),
                    "omadacId": res.get("omadacId"),
                }
        except Exception as e:
            return {"reachable": False, "error": str(e)}

    # [Function] enforce: handles enforce
    def enforce(self, action: str, target_ip: str, target_mac: str = "00-00-00-00-00-00", reason: str = "") -> Dict[str, Any]:
        """Constructs the Omada API v2 block/rate-limit request (kept dry-run unless explicitly unlocked)."""
        # Check: if action in ('BLOCK', 'ISOLATE')
        if action in ("BLOCK", "ISOLATE"):
            endpoint = f"/{self.omadac_id}/api/v2/sites/{self.site_id}/cmd/clients/block"
            payload = {"mac": target_mac, "block": True}
        # Else-if: if action == 'THROTTLE'
        elif action == "THROTTLE":
            endpoint = f"/{self.omadac_id}/api/v2/sites/{self.site_id}/setting/clients/{target_mac}/ratelimit"
            payload = {"mac": target_mac, "upLimit": 128, "downLimit": 128, "enable": True}
        else:
            return {"action": action, "status": "NO_OP", "executed": False}

        # Always dry-run unless explicitly unlocked for an isolated test VLAN
        return {
            "backend": "omada_api_v2",
            "target_ip": target_ip,
            "target_mac": target_mac,
            "action": action,
            "reason": reason,
            "endpoint": f"{self.base_url}{endpoint}",
            "payload": payload,
            "executed": False,
            "status": "DRY_RUN_SAFE" if self.dry_run else "GUARDED_DRY_RUN",
        }

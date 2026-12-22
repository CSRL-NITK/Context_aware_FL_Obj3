"""
Layer 4: External OPA Client & Dynamic Adaptive Playbook Resolver.
  - OPAClient queries an external Open Policy Agent (OPA) REST endpoint when configured.
  - PlaybookResolver dynamically loads and hot-reloads external JSON playbooks from PLAYBOOK_DIR
    (and optional PLAYBOOK_URL), matching any IoT environment by verdict, domain, protocol, and risk.
"""

import os
import json
import urllib.request
from typing import Dict, Any, List, Optional


# [Class] OPAClient: defines component state and methods
class OPAClient:
    """Queries an external OPA REST API (/v1/data/obj3/policy/decision) with safe fallback."""

    # [Function] __init__: handles init  
    def __init__(self, opa_url: str = "", timeout_sec: float = 1.5):
        """Initialize OPAClient state, configuration, and runtime dependencies. Called by: federated/fl_http_client.py, federated/fl_http_server.py, federated/fl_model.py."""
        self.opa_url = (opa_url or "").strip()
        self.timeout_sec = timeout_sec

    # [Function] evaluate: handles evaluate
    def evaluate(self, input_doc: Dict[str, Any]) -> Optional[Dict[str, Any]]:
        """Execute OPAClient.evaluate (input_doc) — handles evaluate. Called by: controller/decision_engine.py, federated/benchmark_fedtaps.py, federated/evaluate_fedtaps_extended.py."""
        # Check: if not self.opa_url
        if not self.opa_url:
            return None
        try:
            body = json.dumps({"input": input_doc}).encode("utf-8")
            req = urllib.request.Request(
                self.opa_url,
                data=body,
                headers={"Content-Type": "application/json"},
                method="POST",
            )
            with urllib.request.urlopen(req, timeout=self.timeout_sec) as resp:
                data = json.loads(resp.read().decode("utf-8"))
            res = data.get("result")
            # Check: if isinstance(res, dict) and 'decision_action' in res
            if isinstance(res, dict) and "decision_action" in res:
                return res
        except Exception:
            pass
        return None


# [Class] PlaybookResolver: defines component state and methods
class PlaybookResolver:
    """Searches external playbook files (hot-reloaded on change) for the best-matching response."""

    # [Function] __init__: handles init  
    def __init__(self, playbook_dir: str = "", playbook_url: str = ""):
        """Initialize PlaybookResolver state, configuration, and runtime dependencies. Called by: federated/fl_http_client.py, federated/fl_http_server.py, federated/fl_model.py."""
        self.playbook_dir = playbook_dir
        self.playbook_url = (playbook_url or "").strip()
        self._mtimes: Dict[str, float] = {}
        self._playbooks: List[Dict[str, Any]] = []
        self._load_all()

    # [Function] _load_all: handles load all
    def _load_all(self) -> None:
        """Execute PlaybookResolver._load_all — handles load all. Internal helper / entry point."""
        loaded: List[Dict[str, Any]] = []
        new_mtimes: Dict[str, float] = {}

        # Check: if self.playbook_dir and os.path.isdir(self.playbook_dir)
        if self.playbook_dir and os.path.isdir(self.playbook_dir):
            for fn in sorted(os.listdir(self.playbook_dir)):
                # Check: if not fn.endswith('.json')
                if not fn.endswith(".json"):
                    continue
                fp = os.path.join(self.playbook_dir, fn)
                try:
                    new_mtimes[fp] = os.path.getmtime(fp)
                    data = json.loads(open(fp, "r", encoding="utf-8").read())
                    pbs = data.get("playbooks", data if isinstance(data, list) else [])
                    loaded.extend(pbs)
                except Exception:
                    pass

        # Check: if self.playbook_url
        if self.playbook_url:
            try:
                with urllib.request.urlopen(self.playbook_url, timeout=2.0) as resp:
                    data = json.loads(resp.read().decode("utf-8"))
                pbs = data.get("playbooks", data if isinstance(data, list) else [])
                loaded.extend(pbs)
            except Exception:
                pass

        self._mtimes = new_mtimes
        self._playbooks = loaded

    # [Function] _maybe_reload: handles maybe reload
    def _maybe_reload(self) -> None:
        """Execute PlaybookResolver._maybe_reload — handles maybe reload. Internal helper / entry point."""
        # Check: if not self.playbook_dir or not os.path.isdir(self.playbook_dir)
        if not self.playbook_dir or not os.path.isdir(self.playbook_dir):
            return
        cur_files = sorted(
            os.path.join(self.playbook_dir, fn)
            for fn in os.listdir(self.playbook_dir)
            if fn.endswith(".json")
        )
        # Check: if set(cur_files) != set(self._mtimes.keys())
        if set(cur_files) != set(self._mtimes.keys()):
            self._load_all()
            return
        for fp in cur_files:
            try:
                # Check: if os.path.getmtime(fp) > self._mtimes.get(fp, 0.0)
                if os.path.getmtime(fp) > self._mtimes.get(fp, 0.0):
                    self._load_all()
                    return
            except Exception:
                pass

    # [Function] resolve: handles resolve
    def resolve(
        self,
        verdict: str,
        risk: float,
        domain: str = "generic",
        protocol: str = "MQTT",
    ) -> Optional[Dict[str, Any]]:
        """Ranks matching external playbooks by specificity (exact verdict/domain/protocol > wildcard)."""
        self._maybe_reload()
        v_up = (verdict or "NORMAL").upper()
        d_lo = (domain or "generic").lower()
        p_up = (protocol or "*").upper()

        best = None
        best_score = -1

        for pb in self._playbooks:
            m = pb.get("match", {})
            verdicts = [x.upper() for x in m.get("verdicts", ["*"])]
            domains = [x.lower() for x in m.get("domains", ["*"])]
            protocols = [x.upper() for x in m.get("protocols", ["*"])]
            min_risk = float(m.get("min_risk", 0.0))

            # Check: if risk < min_risk
            if risk < min_risk:
                continue
            # Check: if v_up not in verdicts and '*' not in verdicts
            if v_up not in verdicts and "*" not in verdicts:
                continue
            # Check: if d_lo not in domains and '*' not in domains
            if d_lo not in domains and "*" not in domains:
                continue
            # Check: if p_up not in protocols and '*' not in protocols
            if p_up not in protocols and "*" not in protocols:
                continue

            # Specificity score: exact matches outrank wildcards '*'
            score = 0
            score += 10 if v_up in verdicts else 1
            score += 5 if d_lo in domains else 1
            score += 3 if p_up in protocols else 1
            # Check: if score > best_score
            if score > best_score:
                best_score = score
                best = pb

        # Check: if not best
        if not best:
            return None
        return {
            "playbook_id": best.get("id", "PB-CUSTOM"),
            "playbook_name": best.get("name", ""),
            "recommended_action": best.get("recommended_action"),
            "steps": best.get("steps", []),
        }

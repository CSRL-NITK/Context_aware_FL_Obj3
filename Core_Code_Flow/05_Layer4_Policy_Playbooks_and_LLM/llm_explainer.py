"""
Layer 6: LLM Security Incident Explainer.
Generates human-readable root-cause explanations and remediation guidance for any
security_events row using a local/external LLM (Ollama, OpenAI-compatible, or Gemini)
with a deterministic structured fallback when no LLM endpoint is reachable.
"""

import json
import urllib.request
from typing import Dict, Any, Optional
from src.config import CONFIG


# [Class] LLMExplainer: defines component state and methods
class LLMExplainer:
    """Translates multi-layer Objective 3 telemetry + verdicts into clear operator explanations."""

    # [Function] __init__: handles init  
    def __init__(
        self,
        provider: Optional[str] = None,
        api_url: Optional[str] = None,
        model: Optional[str] = None,
        api_key: Optional[str] = None,
        timeout_sec: float = 25.0,
    ):
        """Initialize LLMExplainer state, configuration, and runtime dependencies. Called by: federated/fl_http_client.py, federated/fl_http_server.py, federated/fl_model.py."""
        self.provider = (provider or CONFIG.llm_provider).lower()
        self.api_url = (api_url or CONFIG.llm_api_url).rstrip("/")
        self.model = model or CONFIG.llm_model
        self.api_key = api_key if api_key is not None else CONFIG.llm_api_key
        self.timeout_sec = timeout_sec

    # [Function] _build_evidence: handles build evidence
    def _build_evidence(self, event: Dict[str, Any]) -> Dict[str, Any]:
        """Execute LLMExplainer._build_evidence (event) — handles build evidence. Internal helper / entry point."""
        l1 = event.get("layer1") or {}
        l2 = event.get("layer2") or {}
        l34 = event.get("layer3_4") or {}
        ea = l2.get("engine_a") or {}
        eb = l2.get("engine_b") or {}
        ec = l2.get("engine_c") or {}
        mh = eb.get("multihash") or {}

        return {
            "window_id": event.get("window_id"),
            "source_id": event.get("source_id"),
            "vgw_id": event.get("vgw_id"),
            "fused_verdict": event.get("fused_verdict"),
            "fused_risk": event.get("fused_risk"),
            "trust_score": event.get("trust_score"),
            "autonomy_level": event.get("autonomy_level"),
            "decision_action": event.get("decision_action"),
            "recommended_action": event.get("recommended_action"),
            "playbook_id": l34.get("playbook_id", "NONE"),
            "playbook_steps": l34.get("playbook_steps", []),
            "policy_source": l34.get("policy_source", "LOCAL_FALLBACK"),
            "engine_a": {"state": ea.get("state"), "rules": ea.get("triggered_rules", []), "ph": l1.get("val_ph"), "tds": l1.get("val_tds")},
            "engine_b": {"state": eb.get("state"), "rules": eb.get("triggered_rules", []), "pkt_rate": l1.get("pkt_rate"), "byte_rate": l1.get("byte_rate"), "arp_rate": l1.get("arp_pkt_rate"), "mac_mismatch": l1.get("mac_ip_mismatch_count")},
            "multihash": {"matched": mh.get("matched_signature"), "similarity": mh.get("fused_similarity"), "is_match": mh.get("is_match")},
            "engine_c": {"label": ec.get("label"), "confidence": ec.get("confidence"), "iso_outlier": ec.get("iso_outlier"), "model": ec.get("model")},
        }

    # [Function] _template_explain: handles template explain
    def _template_explain(self, ev: Dict[str, Any]) -> str:
        """Execute LLMExplainer._template_explain (ev) — handles template explain. Internal helper / entry point."""
        verdict = ev["fused_verdict"]
        src = ev["source_id"]
        vgw = ev["vgw_id"]
        ea, eb, ec, mh = ev["engine_a"], ev["engine_b"], ev["engine_c"], ev["multihash"]

        reasons = []
        # Check: if ea.get('rules')
        if ea.get("rules"):
            reasons.append(f"Engine A (Physics) flagged {', '.join(ea['rules'])} (pH={ea.get('ph')}, TDS={ea.get('tds')})")
        # Check: if eb.get('rules')
        if eb.get("rules"):
            reasons.append(f"Engine B (Network) flagged {', '.join(eb['rules'])} (pkt/s={eb.get('pkt_rate')}, arp/s={eb.get('arp_rate')}, mac_mismatch={eb.get('mac_mismatch')})")
        # Check: if mh.get('is_match')
        if mh.get("is_match"):
            reasons.append(f"Multi-Hash matched payload signature {mh.get('matched_signature')} (sim={mh.get('similarity')})")
        # Check: if ec.get('label') not in (None, 'NORMAL')
        if ec.get("label") not in (None, "NORMAL"):
            reasons.append(f"Engine C ({ec.get('model')}) predicted {ec.get('label')} (conf={ec.get('confidence')}, zero_day_outlier={ec.get('iso_outlier')})")

        # Check: if not reasons
        if not reasons:
            reasons.append("All three Layer 2 agents (Engine A, B, and C) observed normal cyber-physical behavior.")

        steps = ", ".join(ev["playbook_steps"]) if ev.get("playbook_steps") else ev.get("recommended_action")
        return (
            f"Window {ev['window_id']} from {src} ({vgw}) was classified as {verdict} "
            f"(risk={ev['fused_risk']}, trust={ev['trust_score']}). "
            f"Evidence: {'; '.join(reasons)}. "
            f"Policy ({ev['policy_source']}, Playbook {ev['playbook_id']}) assigned {ev['autonomy_level']} {ev['decision_action']} -> {steps}."
        )

    # [Function] _call_llm: handles call llm
    def _call_llm(self, ev: Dict[str, Any]) -> Optional[str]:
        """Execute LLMExplainer._call_llm (ev) — handles call llm. Internal helper / entry point."""
        # Check: if self.provider in ('off', 'none', 'disabled', '') or not self.api_url
        if self.provider in ("off", "none", "disabled", "") or not self.api_url:
            return None
        prompt = (
            "You are a concise OT/IoT SOC analyst assistant. Explain this security event in 3-4 clear sentences "
            "using ONLY the provided JSON telemetry (root cause, which agents triggered, and recommended action):\n"
            + json.dumps(ev, indent=2)
        )
        try:
            # Check: if self.provider == 'ollama'
            if self.provider == "ollama":
                body = json.dumps({"model": self.model, "prompt": prompt, "stream": False, "options": {"num_predict": 140, "temperature": 0.2}}).encode("utf-8")
                req = urllib.request.Request(
                    f"{self.api_url}/api/generate",
                    data=body,
                    headers={"Content-Type": "application/json"},
                    method="POST",
                )
                with urllib.request.urlopen(req, timeout=self.timeout_sec) as resp:
                    res = json.loads(resp.read().decode("utf-8"))
                txt = (res.get("response") or "").strip()
                # Strip <think>...</think> if reasoning model is selected
                if "</think>" in txt:
                    txt = txt.split("</think>", 1)[-1].strip()
                return txt or None

            # Check: if self.provider == 'openai'
            if self.provider == "openai":
                headers = {"Content-Type": "application/json"}
                # Check: if self.api_key
                if self.api_key:
                    headers["Authorization"] = f"Bearer {self.api_key}"
                body = json.dumps({
                    "model": self.model,
                    "messages": [{"role": "user", "content": prompt}],
                    "temperature": 0.2,
                }).encode("utf-8")
                req = urllib.request.Request(f"{self.api_url}/v1/chat/completions", data=body, headers=headers, method="POST")
                with urllib.request.urlopen(req, timeout=self.timeout_sec) as resp:
                    res = json.loads(resp.read().decode("utf-8"))
                return res["choices"][0]["message"]["content"].strip()
        except Exception:
            pass
        return None

    # [Function] explain_event: handles explain event
    def explain_event(self, event: Dict[str, Any]) -> Dict[str, Any]:
        """Execute LLMExplainer.explain_event (event) — handles explain event. Called by: audit/dashboard_server.py."""
        ev = self._build_evidence(event)
        llm_text = self._call_llm(ev)
        # Check: if llm_text
        if llm_text:
            source = f"LLM_{self.provider.upper()} ({self.model})"
            explanation = llm_text
        else:
            source = "TEMPLATE_FALLBACK"
            explanation = self._template_explain(ev)

        return {
            "window_id": ev["window_id"],
            "source_id": ev["source_id"],
            "fused_verdict": ev["fused_verdict"],
            "explainer_source": source,
            "explanation": explanation,
            "evidence": ev,
        }

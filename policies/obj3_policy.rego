package obj3.policy

# Default safe decision
default decision = {
    "autonomy_level": "L0",
    "decision_action": "ALLOW",
    "policy_check": "PASSED_OPA_ALLOW",
    "recommended_action": "ALLOW_TRAFFIC"
}

# Hardware sensor faults -> Maintenance alert only (never drop traffic)
decision = {
    "autonomy_level": "L1",
    "decision_action": "MAINTENANCE_ALERT",
    "policy_check": "PASSED_OPA_FAULT_NO_DROP",
    "recommended_action": "MAINTENANCE_TICKET"
} if {
    input.fused_verdict == "MAINTENANCE_FAULT"
}

# High-risk multi-agent consensus or collapsed trust -> L2 approval-gated BLOCK
decision = {
    "autonomy_level": "L2",
    "decision_action": "BLOCK",
    "policy_check": "PASSED_OPA_L2_APPROVAL_GATE",
    "recommended_action": "SDN_DROP_BLOCK"
} if {
    input.fused_verdict != "MAINTENANCE_FAULT"
    input.trust_score < 0.30
}

decision = {
    "autonomy_level": "L2",
    "decision_action": "BLOCK",
    "policy_check": "PASSED_OPA_L2_APPROVAL_GATE",
    "recommended_action": "SDN_DROP_BLOCK"
} if {
    input.fused_verdict != "MAINTENANCE_FAULT"
    input.fused_risk >= 0.90
    input.agreeing_agents >= 2
}

# Moderate trust degradation -> L2 ISOLATE
decision = {
    "autonomy_level": "L2",
    "decision_action": "ISOLATE",
    "policy_check": "PASSED_OPA_L2_APPROVAL_GATE",
    "recommended_action": "SDN_QUARANTINE_ISOLATE"
} if {
    input.fused_verdict != "MAINTENANCE_FAULT"
    input.trust_score >= 0.30
    input.trust_score < 0.55
}

# Mild trust degradation -> L1 auto-executed THROTTLE
decision = {
    "autonomy_level": "L1",
    "decision_action": "THROTTLE",
    "policy_check": "PASSED_OPA_L1_AUTO_ENFORCE",
    "recommended_action": "SDN_RATE_LIMIT"
} if {
    input.fused_verdict != "MAINTENANCE_FAULT"
    input.trust_score >= 0.55
    input.trust_score < 0.80
}

# Low-confidence risk -> L0 observe/log
decision = {
    "autonomy_level": "L0",
    "decision_action": "LOG",
    "policy_check": "PASSED_OPA_OBSERVE",
    "recommended_action": "LOG_ONLY"
} if {
    input.fused_verdict != "MAINTENANCE_FAULT"
    input.trust_score >= 0.80
    input.fused_risk >= 0.30
}

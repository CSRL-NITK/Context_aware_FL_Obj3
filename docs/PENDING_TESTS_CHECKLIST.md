# Pending Tests Checklist — Objective 3 (`FedTAPS` & Multi-Agent Ablation)

Saved: 2026-12-21T15:30:07+05:30

## 1. `FedTAPS` Extended Evaluation Suite
- [ ] Multi-seed stability test (3–5 seeds, report mean ± std) across all 5 scenarios (`IID`, `Non-IID α=0.5`, `Severe Non-IID α=0.1`, `Label-Flip Poison`, `Sign-Flip Byzantine`).
- [ ] Mild hyperparameter tuning sweep (`mu_max`, `topk_ratio`, `trust_gamma`) to tighten moderate `Non-IID (α=0.5)` accuracy while keeping `3.98×` / `3×+` compression and zero-leakage Byzantine quarantine.
- [ ] Gateway scalability test (`K = 3, 10, 20, 50` clients) measuring per-round aggregation time, bytes/round, and accuracy.
- [ ] Gateway dropout / reboot recovery test (drop & restart 1 client mid-training at Round 7 of 15).
- [ ] Rare-attack retention vs. poisoning test (`vGW-3` rare legitimate attack with `T = 0.95` vs. poisoned `vGW-3` with `T = 0.15`).
- [ ] Update `E:\OBJ-3\docs\FedTAPS_IEEE_Technical_Report.pdf` with the new tables and charts.

## 2. Full Multi-Agent Architecture Ablation Study
- [ ] Baseline run with **all agents enabled** (Engine A Physical + Engine B Network + Engine C App/ML + Layer 3 Correlation/Fusion + Layer 4 Policy/LLM).
- [ ] Run leave-one-agent-out ablations (individually disabling **one agent at a time**):
  - [ ] Without **Physical Agent (Engine A)**
  - [ ] Without **Network Agent (Engine B)**
  - [ ] Without **Application & ML Agent (Engine C)**
  - [ ] Without **Layer 3 Correlation / Fusion**
  - [ ] Without **Layer 4 Policy / LLM Explainer**
- [ ] Record overall **Accuracy, Precision, Recall, Macro-F1, FPR, and MTTD** drop for each removed agent.
- [ ] Generate formal single-column B&W Times New Roman IEEE-style **Agent Ablation Report PDF**.

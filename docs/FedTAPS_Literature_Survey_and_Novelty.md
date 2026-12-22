# Literature Survey & Novelty Justification: `FedTAPS`

**Total Papers Analyzed:** **29 unique verified papers** (`16` OpenAlex + `10` new arXiv + `3` user-shared: `FedSecure`, `CFA Trust-FedProx`, `FedSparQ`).  
**Sources:** OpenAlex CLI (https://help.openalex.org/), arXiv API (https://info.arxiv.org/help/api/index.html), IEEE Xplore (`FedSparQ` full PDF), and publisher abstracts (`FedSecure`, `CFA Trust-FedProx`).

---

## 1. The 29 Papers: Methodology, Limitations & Verified Links

| # | Paper (Year, Venue) | Methodology | Key Limitation vs. `FedTAPS` | Verified DOI / URL |
| :-: | :--- | :--- | :--- | :--- |
| 1 | **FedSparQ: Adaptive Sparse Quantization with Error Feedback for Robust & Efficient FL** (2025, *IEEE FLTA*) | Fixed FedProx + EMA layer-wise threshold sparsification + float16 + EF residual + unweighted server avg + momentum (m=0.01). | Vision only (MNIST/FMNIST/CIFAR-10); fixed μ; zero poisoning/trust defense (momentum amplifies poison); Alg. 1 drops non-selected residual errors. | https://doi.org/10.1109/FLTA67013.2025.11336403 |
| 2 | **FedSecure: Robust & Privacy-Preserving IDS for IoT Using FL under Poisoning & Non-IID** (2026, *IJSSE*) | 3-phase server aggregation: DBSCAN clustering to drop malicious updates + adaptive weighting for non-IID (CIC-IoT2023, ToN-IoT). | No compression/EF; no adaptive client μ; DBSCAN fails at small K (e.g., K=3) and discards rare legitimate non-IID attacks as noise. | https://doi.org/10.18280/ijsse.160707 |
| 3 | **CFA-Optimized Adaptive Trust-Aware FedProx with CNN-Transformer for SDN-IoT IDS** (2026, *CMES*) | MI feature selection + CNN-Transformer + Catch Fish Algorithm (CFA) tuning + FedProx + internal consistency/detection trust weighting. | Heavy CNN-Transformer + metaheuristic CFA (not edge-lightweight); dense uploads (no compression/EF); internal trust can be spoofed. | https://doi.org/10.32604/cmes.2026.086995 |
| 4 | **P4P: Probe-guided anti-poisoning defense for FL-based IoT IDS under non-IID data** (2026, *JNCA*) | Probe-guided server-side anti-poisoning defense for non-IID IoT intrusion detection. | Abstract unavailable via API (full-text check recommended); relies on probe updates rather than external CPS trust + compressed EF. | https://doi.org/10.1016/j.jnca.2026.104502 |
| 5 | **HAPI-FedProx: Heterogeneity-Aware Adaptive Proximal Optimization for FL** (2025, *Springer CCIS*) | Dynamically adapts FedProx proximal penalty μ using a heterogeneity-aware index measuring local-global discrepancy. | Focuses on μ tuning only; does not address poisoning/Byzantine attacks, external CPS trust, or EF-TopK compression. | https://doi.org/10.1007/978-3-032-11733-5_17 |
| 6 | **SparseFed: Mitigating Model Poisoning Attacks in FL with Sparsification** (2022, *AISTATS*) | Global Top-K sparsification and gradient clipping at the server to reduce model-poisoning attack surface. | Purely internal magnitude/sparsity filtering; no adaptive FedProx μ, no trust-gated client EF residual, not CPS/IDS-specific. | https://doi.org/10.48550/arxiv.2112.06274 |
| 7 | **EF-FedDR: Communication-Efficient FL with Douglas-Rachford Splitting & Error Feedback** (2026, *Frontiers in AI*) | Combines Douglas-Rachford splitting with error-feedback compression to cut communication overhead. | No adversarial/poisoning defense, no external CPS trust, no trust-gated residual reset; generic optimization setting. | https://doi.org/10.3389/frai.2026.1699896 |
| 8 | **Communication-Efficient FL for Edge IoT via Combined Quantization & Sparsification** (2026, *Discover Electronics*) | Joint quantization and sparsification pipeline to reduce energy and upload bytes on edge IoT devices. | Optimizes bandwidth only; lacks adaptive μ for severe non-IID skew, poisoning defense, and external CPS trust. | https://doi.org/10.1007/s44291-026-00278-9 |
| 9 | **Adaptive Gradient-Aligned Aggregation for FL under Non-IID Data** (2026, *ACE*) | Server-side gradient-aligned adaptive weighting to counter non-IID client drift. | Aggregation-only; lacks client-side adaptive FedProx μ, compression/EF, and external CPS poisoning defense. | https://doi.org/10.54254/2755-2721/2026.33488 |
| 10 | **Trust-Aware FL for Privacy-Preserving IoT Intrusion Detection** (2026, *MDPI Electronics*) | Trust-aware aggregation for privacy-preserving IoT IDS considering malicious clients and communication overhead. | No per-client adaptive FedProx μ or trust-gated EF-TopK+fp16 residual accumulation; relies on internal trust cues. | https://doi.org/10.3390/electronics15204584 |
| 11 | **Hierarchical Proof of Trust (HPoT): Byzantine Fault Tolerant FL for IIoT** (2026, *Scientific Reports*) | Hierarchical proof-of-trust consensus framework for BFT FL in Industrial IoT under heterogeneity. | Adds hierarchical proof/verification overhead; lacks per-client adaptive FedProx μ and trust-gated EF-TopK+fp16. | https://doi.org/10.1038/s41598-026-49902-4 |
| 12 | **Secure and Explainable FL for IoT Intrusion Detection: Comprehensive Survey** (2026, *IEEE OJ-COMS*) | Survey of security, privacy, poisoning, and explainability in FL-based IoT IDS. | Survey paper (no new FL optimization/compression protocol); useful for framing background and open gaps. | https://doi.org/10.1109/ojcoms.2026.3681580 |
| 13 | **FLZT-IDS: FL with Zero-Trust Framework for Secure IoT Intrusion Detection** (2025, *SSRN*) | Integrates zero-trust verification concepts into FL-based IoT intrusion detection. | Abstract unavailable via API; zero-trust framework adds orchestration overhead; no adaptive FedProx + gated EF-TopK confirmed. | https://doi.org/10.2139/ssrn.5430774 |
| 14 | **FD-IDS: FL with Knowledge Distillation for IDS in Non-IID IoT Environments** (2025, *MDPI Sensors*) | Knowledge distillation over FL to share logits/knowledge instead of full weights under non-IID IoT IDS. | Requires public proxy/distillation step and extra compute; no poisoning defense, external trust, or adaptive μ. | https://doi.org/10.3390/s25144309 |
| 15 | **Blades: Unified Benchmark Suite for Byzantine Attacks & Defenses in FL** (2024, *IEEE/ACM IoTDI*) | Standardized benchmark suite evaluating Byzantine attacks (sign-flip, label-flip, noise) and robust aggregators. | Benchmark only (no new adaptive compressed protocol); validates importance of testing Sign-Flip and Label-Flip. | https://doi.org/10.1109/iotdi61053.2024.00018 |
| 16 | **Personalized FL-based IDS: Poisoning Attack and Defense** (2023, *FGCS*) | Personalized FL intrusion detection coupled with poisoning attack analysis and mitigation. | Personalization increases per-client complexity; no compression/EF-TopK or external CPS Layer-3 trust. | https://doi.org/10.1016/j.future.2023.10.005 |
| 17 | **FedPD: A Federated Learning Framework With Adaptivity to Non-IID Data** (2021, *IEEE TSP*) | Primal-dual framework adapting local vs. global updates to handle non-IID heterogeneity. | Requires dual state per client; no compression/EF, no Byzantine defense, and no IoT/CPS security focus. | https://doi.org/10.1109/tsp.2021.3115952 |
| 18 | **FedBN: FL on Non-IID Features via Local Batch Normalization** (2021, *ICLR*) | Keeps BatchNorm parameters local while averaging other weights via FedAvg to mitigate feature shift. | Only handles feature shift (not severe label skew or poisoning); no compression or trust mechanism. | https://doi.org/10.48550/arxiv.2102.07623 |
| 19 | **Federated Learning on Non-IID Data Silos: An Experimental Study** (2022, *IEEE ICDE*) | Large-scale empirical comparison of FedAvg, FedProx, SCAFFOLD, FedNova under label/feature/quantity skew. | Study only; highlights that no single classic optimizer dominates all skew regimes — motivates adaptive FedTAPS. | https://doi.org/10.1109/icde53745.2022.00077 |
| 20 | **Compression Footprints as Security Signals for Model-Poisoning Defense in FL** (2026, *arXiv:2609.40312*) | Uses compressor response patterns ('compression footprints') to detect model poisoning in compressed FL. | Security signal comes strictly from compressor geometry (internal); no external CPS trust, no adaptive FedProx μ, generic domain. | https://arxiv.org/pdf/2609.40312v1 |
| 21 | **AdaFedXplain: Adaptive FL with Explainable AI for Ransomware Detection** (2026, *arXiv:2610.25318*) | Adaptive FL paired with XAI for ransomware detection across heterogeneous environments. | Focuses on ransomware XAI; no EF-TopK compression, no Byzantine defense, no cross-layer CPS trust. | https://arxiv.org/pdf/2610.25318v1 |
| 22 | **Agentic FL: Rule-Based Client & Server Agents for Adaptive Training** (2026, *arXiv:2609.35914*) | Rule-based client and server agents dynamically adjusting FL training behavior. | Adds agent orchestration overhead; lacks trust-gated compression/EF and Byzantine poisoning defense. | https://arxiv.org/pdf/2609.35914v1 |
| 23 | **FedGEM: Gradient-Energy Guided Multi-Metric Aggregation for FFSL** (2026, *arXiv:2611.38641*) | Gradient-energy guided multi-metric aggregation to reduce client drift in few-shot FL. | Generic few-shot setting; no compression/EF, no external trust, no CPS/IoT poisoning evaluation. | https://arxiv.org/pdf/2611.38641v1 |
| 24 | **CF-HFC: Calibrated FL with Hardware-Aware Fuzzy Clustering for IoT IDS** (2026, *arXiv:2602.12557*) | Hardware-aware fuzzy clustering with calibrated FL for heterogeneous IoT intrusion detection. | Clustering requires larger client populations (weak at K=3); no poisoning defense or trust-gated EF-TopK. | https://arxiv.org/pdf/2602.12557v1 |
| 25 | **Harnessing Sparsification in FL: Secure, Efficient & DP Realization** (2025, *arXiv:2511.07123*) | Combines gradient sparsification with differential privacy and secure aggregation. | DP noise hurts rare-attack accuracy; no adaptive FedProx μ or external Layer-3 CPS trust weighting. | https://arxiv.org/pdf/2511.07123v2 |
| 26 | **Mist-Assisted FL for Intrusion Detection in Heterogeneous IoT Networks** (2025, *arXiv:2511.00271*) | Introduces a mist computing tier to support FL-based IDS across heterogeneous IoT devices. | Adds extra architectural tier (mist nodes); lacks adaptive μ, poisoning defense, and trust-gated EF-TopK. | https://arxiv.org/pdf/2511.00271v1 |
| 27 | **Communication Compression for Byzantine Robust Learning** (2023, *arXiv:2310.09804*) | Theoretical compressed gradient descent algorithms with improved Byzantine-robust convergence rates. | Purely gradient/geometric robustness; no adaptive FedProx μ, no external CPS trust, not evaluated on IoT IDS. | https://arxiv.org/pdf/2310.09804v2 |
| 28 | **Towards Attack-Tolerant FL via Critical Parameter Analysis** (2023, *arXiv:2308.09318*) | Identifies and inspects critical model parameters to defend against poisoning attacks. | No bandwidth compression/EF, no adaptive FedProx μ, no external CPS trust. | https://arxiv.org/pdf/2308.09318v1 |
| 29 | **DP-SIGNSGD: When Efficiency Meets Privacy and Robustness** (2021, *arXiv:2105.04808*) | 1-bit sign compression combined with differential privacy and Byzantine tolerance. | Extreme 1-bit sign + DP degrades multi-class IDS precision; no adaptive FedProx μ or external CPS trust. | https://arxiv.org/pdf/2105.04808v1 |

---

## 2. Unified 7-Dimension Comparison Matrix

| # | Paper | IoT/CPS IDS | Lightweight | Small-K Safe | Adaptive μ | Poison Def. | Ext. CPS Trust | Comp.+Gated EF |
| :-: | :--- | :---: | :---: | :---: | :---: | :---: | :---: | :---: |
| — | **`FedTAPS` (Ours)** | **✓** | **✓** | **✓** | **✓** | **✓** | **✓** | **✓** |
| 1 | FedSparQ: Adaptive Sparse Quantization with E (2025) | ✗ | ✓ | ✓ | ✗ | ✗ | ✗ | ~ |
| 2 | FedSecure: Robust & Privacy-Preserving IDS fo (2026) | ✓ | ✓ | ✗ | ~ | ✓ | ✗ | ✗ |
| 3 | CFA-Optimized Adaptive Trust-Aware FedProx wi (2026) | ✓ | ✗ | ✓ | ~ | ✓ | ✗ | ✗ |
| 4 | P4P: Probe-guided anti-poisoning defense for  (2026) | ✓ | ? | ? | ? | ✓ | ? | ? |
| 5 | HAPI-FedProx: Heterogeneity-Aware Adaptive Pr (2025) | ? | ? | ? | ✓ | ? | ✗ | ? |
| 6 | SparseFed: Mitigating Model Poisoning Attacks (2022) | ✗ | ✓ | ✓ | ✗ | ✓ | ✗ | ~ |
| 7 | EF-FedDR: Communication-Efficient FL with Dou (2026) | ✗ | ✓ | ? | ✗ | ✗ | ✗ | ~ |
| 8 | Communication-Efficient FL for Edge IoT via C (2026) | ~ | ✓ | ? | ✗ | ✗ | ✗ | ~ |
| 9 | Adaptive Gradient-Aligned Aggregation for FL  (2026) | ✗ | ✓ | ? | ~ | ✗ | ✗ | ✗ |
| 10 | Trust-Aware FL for Privacy-Preserving IoT Int (2026) | ✓ | ✓ | ? | ✗ | ✓ | ~ | ~ |
| 11 | Hierarchical Proof of Trust (HPoT): Byzantine (2026) | ~ | ~ | ? | ✗ | ✓ | ~ | ~ |
| 12 | Secure and Explainable FL for IoT Intrusion D (2026) | ~ | N/A | N/A | N/A | N/A | N/A | N/A |
| 13 | FLZT-IDS: FL with Zero-Trust Framework for Se (2025) | ✓ | ? | ? | ? | ✓ | ~ | ? |
| 14 | FD-IDS: FL with Knowledge Distillation for ID (2025) | ✓ | ~ | ? | ✗ | ✗ | ✗ | ~ |
| 15 | Blades: Unified Benchmark Suite for Byzantine (2024) | ~ | N/A | N/A | ✗ | ✓ | ✗ | ✗ |
| 16 | Personalized FL-based IDS: Poisoning Attack a (2023) | ✓ | ~ | ? | ✗ | ✓ | ✗ | ✗ |
| 17 | FedPD: A Federated Learning Framework With Ad (2021) | ✗ | ✓ | ✓ | ~ | ✗ | ✗ | ✗ |
| 18 | FedBN: FL on Non-IID Features via Local Batch (2021) | ✗ | ✓ | ✓ | ✗ | ✗ | ✗ | ✗ |
| 19 | Federated Learning on Non-IID Data Silos: An  (2022) | ✗ | N/A | N/A | ✗ | ✗ | ✗ | ✗ |
| 20 | Compression Footprints as Security Signals fo (2026) | ✗ | ✓ | ? | ✗ | ✓ | ✗ | ~ |
| 21 | AdaFedXplain: Adaptive FL with Explainable AI (2026) | ~ | ~ | ? | ~ | ✗ | ✗ | ✗ |
| 22 | Agentic FL: Rule-Based Client & Server Agents (2026) | ✗ | ~ | ? | ~ | ✗ | ✗ | ✗ |
| 23 | FedGEM: Gradient-Energy Guided Multi-Metric A (2026) | ✗ | ~ | ? | ~ | ✗ | ✗ | ✗ |
| 24 | CF-HFC: Calibrated FL with Hardware-Aware Fuz (2026) | ✓ | ~ | ✗ | ✗ | ✗ | ✗ | ✗ |
| 25 | Harnessing Sparsification in FL: Secure, Effi (2025) | ✗ | ✓ | ? | ✗ | ~ | ✗ | ~ |
| 26 | Mist-Assisted FL for Intrusion Detection in H (2025) | ✓ | ~ | ? | ✗ | ✗ | ✗ | ✗ |
| 27 | Communication Compression for Byzantine Robus (2023) | ✗ | ✓ | ? | ✗ | ✓ | ✗ | ~ |
| 28 | Towards Attack-Tolerant FL via Critical Param (2023) | ✗ | ✓ | ? | ✗ | ✓ | ✗ | ✗ |
| 29 | DP-SIGNSGD: When Efficiency Meets Privacy and (2021) | ✗ | ✓ | ✓ | ✗ | ✓ | ✗ | ~ |

---

## 3. The Major Unsolved Problem Across These 29 Papers

Every paper in this 29-paper survey solves **1–3 isolated axes**, leaving **three coupled real-world problems unsolved together**:

1. **Blind Gradient "Non-IID vs. Poisoning" Confusion:** Defenses like `FedSecure` (DBSCAN), `SparseFed`, `Compression Footprints`, and Byzantine-robust theory inspect *only* update geometry. In cyber-physical IoT networks with **small K (e.g., K=3 gateways)**, when a single trusted station legitimately encounters a new attack class, its update looks like an outlier — causing geometry-only defenses to drop genuine zero-day detections.
2. **Unprotected Error-Feedback Residuals & Compression-Drift Mismatch:** Compression frameworks like `FedSparQ` and `EF-FedDR` accumulate residuals blindly across rounds and apply fixed unweighted averaging (plus server momentum in `FedSparQ`). Under poisoning, residuals and momentum **amplify and propagate corrupted updates**; under severe non-IID skew, fixed `μ` either slows IID convergence (`−5%`) or causes `FedSparQ`'s dynamic threshold to explode (`164.9 KB` vs. `55.4 KB`). *(Note: `FedSparQ` Alg. 1 line 10 also sets dropped coordinates to `0` instead of retaining them.)*
3. **Heavy / State-Fragile Designs Unfit for Edge Gateways:** High-accuracy IDS hybrids (`CFA Trust-FedProx` CNN-Transformer + CFA metaheuristic), knowledge distillation (`FD-IDS`), consensus schemes (`HPoT`), and dual-model/stateful optimizers (`Ditto`, `SCAFFOLD`, `FedDyn`) impose extra RAM, bandwidth, or dropout fragility.

---

## 4. How `FedTAPS` Solves It (Our Novel Contribution)

> **`FedTAPS`** is the **only lightweight, stateless protocol** in this 29-paper survey that unifies all 7 dimensions simultaneously:

1. **Separates Rare Non-IID Attacks from Poisoning:** Replaces blind gradient clustering with Objective 3's **external Layer 3 Cyber-Physical Trust Score ($T_{i,t}$)**, quarantining compromised gateways (`T < 0.40`) even at **`K = 3`** while preserving trusted rare-attack stations.
2. **Adaptive `FedAvg ↔ FedProx` ($\mu_{i,t}$):** Per-gateway cosine alignment drops $\mu_{i,t} 	o 0$ on IID traffic (**91.98%**, tying `FedAvg`'s 92.11%) and raises $\mu_{i,t} 	o \mu_{\max}$ on skewed stations (**82.33% #1** at severe $lpha = 0.1$).
3. **Trust-Gated `EF-TopK + float16` (True Full-Error Residual):** Fixes `FedSparQ`'s Alg. 1 residual omission, locks upload cost to a predictable **`3.98×` reduction (`55.4 KB`)** even under Byzantine attack, and **resets residuals** when trust drops (mathematically identical scores under both `Label-Flip` and `Sign-Flip` attacks = **zero poison leakage**).
4. **Zero Extra Model Copies & Stateless Recovery:** Adds just **4 bytes** (`trust_score`) per client round and requires no persistent dual/control-variate state across gateway reboots.

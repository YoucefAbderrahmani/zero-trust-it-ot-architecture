# Adaptive Zero Trust Architecture (ZTA) for Critical IT/OT Environments

![CI](https://github.com/YoucefAbderrahmani/zero-trust-it-ot-architecture/actions/workflows/ci.yml/badge.svg)
![Status](https://img.shields.io/badge/status-Phase%201--2%20(In%20Progress)-0e4a92)
![Python](https://img.shields.io/badge/python-3.11%2B-3776ab)
![License](https://img.shields.io/badge/license-MIT-green)

> **Academic Context:** Final-year State Engineer thesis (*Projet de Fin d'Etudes*, 2026-2027) in Computer Security / Cybersecurity at **USTHB** (Algiers).
>
> **Current Status:** Architecture specification, IT/OT threat model, reference OPA/Rego policies, and core Python safety primitives (hysteresis risk state machine, fail-safe circuit breaker, and SHA-256 hash-chained audit log). Full UEBA training, OpenPLC integration, and CERT benchmarks are planned in Phases 2-5.

---

## Problem Statement

In critical industrial and energy environments (IT/OT), static access control (RBAC with one-time login authentication) fails to detect mid-session compromise or legitimate credential abuse (insider threats). At the same time, naive ML-based blocking can harm operational availability if an anomaly detector spikes in latency, flaps on noisy scores, or goes offline.

This project designs an **adaptive Zero Trust engine** aligned with **NIST SP 800-207**, **IEC 62443**, and **OpenID CAEP 1.0** that continuously evaluates privileged IT/OT sessions (supervision APIs, engineering portals, historian interfaces) while guaranteeing:

1. **Decoupled Latency:** Sub-10ms synchronous policy enforcement (`Envoy ext_authz` + `OPA/Rego`) separated from asynchronous behavioral scoring (`Redis Streams` + Python UEBA).
2. **Explainable Policy Enforcement:** Translating behavioral attributions (`SHAP-to-Rego Bridge`) into normalized reason codes (`anomalous_sequence`, `peer_group_deviation`, `posture_drift`) directly consumable by `OPA/Rego`.
3. **OT Operational Safety:** Anti-flapping hysteresis thresholds, a deterministic **Fail-Safe Circuit Breaker** (falls back to deterministic ABAC if UEBA degrades or times out), and a logged **Human-in-the-Loop Break-Glass** override.
4. **Tamper-Evident Traceability:** Every risk transition, policy decision, fail-safe switch, and break-glass action is recorded in a SHA-256 hash-chained audit log.

---

## High-Level Architecture

```mermaid
flowchart LR
    subgraph Sync["Synchronous Fast Path (Cached, ms)"]
        Client["Privileged Operator / Engineer"] --> PEP["Envoy ext_authz (PEP)"]
        PEP <--> PDP["OPA / Rego (PDP)"]
        PEP --> API["OT Supervision API"]
        API --> PLC["OpenPLC / Modbus TCP (Simulated)"]
    end

    subgraph Async["Asynchronous Trust & Audit Path"]
        PEP -. "Session Telemetry" .-> Bus["Redis Streams"]
        Bus --> UEBA["Hybrid UEBA Engine (scikit-learn + River)"]
        UEBA --> XAI["SHAP-to-Rego Bridge (Normalized Reason Codes)"]
        XAI --> Ctrl["CAEP Controller + Hysteresis + Fail-Safe Breaker"]
        Ctrl -->|"Policy / Risk State Update"| PDP
        Ctrl -->|"Step-Up MFA / Revoke"| IDP["Keycloak (OIDC / MFA)"]
        Ctrl --> Audit["SHA-256 Hash-Chained Audit Log"]
    end
```

---

## Repository Structure

| Path | Description |
| :--- | :--- |
| [`docs/threat_model.md`](docs/threat_model.md) | IT/OT threat model mapping the 4 bounded attack scenarios to MITRE ATT&CK / ATT&CK for ICS, plus OT fail-safe and break-glass invariants. |
| [`policies/abac_zta.rego`](policies/abac_zta.rego) | Reference OPA/Rego policy implementing graduated responses (`allow`, `step_up_mfa`, `read_only`, `revoke`), SHAP reason-code checks, deterministic fail-safe fallback, and break-glass overrides. |
| [`src/circuit_breaker.py`](src/circuit_breaker.py) | Hysteresis (anti-flapping) risk state machine with exponential decay + UEBA health/latency Fail-Safe Circuit Breaker. |
| [`src/audit_chain.py`](src/audit_chain.py) | Append-only SHA-256 hash-chained audit log with cryptographic integrity verification and tamper detection. |
| [`src/demo.py`](src/demo.py) | End-to-end simulation script demonstrating normal access, graduated escalation, fail-safe fallback, break-glass override, and chain verification. |
| [`tests/test_core.py`](tests/test_core.py) | Standard-library `unittest` suite verifying hysteresis, circuit breaker state transitions, fail-safe fallback, and audit tamper detection. |
| [`docker-compose.yml`](docker-compose.yml) | Phase 2 isolated lab skeleton (`keycloak`, `opa`, `redis`, `envoy`) for synthetic CPU-only experimentation. |

---

## Quickstart (Zero External Dependencies)

Requires **Python 3.11+**:

```bash
# 1. Run the unit test suite
python -m unittest discover -s tests -v

# 2. Run the interactive scenario simulation (normal -> attack -> fail-safe -> break-glass -> audit verify)
python -m src.demo
```

---

## 5-Phase Roadmap

- [x] **Phase 1 - State of the Art, Threat Model & Core Safety Primitives:** Architecture specification (NIST SP 800-207, IEC 62443, OpenID CAEP 1.0), IT/OT threat model, reference `OPA/Rego` policy, anti-flapping hysteresis + fail-safe circuit breaker, and SHA-256 hash-chained audit log.
- [ ] **Phase 2 - Isolated IT/OT Lab Deployment:** Full Docker Compose wiring of Keycloak, Envoy `ext_authz`, OPA, Redis Streams, simulated supervision API, and OpenPLC / Modbus TCP virtual PLC.
- [ ] **Phase 3 - Hybrid Incremental UEBA & SHAP-to-Rego Bridge:** Peer-group cold-start baseline, Markov chains (orders 1-2), Isolation Forest + River Half-Space Trees (concept drift resilience), and `TreeExplainer` reason-code mapping.
- [ ] **Phase 4 - CAEP Back-Channel Enforcement & Audit UI:** Live session revocation / step-up triggers with Keycloak and inspection dashboard for risk trajectories and hash-chained logs.
- [ ] **Phase 5 - Comparative Evaluation:** Offline evaluation on CMU CERT Insider Threat + closed-loop evaluation across 4 MITRE ATT&CK for ICS scenarios comparing Static RBAC vs Contextual ABAC vs Adaptive ZTA (Precision, Recall, F1, ROC-AUC, FPR, p50/p99 latency, fail-safe switchover time, CPU/RAM footprint).

---

## References

1. S. Rose, O. Borchert, S. Mitchell, S. Connelly, *"Zero Trust Architecture"*, **NIST SP 800-207**, 2020.
2. ISA/IEC, *"IEC 62443: Security for Industrial Automation and Control Systems (IACS)"*, 2018-2024.
3. S. M. Lundberg, S.-I. Lee, *"A Unified Approach to Interpreting Model Predictions (SHAP)"*, **NeurIPS**, 2017.
4. OpenID Foundation, *"OpenID Continuous Access Evaluation Profile (CAEP) 1.0"*, Shared Signals Working Group, 2024.
5. Carnegie Mellon University SEI, *"CERT Insider Threat Test Dataset"*, 2020.

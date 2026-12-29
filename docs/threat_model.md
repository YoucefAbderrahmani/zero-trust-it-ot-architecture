# IT/OT Threat Model & Safety Invariants

## 1. Protected Assets & Trust Boundaries

The architecture targets privileged access paths bridging corporate/engineering IT networks and operational technology (OT) control zones (IEC 62443 zones & conduits):

- **Supervision & Historian APIs:** Read telemetry, write process setpoints, query historical plant logs.
- **Engineering Workstations / Portals:** Upload control logic or adjust PLC configuration.
- **Simulated Virtual PLC (Phase 2):** OpenPLC instance exposed over Modbus TCP inside an isolated synthetic testbed (zero connection to any real industrial network).

## 2. Four Bounded Adversarial Scenarios

All evaluations are scoped to 4 repeatable scenarios aligned with **MITRE ATT&CK** and **MITRE ATT&CK for ICS**:

| ID | Scenario | MITRE Mapping | Observable Behavioral Signals | Expected Graduated Response |
| :--- | :--- | :--- | :--- | :--- |
| **S1** | **Session Hijacking** | T1550 (Use Alternate Auth Material) / Valid Accounts | Sudden client posture shift (IP/subnet, TLS fingerprint, device posture drift mid-session) | `step_up_mfa` -> `revoke` if posture mismatch persists |
| **S2** | **Privilege Abuse (Insider)** | T1078 / ICS T0859 (Valid Accounts) | Accessing off-scope substations, abnormal off-hours bulk reads deviating from peer group | `read_only` with `peer_group_deviation` reason code |
| **S3** | **Mimicry / Low-and-Slow Drift** | ICS T0855 (Unauthorized Command Message) | Gradual command-sequence drift deviating from normal Markov transition order (1-2) | Risk accumulation via time-decayed score -> `step_up_mfa` / `read_only` (`anomalous_sequence`) |
| **S4** | **Unauthorized OT Write Command** | ICS T0836 (Modify Parameter) / T0855 | Unscheduled Modbus write outside maintenance window or under elevated session risk | Immediate `deny` on write + session downgrade to `read_only` or `revoke` + audit alert |

## 3. OT Safety & Availability Invariants

Unlike pure enterprise IT systems where *fail-closed* is always preferred, critical OT environments cannot afford blind lockouts during a real physical safety incident caused by an ML service outage:

1. **Decoupled Synchronous Fast Path:** Envoy `ext_authz` + OPA/Rego decide using cached session risk state in milliseconds; the synchronous path never blocks waiting for ML inference.
2. **Anti-Flapping Hysteresis:** Escalation thresholds (`allow -> step_up_mfa -> read_only -> revoke`) are strictly higher than recovery thresholds so borderline noise cannot rapidly oscillate operator access.
3. **Fail-Safe Circuit Breaker:** If the asynchronous UEBA service exceeds its latency budget or records consecutive health failures, the controller trips to `FAIL_SAFE_ABAC`. OPA switches immediately to deterministic attribute-based policies (role + clearance + zone + maintenance window) without depending on stale ML scores.
4. **Human-in-the-Loop Break-Glass:** During a verified operational emergency, an authorized supervisor can activate a time-bounded Break-Glass override with a mandatory incident ticket ID. Break-Glass bypasses ML-based read-only throttling (never basic identity authentication) and is permanently sealed in the SHA-256 hash-chained audit log.

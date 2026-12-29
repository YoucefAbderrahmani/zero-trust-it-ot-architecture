# Reference Adaptive Zero Trust Policy (OPA / Rego v1)
# Aligns with NIST SP 800-207, IEC 62443, and OpenID CAEP 1.0 graduated responses.

package zta.authz

import rego.v1

# Default posture: deny until an explicit policy decision grants access.
default decision := {
    "action": "deny",
    "mode": "default_deny",
    "reasons": ["unmatched_policy"],
}

# Allowed roles for OT supervision reads and writes.
read_roles := {"ot_operator", "ot_engineer", "ot_supervisor"}
write_roles := {"ot_engineer", "ot_supervisor"}

# Normalized SHAP-to-Rego reason codes recognized by the PDP.
known_xai_codes := {
    "anomalous_sequence",
    "peer_group_deviation",
    "posture_drift",
    "off_hours_write",
}

valid_authenticated_user if {
    input.subject.authenticated == true
    input.subject.role in read_roles
    input.resource.zone in input.subject.allowed_zones
}

can_perform_action if {
    valid_authenticated_user
    input.action == "read"
}

can_perform_action if {
    valid_authenticated_user
    input.action == "write"
    input.subject.role in write_roles
    input.context.maintenance_window == true
}

# 1. Human-in-the-Loop Break-Glass Override (Emergency OT continuity)
# Never bypasses core authentication or zone authorization, requires explicit ticket.
decision := {
    "action": "allow",
    "mode": "break_glass",
    "reasons": ["emergency_break_glass_approved"],
    "ticket_id": input.break_glass.ticket_id,
} if {
    valid_authenticated_user
    input.break_glass.approved == true
    count(input.break_glass.ticket_id) > 0
}

# 2. Deterministic Fail-Safe ABAC Fallback when UEBA engine is unhealthy or timed out
decision := {
    "action": "allow",
    "mode": "fail_safe_abac",
    "reasons": ["ueba_unavailable_deterministic_fallback"],
} if {
    not input.break_glass.approved
    input.ueba.status != "healthy"
    can_perform_action
}

# 3. Healthy UEBA Path: Graduated Adaptive Decisions (CAEP-inspired)
decision := {
    "action": "revoke",
    "mode": "adaptive_zta",
    "reasons": xai_reasons,
} if {
    not input.break_glass.approved
    input.ueba.status == "healthy"
    valid_authenticated_user
    input.ueba.state == "REVOKE"
}

decision := {
    "action": "allow",
    "mode": "adaptive_zta_read_only",
    "reasons": xai_reasons,
} if {
    not input.break_glass.approved
    input.ueba.status == "healthy"
    valid_authenticated_user
    input.ueba.state == "READ_ONLY"
    input.action == "read"
}

decision := {
    "action": "deny",
    "mode": "adaptive_zta_read_only_block",
    "reasons": array.concat(["write_blocked_in_read_only_state"], xai_reasons),
} if {
    not input.break_glass.approved
    input.ueba.status == "healthy"
    valid_authenticated_user
    input.ueba.state == "READ_ONLY"
    input.action == "write"
}

decision := {
    "action": "step_up_mfa",
    "mode": "adaptive_zta",
    "reasons": xai_reasons,
} if {
    not input.break_glass.approved
    input.ueba.status == "healthy"
    can_perform_action
    input.ueba.state == "STEP_UP_MFA"
}

decision := {
    "action": "allow",
    "mode": "adaptive_zta",
    "reasons": ["session_trusted"],
} if {
    not input.break_glass.approved
    input.ueba.status == "healthy"
    can_perform_action
    input.ueba.state == "NORMAL"
}

xai_reasons := [code |
    some code in input.ueba.reason_codes
    code in known_xai_codes
]

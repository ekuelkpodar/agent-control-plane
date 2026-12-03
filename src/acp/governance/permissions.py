"""Permissions: RBAC + ABAC hybrid with least privilege.

Effective authority = intersection(
    user's delegable permissions,
    agent's granted permissions (per agent VERSION),
    task scope,
    policy decision,
).
Agents NEVER inherit ambient user authority.
"""

from __future__ import annotations

from typing import Any

# Coarse, human-manageable roles (K8s-RBAC analogy).
ROLES = ("platform_admin", "tenant_admin", "agent_operator", "approver", "auditor", "viewer",
         "identity_provisioner")

# Used only to pick the strongest role from an OIDC token and to stop a
# principal minting a credential stronger than its own.
ROLE_RANK = {"viewer": 0, "auditor": 1, "approver": 2, "agent_operator": 3,
             "tenant_admin": 4, "platform_admin": 5,
             # Minted only by tenant_admin and above; never granted through SSO.
             "identity_provisioner": 4}
SSO_ROLES = tuple(r for r in ROLES if r != "identity_provisioner")

# Deliberate separations of duty:
#  * agent_operator builds and runs agents but cannot register tools, change
#    policy or budgets, validate agents, or decide approvals.
#  * approver decides approvals but cannot create the work being approved.
#  * auditor reads everything, including audit evidence, and changes nothing.
#  * only platform_admin holds the fleet-wide kill switch.
ROLE_PERMISSIONS: dict[str, set[str]] = {
    "platform_admin": {"*"},
    "tenant_admin": {
        "agents.*", "tasks.*", "tools.*", "approvals.*", "budgets.*", "policies.*",
        "audit.*", "evaluations.*", "memory.*", "knowledge.*", "apikeys.*",
        "killswitch.tenant", "killswitch.agent", "killswitch.read", "ops.read",
        "models.*",
    },
    "agent_operator": {
        "agents.read", "agents.create", "agents.update", "agents.activate", "agents.deprecate",
        "tasks.*", "tools.read", "tools.invoke", "approvals.read", "approvals.act", "memory.*",
        "evaluations.*", "budgets.read", "policies.read", "killswitch.agent",
        "killswitch.read", "ops.read", "models.read", "models.register",
    },
    # approvals.act = may call the decision endpoints; authority to decide is
    # approvals.decide or an active delegation from someone who holds it.
    "approver": {"approvals.read", "approvals.decide", "approvals.act", "approvals.delegate",
                 "tasks.read", "agents.read",
                 "tools.read", "audit.read", "ops.read", "models.read"},
    "auditor": {"audit.read", "audit.read_payload", "audit.export", "tasks.read",
                "agents.read", "tools.read", "approvals.read", "evaluations.read",
                "budgets.read", "policies.read", "apikeys.read", "killswitch.read", "ops.read",
                "models.read"},
    "viewer": {"agents.read", "tasks.read", "tools.read", "ops.read", "models.read"},
    # The identity provider's SCIM credential: provisions users and groups, nothing else.
    "identity_provisioner": {"scim.manage"},
}

RISK_ORDER = {"low": 0, "medium": 1, "high": 2, "critical": 3}
DATA_LEVELS = {"public": 0, "internal": 1, "confidential": 2, "restricted": 3}


def role_allows(role: str, permission: str) -> bool:
    perms = ROLE_PERMISSIONS.get(role, set())
    if "*" in perms:
        return True
    if permission in perms:
        return True
    prefix = permission.split(".")[0] + ".*"
    return prefix in perms


def check_abac(
    *,
    agent: dict[str, Any],
    tool: dict[str, Any],
    delegation_scope_tools: list[str],
    data_classification: str = "internal",
    risk_level: str = "low",
) -> tuple[bool, list[str]]:
    """ABAC checks the RBAC layer cannot express. Returns (ok, reasons)."""
    reasons: list[str] = []
    # Agent clearance vs data classification.
    clearance = DATA_LEVELS.get(str(agent.get("clearance", "internal")).lower(), 1)
    needed = DATA_LEVELS.get(data_classification.lower(), 1)
    if clearance < needed:
        reasons.append(f"agent clearance insufficient for {data_classification} data")
    # Tool risk within agent's max risk.
    if RISK_ORDER.get(str(tool.get("risk_class", "low")).lower(), 0) > RISK_ORDER.get(
        str(agent.get("max_risk_level", "high")).lower(), 2
    ):
        reasons.append("tool risk_class exceeds agent max_risk_level")
    # Delegation scope containment.
    if tool.get("id") not in (delegation_scope_tools or []):
        reasons.append("tool not within delegation scope")
    return (len(reasons) == 0, reasons)


def effective_authority(
    *,
    user_delegable_tools: set[str],
    agent_granted_tools: set[str],
    task_scope_tools: set[str],
    policy_allowed_tools: set[str] | None,
) -> set[str]:
    """Intersection of all four authority sources. Narrow-only by construction."""
    sets = [user_delegable_tools, agent_granted_tools, task_scope_tools]
    if policy_allowed_tools is not None:
        sets.append(policy_allowed_tools)
    result = set.intersection(*sets) if sets else set()
    return result

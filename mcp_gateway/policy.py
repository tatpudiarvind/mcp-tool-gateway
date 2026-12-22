"""Policy engine as code: role-based allow-list + approval rules.

Decision order (deny by default):
1. unknown tool            -> deny
2. role not in allow-list  -> deny
3. destructive tool        -> approval required (any role)
4. write tool              -> approval required unless role is admin
5. read tool               -> allow
"""
from __future__ import annotations
from dataclasses import dataclass
from .registry import Tool, RISK_WRITE, RISK_DESTRUCTIVE

ROLES = ("viewer", "operator", "admin")

# Allow-list by risk class per role. Explicit tool overrides below win.
ROLE_RISK_ALLOW: dict[str, set[str]] = {
    "viewer": {"read"},
    "operator": {"read", "write"},
    "admin": {"read", "write", "destructive"},
}

# Per-tool role overrides (narrower than the risk-class rule).
TOOL_ROLE_OVERRIDES: dict[str, set[str]] = {
    "send_email": {"operator", "admin"},
    "delete_record": {"admin"},
}

@dataclass
class Decision:
    action: str  # allow | deny | approval_required
    reason: str

def decide(role: str, tool: Tool | None) -> Decision:
    if tool is None:
        return Decision("deny", "unknown tool")
    if role not in ROLES:
        return Decision("deny", f"unknown role: {role}")
    allowed_roles = TOOL_ROLE_OVERRIDES.get(tool.name)
    if allowed_roles is not None:
        if role not in allowed_roles:
            return Decision("deny", f"role '{role}' not in allow-list for tool '{tool.name}'")
    elif tool.risk not in ROLE_RISK_ALLOW[role]:
        return Decision("deny", f"role '{role}' may not call {tool.risk} tools")
    if tool.risk == RISK_DESTRUCTIVE:
        return Decision("approval_required", "destructive tools always need human approval")
    if tool.risk == RISK_WRITE and role != "admin":
        return Decision("approval_required", "write tools need approval for non-admin roles")
    return Decision("allow", "policy allows call")

def policy_matrix(tools: list[Tool]) -> dict[str, dict[str, str]]:
    """{tool: {role: action}} for the dashboard / docs."""
    return {t.name: {r: decide(r, t).action for r in ROLES} for t in tools}

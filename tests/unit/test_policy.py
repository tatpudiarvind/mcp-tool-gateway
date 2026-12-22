"""Unit: policy engine exhaustive role x risk x override matrix."""
import os, sys, unittest
sys.path.insert(0, os.path.join(os.path.dirname(__file__), "..", ".."))
from mcp_gateway.policy import decide, policy_matrix, ROLES
from mcp_gateway.registry import Tool
from mcp_gateway.tools import build_registry

def tool(name, risk):
    return Tool(name, "d", risk, {"type": "object", "properties": {}}, lambda a: {})

# Generic tools (no per-tool override): expected[ risk ][ role ]
GENERIC = {
    "read":        {"viewer": "allow", "operator": "allow", "admin": "allow"},
    "write":       {"viewer": "deny", "operator": "approval_required", "admin": "allow"},
    "destructive": {"viewer": "deny", "operator": "deny", "admin": "approval_required"},
}
REAL = {
    "search_docs":   {"viewer": "allow", "operator": "allow", "admin": "allow"},
    "create_ticket": {"viewer": "deny", "operator": "approval_required", "admin": "allow"},
    "send_email":    {"viewer": "deny", "operator": "approval_required", "admin": "allow"},
    "delete_record": {"viewer": "deny", "operator": "deny", "admin": "approval_required"},
}

class TestPolicyMatrix(unittest.TestCase):
    def test_generic_role_x_risk_exhaustive(self):
        for risk, by_role in GENERIC.items():
            for role, expected in by_role.items():
                with self.subTest(risk=risk, role=role):
                    self.assertEqual(decide(role, tool(f"generic_{risk}", risk)).action, expected)

    def test_real_tools_matrix_exhaustive(self):
        reg = build_registry()
        for name, by_role in REAL.items():
            for role, expected in by_role.items():
                with self.subTest(tool=name, role=role):
                    self.assertEqual(decide(role, reg.get(name)).action, expected)

    def test_policy_matrix_matches_decide(self):
        tools = build_registry().list()
        matrix = policy_matrix(tools)
        self.assertEqual(set(matrix), set(REAL))
        for t in tools:
            for role in ROLES:
                self.assertEqual(matrix[t.name][role], decide(role, t).action)

    def test_unknown_tool_denied_all_roles(self):
        for role in ROLES:
            self.assertEqual(decide(role, None).action, "deny")

    def test_unknown_roles_denied_all_risks(self):
        for role in ("superuser", "", "ADMIN", "Admin", "root", "viewer ", None):
            for risk in GENERIC:
                with self.subTest(role=role, risk=risk):
                    self.assertEqual(decide(role, tool("generic_x", risk)).action, "deny")

    def test_destructive_never_direct_allow(self):
        for role in ROLES:
            self.assertNotEqual(decide(role, tool("generic_d", "destructive")).action, "allow")
            self.assertNotEqual(decide(role, build_registry().get("delete_record")).action, "allow")

    def test_viewer_never_write_or_destructive(self):
        for name in ("create_ticket", "send_email", "delete_record"):
            self.assertEqual(decide("viewer", build_registry().get(name)).action, "deny")

    def test_override_narrows_below_risk_class(self):
        # send_email as a *read* tool would still deny viewer: override wins.
        self.assertEqual(decide("viewer", tool("send_email", "read")).action, "deny")
        self.assertEqual(decide("operator", tool("delete_record", "read")).action, "deny")
        self.assertEqual(decide("admin", tool("delete_record", "read")).action, "allow")

    def test_reasons_present(self):
        for risk in GENERIC:
            for role in ROLES:
                self.assertTrue(decide(role, tool("generic_r", risk)).reason)

if __name__ == "__main__":
    unittest.main()

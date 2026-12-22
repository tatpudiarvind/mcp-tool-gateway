"""Integration: HTTP API end-to-end against a real server on an ephemeral port."""
import json, os, sys, threading, unittest, urllib.error, urllib.request
sys.path.insert(0, os.path.join(os.path.dirname(__file__), "..", ".."))
from http.server import ThreadingHTTPServer
from mcp_gateway.gateway import Gateway
from mcp_gateway.server import make_handler

class ApiCase(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.server = ThreadingHTTPServer(("127.0.0.1", 0), make_handler(Gateway()))
        cls.base = f"http://127.0.0.1:{cls.server.server_address[1]}"
        threading.Thread(target=cls.server.serve_forever, daemon=True).start()

    @classmethod
    def tearDownClass(cls):
        cls.server.shutdown()

    def req(self, method, path, body=None, raw=None):
        data = raw if raw is not None else (json.dumps(body).encode() if body is not None else None)
        r = urllib.request.Request(self.base + path, data=data, method=method,
                                   headers={"Content-Type": "application/json"})
        try:
            with urllib.request.urlopen(r, timeout=5) as resp:
                text = resp.read().decode()
                return resp.status, (json.loads(text) if "json" in resp.headers.get_content_type() else text)
        except urllib.error.HTTPError as e:
            text = e.read().decode()
            try:
                return e.code, json.loads(text)
            except ValueError:
                return e.code, text

    def test_health_and_tools(self):
        code, body = self.req("GET", "/api/health")
        self.assertEqual((code, body["status"], body["tools"]), (200, "ok", 4))
        code, body = self.req("GET", "/api/tools")
        self.assertEqual(len(body["tools"]), 4)
        self.assertEqual(body["policy_matrix"]["delete_record"]["viewer"], "deny")
        self.assertEqual(body["policy_matrix"]["search_docs"]["viewer"], "allow")

    def test_call_allowed_denied_blocked(self):
        _, ok = self.req("POST", "/api/call", {"actor": "a", "role": "viewer",
                         "tool": "search_docs", "args": {"query": "refund"}})
        self.assertEqual(ok["decision"], "allowed")
        _, denied = self.req("POST", "/api/call", {"actor": "a", "role": "viewer",
                             "tool": "delete_record", "args": {"record_id": "rec-1"}})
        self.assertEqual(denied["decision"], "denied")
        _, blocked = self.req("POST", "/api/call", {"actor": "a", "role": "admin",
                              "tool": "search_docs", "args": {"query": "../../etc/passwd"}})
        self.assertEqual(blocked["decision"], "blocked_guardrail")

    def test_approval_flow_and_listing_redaction(self):
        _, r = self.req("POST", "/api/call", {"actor": "a", "role": "operator",
                        "tool": "send_email", "args": {"to": "jane@example.com",
                        "subject": "s", "body": "call 9876543210"}})
        self.assertEqual(r["decision"], "pending_approval")
        _, listing = self.req("GET", "/api/approvals?status=pending")
        mine = [a for a in listing["approvals"] if a["id"] == r["approval_id"]]
        self.assertEqual(len(mine), 1)
        self.assertNotIn("jane@example.com", mine[0]["args_json"])  # API never leaks PII
        _, out = self.req("POST", f"/api/approvals/{r['approval_id']}/approve",
                          {"approver": "boss"})
        self.assertEqual(out["decision"], "approved_executed")
        self.assertEqual(out["result"]["sent"]["to"], "jane@example.com")
        _, again = self.req("POST", f"/api/approvals/{r['approval_id']}/approve",
                            {"approver": "boss"})
        self.assertEqual(again["decision"], "already_decided")

    def test_reject_flow(self):
        _, r = self.req("POST", "/api/call", {"actor": "a", "role": "operator",
                        "tool": "create_ticket", "args": {"title": "nope"}})
        _, out = self.req("POST", f"/api/approvals/{r['approval_id']}/reject",
                          {"approver": "boss"})
        self.assertEqual(out["decision"], "rejected")

    def test_audit_and_stats(self):
        self.req("POST", "/api/call", {"actor": "aud", "role": "viewer",
                 "tool": "search_docs", "args": {"query": "refund"}})
        code, body = self.req("GET", "/api/audit?limit=5")
        self.assertEqual(code, 200); self.assertLessEqual(len(body["audit"]), 5)
        code, stats = self.req("GET", "/api/stats")
        self.assertEqual(code, 200); self.assertIn("by_decision", stats)

    def test_attack_demo_endpoint(self):
        _, body = self.req("POST", "/api/demo/attack", {})
        self.assertEqual((body["blocked_or_gated"], body["total"]), (5, 6))

    def test_dashboard_serves(self):
        code, body = self.req("GET", "/")
        self.assertEqual(code, 200); self.assertIn("MCP Tool Gateway", body)

    def test_bad_requests_are_400_not_500(self):
        self.assertEqual(self.req("GET", "/api/audit?limit=abc")[0], 400)
        self.assertEqual(self.req("POST", "/api/call", raw=b"{not json")[0], 400)
        self.assertEqual(self.req("POST", "/api/call", raw=b"[1,2]")[0], 400)
        self.assertEqual(self.req("POST", "/api/approvals/xyz/approve", {})[0], 400)

    def test_unknown_route_404(self):
        self.assertEqual(self.req("GET", "/api/nope")[0], 404)
        self.assertEqual(self.req("POST", "/api/nope", {})[0], 404)

if __name__ == "__main__":
    unittest.main()

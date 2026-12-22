"""Unit: approval state machine transitions + exactly-once execution."""
import os, sys, threading, unittest
sys.path.insert(0, os.path.join(os.path.dirname(__file__), "..", ".."))
from mcp_gateway.gateway import Gateway
from mcp_gateway.registry import Registry, Tool

def counting_gateway():
    calls = []
    r = Registry()
    r.register(Tool("write_thing", "d", "write",
                    {"type": "object", "required": ["title"],
                     "properties": {"title": {"type": "string"}}},
                    lambda a: calls.append(a) or {"done": a["title"]}))
    return Gateway(registry=r), calls

class TestApprovalState(unittest.TestCase):
    def pending(self, g):
        r = g.call("agent", "operator", "write_thing", {"title": "x"})
        self.assertEqual(r["decision"], "pending_approval")
        return r["approval_id"]

    def test_pending_then_approve_executes_once(self):
        g, calls = counting_gateway()
        out = g.approve(self.pending(g), "admin")
        self.assertEqual(out["decision"], "approved_executed")
        self.assertEqual(len(calls), 1)

    def test_pending_then_reject_never_executes(self):
        g, calls = counting_gateway()
        self.assertEqual(g.reject(self.pending(g), "admin")["decision"], "rejected")
        self.assertEqual(calls, [])

    def test_double_approve_already_decided(self):
        g, calls = counting_gateway()
        pid = self.pending(g)
        g.approve(pid, "admin")
        self.assertEqual(g.approve(pid, "admin")["decision"], "already_decided")
        self.assertEqual(len(calls), 1)

    def test_reject_after_approve_and_vice_versa(self):
        g, calls = counting_gateway()
        pid = self.pending(g); g.approve(pid, "admin")
        self.assertEqual(g.reject(pid, "admin")["decision"], "already_decided")
        pid2 = self.pending(g); g.reject(pid2, "admin")
        self.assertEqual(g.approve(pid2, "admin")["decision"], "already_decided")
        self.assertEqual(len(calls), 1)

    def test_unknown_approval_not_found(self):
        g, _ = counting_gateway()
        self.assertEqual(g.approve(9999, "admin")["decision"], "not_found")
        self.assertEqual(g.reject(9999, "admin")["decision"], "not_found")

    def test_concurrent_approve_executes_exactly_once(self):
        g, calls = counting_gateway()
        pid = self.pending(g)
        outcomes = []
        threads = [threading.Thread(target=lambda: outcomes.append(g.approve(pid, "admin")))
                   for _ in range(20)]
        for t in threads: t.start()
        for t in threads: t.join()
        self.assertEqual(sum(1 for o in outcomes if o["decision"] == "approved_executed"), 1)
        self.assertEqual(len(calls), 1)

    def test_approval_status_persisted(self):
        g, _ = counting_gateway()
        pid = self.pending(g)
        self.assertEqual(g.store.get_approval(pid)["status"], "pending")
        g.approve(pid, "boss")
        row = g.store.get_approval(pid)
        self.assertEqual((row["status"], row["decided_by"]), ("approved", "boss"))

if __name__ == "__main__":
    unittest.main()

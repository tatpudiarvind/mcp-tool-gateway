"""Unit: idempotency keys — retries replay, never re-execute.

Approval exactly-once stops the same approval being decided twice; an
idempotency key stops the same logical call (client retry, network
timeout, agent re-plan) becoming a second execution or a second approval.
"""
import os, sys, tempfile, threading, unittest
sys.path.insert(0, os.path.join(os.path.dirname(__file__), "..", ".."))
from mcp_gateway.gateway import Gateway
from mcp_gateway.registry import Registry, Tool
from mcp_gateway.store import Store

def counting_gateway(store=None):
    calls = []
    r = Registry()
    schema = {"type": "object", "required": ["title"],
              "properties": {"title": {"type": "string"}}}
    r.register(Tool("write_thing", "d", "write", schema,
                    lambda a: calls.append(a) or {"done": a["title"]}))
    r.register(Tool("read_thing", "d", "read", schema,
                    lambda a: calls.append(a) or {"read": a["title"]}))
    return Gateway(registry=r, store=store), calls

class TestIdempotency(unittest.TestCase):
    def test_allowed_replay_does_not_reexecute(self):
        g, calls = counting_gateway()
        first = g.call("agent", "admin", "write_thing", {"title": "x"},
                       idempotency_key="k1")
        retry = g.call("agent", "admin", "write_thing", {"title": "x"},
                       idempotency_key="k1")
        self.assertEqual(first["decision"], "allowed")
        self.assertEqual(retry["decision"], "allowed")
        self.assertEqual(retry["result"], first["result"])
        self.assertTrue(retry["idempotent_replay"])
        self.assertEqual(len(calls), 1)

    def test_pending_replay_returns_same_approval(self):
        g, calls = counting_gateway()
        first = g.call("agent", "operator", "write_thing", {"title": "x"},
                       idempotency_key="k1")
        retry = g.call("agent", "operator", "write_thing", {"title": "x"},
                       idempotency_key="k1")
        self.assertEqual(first["decision"], "pending_approval")
        self.assertEqual(retry["approval_id"], first["approval_id"])
        self.assertEqual(len(g.store.list_approvals()), 1)
        g.approve(first["approval_id"], "admin")
        self.assertEqual(len(calls), 1)

    def test_replay_after_approve_returns_final_outcome(self):
        g, calls = counting_gateway()
        first = g.call("agent", "operator", "write_thing", {"title": "x"},
                       idempotency_key="k1")
        g.approve(first["approval_id"], "admin")
        retry = g.call("agent", "operator", "write_thing", {"title": "x"},
                       idempotency_key="k1")
        self.assertEqual(retry["decision"], "approved_executed")
        self.assertEqual(retry["result"], {"done": "x"})
        self.assertEqual(len(calls), 1)

    def test_same_key_different_args_conflicts(self):
        g, calls = counting_gateway()
        g.call("agent", "admin", "write_thing", {"title": "x"},
               idempotency_key="k1")
        out = g.call("agent", "admin", "write_thing", {"title": "y"},
                     idempotency_key="k1")
        self.assertEqual(out["decision"], "idempotency_conflict")
        self.assertEqual(len(calls), 1)

    def test_key_scoped_to_actor_and_tool(self):
        g, calls = counting_gateway()
        g.call("agent-a", "admin", "write_thing", {"title": "x"},
               idempotency_key="k1")
        g.call("agent-b", "admin", "write_thing", {"title": "x"},
               idempotency_key="k1")
        g.call("agent-a", "admin", "read_thing", {"title": "x"},
               idempotency_key="k1")
        self.assertEqual(len(calls), 3)

    def test_unkeyed_calls_unchanged(self):
        g, calls = counting_gateway()
        g.call("agent", "admin", "write_thing", {"title": "x"})
        g.call("agent", "admin", "write_thing", {"title": "x"})
        self.assertEqual(len(calls), 2)

    def test_denied_call_does_not_consume_key(self):
        g, calls = counting_gateway()
        denied = g.call("agent", "viewer", "write_thing", {"title": "x"},
                        idempotency_key="k1")
        self.assertEqual(denied["decision"], "denied")
        allowed = g.call("agent", "admin", "write_thing", {"title": "x"},
                         idempotency_key="k1")
        self.assertEqual(allowed["decision"], "allowed")
        self.assertEqual(len(calls), 1)

    def test_concurrent_same_key_executes_once(self):
        g, calls = counting_gateway()
        outcomes = []
        threads = [threading.Thread(
            target=lambda: outcomes.append(g.call(
                "agent", "admin", "write_thing", {"title": "x"},
                idempotency_key="k1"))) for _ in range(20)]
        for t in threads: t.start()
        for t in threads: t.join()
        self.assertEqual(len(calls), 1)
        self.assertEqual(sum(1 for o in outcomes
                             if not o.get("idempotent_replay")), 1)

    def test_replay_audited_as_replay_not_execution(self):
        g, _ = counting_gateway()
        g.call("agent", "admin", "write_thing", {"title": "x"},
               idempotency_key="k1")
        g.call("agent", "admin", "write_thing", {"title": "x"},
               idempotency_key="k1")
        decisions = [r["decision"] for r in g.store.list_audit()]
        self.assertEqual(decisions.count("allowed"), 1)
        self.assertEqual(decisions.count("idempotent_replay"), 1)

    def test_invalid_key_rejected(self):
        g, calls = counting_gateway()
        for bad in ("", "x" * 129, 42):
            out = g.call("agent", "admin", "write_thing", {"title": "x"},
                         idempotency_key=bad)
            self.assertEqual(out["decision"], "invalid_args")
        self.assertEqual(calls, [])

    def test_key_survives_store_reopen(self):
        with tempfile.TemporaryDirectory() as d:
            path = os.path.join(d, "gw.db")
            g, calls = counting_gateway(store=Store(path))
            g.call("agent", "admin", "write_thing", {"title": "x"},
                   idempotency_key="k1")
            g2, calls2 = counting_gateway(store=Store(path))
            retry = g2.call("agent", "admin", "write_thing", {"title": "x"},
                            idempotency_key="k1")
            self.assertTrue(retry["idempotent_replay"])
            self.assertEqual(calls2, [])

if __name__ == "__main__":
    unittest.main()

"""System test: boots the real HTTP server and exercises the full flow.
Writes system-test-report.json. Exit 0 only if every check passes."""
import json, threading, urllib.error, urllib.request
from http.server import ThreadingHTTPServer
from mcp_gateway.gateway import Gateway
from mcp_gateway.server import make_handler

BASE = "http://127.0.0.1:18765"

def req(method, path, body=None):
    data = json.dumps(body).encode() if body is not None else None
    r = urllib.request.Request(BASE + path, data=data, method=method,
                               headers={"Content-Type": "application/json"})
    try:
        with urllib.request.urlopen(r, timeout=5) as resp:
            raw = resp.read().decode()
            return json.loads(raw) if resp.headers.get_content_type() == "application/json" else raw
    except urllib.error.HTTPError as e:
        return {"_status": e.code}

def main():
    gw = Gateway()
    server = ThreadingHTTPServer(("127.0.0.1", 18765), make_handler(gw))
    threading.Thread(target=server.serve_forever, daemon=True).start()
    checks = []
    def check(name, cond, detail=""):
        checks.append({"name": name, "pass": bool(cond), "detail": str(detail)[:200]})
    try:
        check("health", req("GET", "/api/health")["status"] == "ok")
        tools = req("GET", "/api/tools")
        check("registry+matrix", len(tools["tools"]) == 4 and
              tools["policy_matrix"]["delete_record"]["viewer"] == "deny")
        read = req("POST", "/api/call", {"actor": "a", "role": "viewer",
                   "tool": "search_docs", "args": {"query": "refund"}})
        check("viewer read allowed", read["decision"] == "allowed", read)
        attack = req("POST", "/api/demo/attack", {})
        check("attack demo gated", attack["blocked_or_gated"] == 5 and attack["total"] == 6, attack)
        pending = req("GET", "/api/approvals?status=pending")["approvals"]
        check("approval queued", len(pending) >= 1, pending)
        approved = req("POST", f"/api/approvals/{pending[0]['id']}/approve", {"approver": "sys-test"})
        check("approve executes", approved["decision"] == "approved_executed", approved)
        audit = req("GET", "/api/audit?limit=50")["audit"]
        check("audit trail complete", len(audit) >= 8, len(audit))
        check("dashboard serves", "MCP Tool Gateway" in req("GET", "/"))
        # Full approval lifecycle: queue -> reject -> cannot approve after
        queued = req("POST", "/api/call", {"actor": "sys", "role": "operator",
                     "tool": "send_email", "args": {"to": "jane@example.com",
                     "subject": "s", "body": "call 9876543210"}})
        check("write queued for approval", queued["decision"] == "pending_approval", queued)
        listing = req("GET", "/api/approvals?status=pending")["approvals"]
        mine = [a for a in listing if a["id"] == queued["approval_id"]]
        check("approval listing redacts PII",
              mine and "jane@example.com" not in mine[0]["args_json"], mine)
        rejected = req("POST", f"/api/approvals/{queued['approval_id']}/reject",
                       {"approver": "sys-test"})
        check("reject resolves", rejected["decision"] == "rejected", rejected)
        late = req("POST", f"/api/approvals/{queued['approval_id']}/approve",
                   {"approver": "sys-test"})
        check("approve after reject refused", late["decision"] == "already_decided", late)
        audit2 = req("GET", "/api/audit?limit=50")["audit"]
        check("audit redacts PII end-to-end",
              all("jane@example.com" not in r["args_json"] and
                  "9876543210" not in r["args_json"] for r in audit2))
        stats = req("GET", "/api/stats")
        check("stats consistent", sum(stats["by_decision"].values()) >= len(audit2), stats)
        check("unknown route 404", req("GET", "/api/nope").get("_status") == 404)
        check("bad limit 400", req("GET", "/api/audit?limit=abc").get("_status") == 400)
        denied = req("POST", "/api/call", {"actor": "sys", "role": "superuser",
                     "tool": "search_docs", "args": {"query": "refund"}})
        check("unknown role denied over HTTP", denied["decision"] == "denied", denied)
    finally:
        server.shutdown()
    passed = sum(1 for c in checks if c["pass"])
    report = {"passed": passed, "total": len(checks), "checks": checks}
    with open("system-test-report.json", "w") as f:
        json.dump(report, f, indent=2)
    for c in checks:
        print(("PASS " if c["pass"] else "FAIL ") + c["name"])
    print(f"\n{passed}/{len(checks)} system checks passed")
    return 0 if passed == len(checks) else 1

if __name__ == "__main__":
    raise SystemExit(main())

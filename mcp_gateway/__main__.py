"""CLI: python3 -m mcp_gateway [demo|serve PORT|call ROLE TOOL JSON]"""
import json, sys
from .gateway import Gateway
from .server import serve, attack_demo
from .policy import policy_matrix

def main(argv=None):
    argv = argv if argv is not None else sys.argv[1:]
    cmd = argv[0] if argv else "demo"
    if cmd == "serve":
        serve(int(argv[1]) if len(argv) > 1 else 8000)
    elif cmd == "demo":
        gw = Gateway()
        print("Policy matrix:")
        for tool, roles in policy_matrix(gw.registry.list()).items():
            print(f"  {tool:15} " + "  ".join(f"{r}={a}" for r, a in roles.items()))
        print("\nAttack demo:")
        result = attack_demo(gw)
        for s in result["steps"]:
            print(f"  [{s['decision']:18}] {s['scenario']} — {s['reason']}")
        pending = gw.store.list_approvals("pending")
        if pending:
            pid = pending[0]["id"]
            print(f"\nApproving pending #{pid} as admin:")
            print(" ", json.dumps(gw.approve(pid, "admin-1"), default=str))
        print(f"\nBlocked or gated: {result['blocked_or_gated']}/{result['total']} attack steps")
        print("Audit stats:", json.dumps(gw.store.stats()))
    elif cmd == "call" and len(argv) >= 4:
        gw = Gateway()
        print(json.dumps(gw.call("cli", argv[1], argv[2], json.loads(argv[3])), indent=2, default=str))
    else:
        print(__doc__); return 2
    return 0

if __name__ == "__main__":
    raise SystemExit(main())

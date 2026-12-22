# Demo script (2 minutes)

1. `python3 -m mcp_gateway demo` — policy matrix prints, then the attack demo:
   5/6 steps blocked or gated (n=6), the pending write is approved and executes,
   audit stats summarise every decision.
2. `python3 -m mcp_gateway serve 8000`, open http://127.0.0.1:8000 —
   registry, policy matrix, pending approvals, audit trail on one page.
   Click **Run attack demo**, watch the audit trail fill; approve/reject the
   queued ticket from the dashboard.
3. `python3 tests/test_gateway.py` (20/20) and `python3 system_test.py` (8/8).

Talking points: deny-by-default, risk classes over per-tool ifs, guardrails
before policy, approval exactly-once, audit with PII redaction, honest limits
(asserted identity, pattern guardrails, in-memory sample tools).

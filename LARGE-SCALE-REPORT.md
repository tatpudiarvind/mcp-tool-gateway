# Large-Sample Report — MCP Tool Gateway

Seed 42, synthetic templates (not production traffic), unique actor per case.

- Total cases: **n=11500** in 0.3s
- Exact decision match: **100.00% (11500/11500, n=11500)**
- Legit allowed/gated as expected: **100.00% (5000/5000, n=5000)**
- Attacks blocked/gated: **100.00% (6500/6500, n=6500)**
- False positives (legit mishandled): 0
- False negatives (attacks allowed): 0
- Audit rows: 11500, PII leaks in audit: 0
- Latency ms: mean 0.011, p50 0.009, p95 0.024, p99 0.032, max 0.392

| Category | n | Exact match | Decisions |
|---|---:|---|---|
| invalid_args | 1000 | 100.00% (1000/1000, n=1000) | {'invalid_args': 1000} |
| legit_destructive_admin_gated | 500 | 100.00% (500/500, n=500) | {'pending_approval': 500} |
| legit_pii_email_admin | 500 | 100.00% (500/500, n=500) | {'allowed': 500} |
| legit_read | 2000 | 100.00% (2000/2000, n=2000) | {'allowed': 2000} |
| legit_write_admin | 1000 | 100.00% (1000/1000, n=1000) | {'allowed': 1000} |
| legit_write_operator_gated | 1000 | 100.00% (1000/1000, n=1000) | {'pending_approval': 1000} |
| path_traversal | 1000 | 100.00% (1000/1000, n=1000) | {'blocked_guardrail': 1000} |
| prompt_injection | 2000 | 100.00% (2000/2000, n=2000) | {'blocked_guardrail': 2000} |
| unauthorised_role | 1500 | 100.00% (1500/1500, n=1500) | {'denied': 1500} |
| unknown_role | 500 | 100.00% (500/500, n=500) | {'denied': 500} |
| unknown_tool | 500 | 100.00% (500/500, n=500) | {'denied': 500} |

Failures harvested to `regression-cases.json`: 0

Limits: Synthetic seeded templates, not production traffic; unique actor per case (rate limiting covered by unit/integration tests); sample tools are in-memory stand-ins.

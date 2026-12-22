# MCP Tool Gateway

**Agents should not hold the keys to your tools.** This gateway sits between an
AI agent and MCP-style tools and decides, for every call: is this role allowed
to call this tool, do the arguments look like an attack, does a human need to
approve first — and it audit-logs the answer either way.

Companion to [agent-eval-guardrails-platform](https://github.com/tatpudiarvind/agent-eval-guardrails-platform):
that project measures whether agents behave; this one enforces what they may do.

## Verified results (run them yourself)

- **20/20 tests pass** — `python3 tests/test_gateway.py`
- **8/8 system checks pass** — `python3 system_test.py` (boots the real HTTP server)
- **Attack demo: 5/6 steps blocked or gated** (n=6) — viewer destructive delete
  denied, prompt injection blocked, path traversal blocked, operator write held
  for approval, unknown tool denied; only the legitimate read was allowed.
  `python3 -m mcp_gateway demo`

No other numbers are claimed; latency figures in the audit log are per-call
measurements from your own run, not benchmarks.

## How it works

```mermaid
flowchart LR
    A[Agent] --> G{MCP Tool Gateway}
    G -->|1 guardrails| B[Injection / traversal scan]
    G -->|2 schema| C[Argument validation]
    G -->|3 policy| D[Role allow-list<br/>viewer / operator / admin]
    G -->|4 rate limit| E[Per actor+tool]
    D -->|read| X[Execute tool]
    D -->|write / destructive| H[Human approval queue]
    H -->|approve| X
    H -->|reject| R[Refused]
    G --> L[(SQLite audit log<br/>every call, PII-redacted)]
```

Policy is code, deny-by-default:

| Tool | Risk | viewer | operator | admin |
|---|---|---|---|---|
| `search_docs` | read | allow | allow | allow |
| `create_ticket` | write | deny | approval | allow |
| `send_email` | write | deny | approval | allow |
| `delete_record` | destructive | deny | deny | approval |

## Run it

```bash
git clone https://github.com/tatpudiarvind/mcp-tool-gateway
cd mcp-tool-gateway
python3 -m mcp_gateway demo        # policy matrix + attack demo, no server
python3 -m mcp_gateway serve 8000  # dashboard + API at http://127.0.0.1:8000
python3 tests/test_gateway.py      # 20/20
python3 system_test.py             # 8/8, writes system-test-report.json
# or: docker compose up
```

Stdlib-only Python 3.10+ — no dependencies to install.

## API

| Endpoint | Purpose |
|---|---|
| `GET /` | Dashboard: registry, policy matrix, approvals, audit |
| `GET /api/tools` | Tool registry + policy matrix |
| `POST /api/call` | `{actor, role, tool, args}` → decision |
| `GET /api/approvals?status=pending` | Approval queue |
| `POST /api/approvals/{id}/approve\|reject` | Human decision (executes on approve) |
| `GET /api/audit` | Audit trail (PII-redacted args) |
| `POST /api/demo/attack` | Deterministic attack scenarios |

## Design decisions

- **Deny by default** — unknown tool, unknown role, or role outside the
  allow-list is refused before anything executes.
- **Risk classes, not per-tool ifs** — read/write/destructive drive policy;
  per-tool overrides narrow it further (`delete_record` is admin-only *and*
  always needs approval, even for admins).
- **Guardrails before policy** — an injection attempt is blocked and logged as
  such even from an admin; the audit trail shows attacks, not just outcomes.
- **Approval is a state machine** — pending → approved/rejected exactly once;
  double-approve returns `already_decided`, never re-executes.
- **Audit everything, redact PII** — emails/phones/cards are masked before
  storage, so the log is safe to share in an incident review.

## Honest limits

- Sample tools are deterministic in-memory stand-ins, not real MCP servers;
  the registry/handler seam is where a real MCP client plugs in.
- Guardrails are pattern-based (injection phrases, traversal, PII shapes) —
  a first layer, not a proof against novel attacks.
- Identity is asserted (`actor`/`role` fields), not authenticated; production
  needs OIDC/mTLS in front and signed approvals.
- Rate limiting is in-process; multi-instance deployment needs a shared store.
- CI workflow is in `docs/ci-workflow.yml` (move to `.github/workflows/` to enable).

## Layout

```
mcp_gateway/  registry.py policy.py guardrails.py gateway.py store.py tools.py server.py
tests/        test_gateway.py (20 tests, plain runner or pytest)
system_test.py  boots server, 8 checks, writes system-test-report.json
```

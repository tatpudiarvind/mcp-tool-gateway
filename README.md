# MCP Tool Gateway

**Agents should not hold the keys to your tools.** This gateway sits between an
AI agent and MCP-style tools and decides, for every call: is this role allowed
to call this tool, do the arguments look like an attack, does a human need to
approve first — and it audit-logs the answer either way.

Companion to [agent-eval-guardrails-platform](https://github.com/tatpudiarvind/agent-eval-guardrails-platform):
that project measures whether agents behave; this one enforces what they may do.

## Verified results (run them yourself)

- **76/76 unit+integration tests pass** (59 unit, 17 integration) —
  `python3 tests/run_all.py`; original 20-test suite also passes —
  `python3 tests/test_gateway.py`
- **17/17 system checks pass** — `python3 system_test.py` (boots the real HTTP server)
- **Large-sample: 11,500/11,500 exact decision match (100%, n=11,500)** —
  legit allowed/gated as expected 5,000/5,000 (n=5,000), attacks
  blocked/gated 6,500/6,500 (n=6,500), 0 false positives, 0 false negatives,
  0 PII leaks across 11,500 audit rows, p95 latency 0.024 ms —
  `python3 large_scale_eval.py` (seed 42; also clean on seed 7).
  Synthetic seeded templates, not production traffic — see
  [LARGE-SCALE-REPORT.md](LARGE-SCALE-REPORT.md).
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
python3 tests/run_all.py           # 76/76 unit+integration
python3 system_test.py             # 17/17, writes system-test-report.json
python3 large_scale_eval.py        # 11,500 cases, writes LARGE-SCALE-REPORT.md
# or: docker compose up
```

Stdlib-only Python 3.10+ — no dependencies to install.

## API

| Endpoint | Purpose |
|---|---|
| `GET /` | Dashboard: registry, policy matrix, approvals, audit |
| `GET /api/tools` | Tool registry + policy matrix |
| `POST /api/call` | `{actor, role, tool, args, idempotency_key?}` → decision (key also via `Idempotency-Key` header) |
| `GET /api/approvals?status=pending` | Approval queue |
| `POST /api/approvals/{id}/approve\|reject` | Human decision (executes on approve) |
| `GET /api/audit` | Audit trail (PII-redacted args) |
| `POST /api/demo/attack` | Deterministic attack scenarios |

## Test infrastructure

Four layers, all stdlib (no pytest required), each runnable alone:

| Layer | Command | Covers |
|---|---|---|
| Unit (59) | `python3 -m unittest discover -s tests/unit -t .` | Exhaustive role×risk×override policy matrix, guardrail evasion variants (whitespace/URL-encoding/case), benign false positives, PII redaction shapes, schema boundaries (incl. bool≠integer), rate-limiter windows/isolation/concurrency, approval state machine + exactly-once under 20-thread contention, idempotency-key replay/conflict/scope/concurrency/persistence |
| Integration (17) | `python3 -m unittest discover -s tests/integration -t .` | Gateway+SQLite flows, every decision type audited, approval executes original args while audit/API stay redacted, handler-error auditing, store persistence across reopen, full HTTP API incl. 400/404 handling |
| System (17 checks) | `python3 system_test.py` | Boots the real server; health, registry, attack demo, approval lifecycle over HTTP, audit redaction end-to-end |
| Large-sample (n=11,500) | `python3 large_scale_eval.py` | Seeded synthetic cases: 5,000 legit (reads, admin writes, operator-gated writes, admin-gated destructive, PII emails) + 6,500 attacks/invalid (injection mutations, traversal, unauthorised role, unknown tool/role, invalid args). Confusion-style report with n beside every rate, per-category breakdown, latency percentiles; mismatches harvested to `regression-cases.json` |

The large-sample harness found its value before it ran: probing for it
exposed whitespace/URL-encoded injection bypasses, grouped-phone PII leaks,
approvals executing redacted arguments, and handler crashes escaping audit —
all fixed and regression-tested (see git history).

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
- **Idempotency keys for retries** — approval exactly-once stops the same
  approval being decided twice; an optional `idempotency_key` (scoped to
  actor+tool, fingerprinted on role+args, persisted in SQLite) stops the
  same logical call — client retry, timeout, agent re-plan — becoming a
  second execution or a second approval. A retry replays the original
  outcome (including the final approved/rejected result) with
  `idempotent_replay: true` and is audited as a replay, not an execution;
  the same key with different args is `idempotency_conflict`.
  Pre-execution rejections don't consume the key.
- **Audit everything, redact PII** — emails/phones/cards are masked before
  storage, so the log is safe to share in an incident review.

## Honest limits

- Sample tools are deterministic in-memory stand-ins, not real MCP servers;
  the registry/handler seam is where a real MCP client plugs in.
- Guardrails are pattern-based (injection phrases, traversal, PII shapes) —
  a first layer, not a proof against novel attacks.
- Identity is asserted (`actor`/`role` fields), not authenticated; production
  needs OIDC/mTLS in front and signed approvals.
- Rate limiting is in-process, and keyed calls serialise on an in-process
  lock; multi-instance deployment needs a shared store / distributed lock
  (the idempotency records themselves are already in SQLite).
- Idempotency keys never expire in this demo; production needs a TTL, and
  stored replay results need the same at-rest protection as approval args.
- Pending-approval rows store original arguments (execution must not run on
  redacted values); audit rows and API listings are redacted, but the
  approvals table itself needs access control / encryption at rest in production.
- Large-sample numbers are synthetic seeded templates with a unique actor
  per case (rate limiting measured separately) — confidence in the decision
  logic, not a claim about real-world attack distribution.
- CI workflow is in `docs/ci-workflow.yml` (move to `.github/workflows/` to enable).

## Layout

```
mcp_gateway/  registry.py policy.py guardrails.py gateway.py store.py tools.py server.py
tests/        unit/ (59) integration/ (17) run_all.py test_gateway.py (20)
system_test.py       boots server, 17 checks, writes system-test-report.json
large_scale_eval.py  11,500 seeded cases -> LARGE-SCALE-REPORT.md + regression-cases.json
```

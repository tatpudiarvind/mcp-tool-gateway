# Architecture

## Problem
An agent with direct tool access is one prompt injection away from deleting
records or emailing customers. Enterprises need a choke point where identity,
policy, human approval and audit live — independent of which model or agent
framework made the call.

## Decision pipeline (gateway.py, in order)
1. **Guardrails** (`guardrails.py`) — recursive scan of argument strings for
   injection patterns and path traversal; block + audit.
2. **Schema** (`registry.py`) — required fields, primitive types, maxLength,
   no unexpected arguments.
3. **Policy** (`policy.py`) — role × risk-class allow-list with per-tool
   overrides; destructive always needs approval, write needs approval for
   non-admins, read executes.
4. **Rate limit** — sliding window per (actor, tool), per-tool limits.
5. **Execute or queue** — allowed calls run the handler; gated calls enter the
   SQLite approval queue and execute only on approve, exactly once.

Every branch writes an audit row: actor, role, tool, decision, reason,
PII-redacted args, result summary, latency.

## Components
- `registry.py` — MCP-style tool definitions (name, description, JSON-schema
  inputs, risk class) + validation.
- `policy.py` — policy as code + `policy_matrix()` for UI/docs.
- `guardrails.py` — injection/traversal patterns, PII redaction.
- `store.py` — SQLite audit + approvals (thread-safe, single file).
- `tools.py` — deterministic sample tools: `search_docs` (read),
  `create_ticket`/`send_email` (write), `delete_record` (destructive).
- `server.py` — stdlib HTTP API + dashboard; `__main__.py` — CLI demo/serve/call.

## Threat model covered
Unauthorised role escalation, prompt injection via tool arguments, path
traversal, runaway agent loops (rate limit), silent destructive actions
(approval + audit), PII leakage into logs (redaction).

## Not covered (see README honest limits)
Authentication of actor/role, real MCP transport, semantic injection
detection, distributed rate limiting, signed/non-repudiable approvals.

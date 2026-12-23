"""Gateway core: guardrails -> schema -> idempotency -> policy -> rate limit
-> execute/approve. Every outcome is audit-logged with PII-redacted arguments.

Idempotency: a caller may pass an idempotency_key (scoped to actor+tool).
The first call that reaches execution or the approval queue records its
outcome; a retry with the same key and same role+args replays that outcome
without re-executing or creating a second approval. The same key with
different role/args is a conflict. Pre-execution rejections (guardrail,
schema, policy deny, rate limit) do not consume the key, so a corrected
retry can still proceed. Unkeyed calls behave exactly as before."""
from __future__ import annotations
import hashlib
import json
import threading
import time
from collections import defaultdict, deque
from typing import Any
from .registry import Registry
from .policy import decide
from .guardrails import scan_args, redact_obj
from .store import Store
from .tools import build_registry

class RateLimiter:
    def __init__(self, clock=time.time):
        self._hits: dict[tuple[str, str], deque] = defaultdict(deque)
        self._clock = clock
        self._lock = threading.Lock()

    def allow(self, actor: str, tool: str, limit_per_minute: int) -> bool:
        with self._lock:
            now = self._clock()
            q = self._hits[(actor, tool)]
            while q and q[0] <= now - 60:
                q.popleft()
            if len(q) >= limit_per_minute:
                return False
            q.append(now)
            return True

class Gateway:
    def __init__(self, registry: Registry | None = None, store: Store | None = None):
        self.registry = registry or build_registry()
        self.store = store or Store(":memory:")
        self.limiter = RateLimiter()
        # Serialises keyed calls end-to-end so concurrent retries with the
        # same key cannot both pass the replay check and execute twice.
        # (Single-process, like the rate limiter; see README honest limits.)
        self._idem_lock = threading.Lock()

    def call(self, actor: str, role: str, tool_name: str,
             args: dict[str, Any] | None = None,
             idempotency_key: str | None = None) -> dict[str, Any]:
        if idempotency_key is None:
            return self._call(actor, role, tool_name, args, None)
        with self._idem_lock:
            return self._call(actor, role, tool_name, args, idempotency_key)

    def _call(self, actor, role, tool_name, args, idempotency_key):
        start = time.perf_counter()
        if args is None:
            args = {}
        tool = self.registry.get(tool_name) if isinstance(tool_name, str) else None

        def finish(decision, reason, result=None, approval_id=None, extra=None,
                   audit_decision=None):
            latency = (time.perf_counter() - start) * 1000
            self.store.audit(actor, role, tool_name, audit_decision or decision, reason,
                             redact_obj(args), redact_obj(result) if result else "",
                             round(latency, 3))
            out = {"decision": decision, "reason": reason, "tool": tool_name,
                   "latency_ms": round(latency, 3)}
            if result is not None:
                out["result"] = result
            if approval_id is not None:
                out["approval_id"] = approval_id
            if extra:
                out.update(extra)
            return out

        def record(decision, reason, result=None, approval_id=None):
            if fingerprint is not None:
                self.store.put_idempotency(actor, tool_name, idempotency_key,
                                           fingerprint, decision, reason,
                                           result=result, approval_id=approval_id)

        fingerprint = None
        if idempotency_key is not None:
            if not isinstance(idempotency_key, str) or not 1 <= len(idempotency_key) <= 128:
                return finish("invalid_args",
                              "idempotency_key must be a string of 1-128 characters")
        if not isinstance(args, dict):
            return finish("invalid_args", "args must be an object")
        violations = scan_args(args)
        if violations:
            return finish("blocked_guardrail", "; ".join(violations))
        if tool is None:
            return finish("denied", "unknown tool")
        errors = self.registry.validate_args(tool, args)
        if errors:
            return finish("invalid_args", "; ".join(errors))
        if idempotency_key is not None:
            fingerprint = hashlib.sha256(json.dumps(
                {"role": role, "args": args}, sort_keys=True,
                default=str).encode()).hexdigest()
            prior = self.store.get_idempotency(actor, tool_name, idempotency_key)
            if prior is not None:
                if prior["fingerprint"] != fingerprint:
                    return finish("idempotency_conflict",
                                  "idempotency_key already used with different role/args")
                result = (json.loads(prior["result_json"])
                          if prior["result_json"] is not None else None)
                # Response replays the original outcome verbatim; the audit
                # trail records it as a replay, not a second execution.
                return finish(prior["decision"], prior["reason"],
                              result=result, approval_id=prior["approval_id"],
                              extra={"idempotent_replay": True},
                              audit_decision="idempotent_replay")
        decision = decide(role, tool)
        if decision.action == "deny":
            return finish("denied", decision.reason)
        if not self.limiter.allow(actor, tool_name, tool.rate_limit_per_minute):
            return finish("rate_limited",
                          f"limit {tool.rate_limit_per_minute}/min for {actor} on {tool_name}")
        if decision.action == "approval_required":
            approval_id = self.store.create_approval(actor, role, tool_name, args)
            record("pending_approval", decision.reason, approval_id=approval_id)
            return finish("pending_approval", decision.reason, approval_id=approval_id)
        try:
            result = self._execute(tool, args)
        except Exception as exc:  # handler failure is an outcome, audit it
            # Recorded too: the handler may have partially acted, so a
            # retry with the same key must not silently re-execute.
            reason = f"tool handler failed: {type(exc).__name__}: {exc}"
            record("error", reason)
            return finish("error", reason)
        record("allowed", decision.reason, result=result)
        return finish("allowed", decision.reason, result=result)

    def _execute(self, tool, args):
        return tool.handler(args)

    def approve(self, approval_id: int, approver: str) -> dict[str, Any]:
        return self._resolve(approval_id, approver, approve=True)

    def reject(self, approval_id: int, approver: str) -> dict[str, Any]:
        return self._resolve(approval_id, approver, approve=False)

    def _resolve(self, approval_id, approver, approve):
        row = self.store.get_approval(approval_id)
        if row is None:
            return {"decision": "not_found", "approval_id": approval_id}
        if row["status"] != "pending":
            return {"decision": "already_decided", "status": row["status"],
                    "approval_id": approval_id}
        status = "approved" if approve else "rejected"
        if not self.store.decide_approval(approval_id, status, approver):
            return {"decision": "already_decided", "approval_id": approval_id}
        args = json.loads(row["args_json"])
        if not approve:
            self.store.update_idempotency_by_approval(
                approval_id, "rejected", f"rejected by {approver}")
            self.store.audit(row["actor"], row["role"], row["tool"], "rejected",
                             f"rejected by {approver}", redact_obj(args), "", 0)
            return {"decision": "rejected", "approval_id": approval_id, "tool": row["tool"]}
        tool = self.registry.get(row["tool"])
        start = time.perf_counter()
        if tool is None:
            self.store.audit(row["actor"], row["role"], row["tool"], "error",
                             "tool no longer registered", redact_obj(args), "", 0)
            return {"decision": "error", "approval_id": approval_id, "tool": row["tool"],
                    "reason": "tool no longer registered"}
        try:
            result = self._execute(tool, args)
        except Exception as exc:
            self.store.audit(row["actor"], row["role"], row["tool"], "error",
                             f"tool handler failed: {type(exc).__name__}: {exc}",
                             redact_obj(args), "", 0)
            return {"decision": "error", "approval_id": approval_id, "tool": row["tool"],
                    "reason": f"tool handler failed: {type(exc).__name__}"}
        latency = round((time.perf_counter() - start) * 1000, 3)
        self.store.update_idempotency_by_approval(
            approval_id, "approved_executed", f"approved by {approver}", result=result)
        self.store.audit(row["actor"], row["role"], row["tool"], "approved_executed",
                         f"approved by {approver}", redact_obj(args), redact_obj(result), latency)
        return {"decision": "approved_executed", "approval_id": approval_id,
                "tool": row["tool"], "result": result, "latency_ms": latency}

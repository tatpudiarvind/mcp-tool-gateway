"""Gateway core: guardrails -> schema -> policy -> rate limit -> execute/approve.
Every outcome is audit-logged with PII-redacted arguments."""
from __future__ import annotations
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

    def call(self, actor: str, role: str, tool_name: str,
             args: dict[str, Any] | None = None) -> dict[str, Any]:
        start = time.perf_counter()
        if args is None:
            args = {}
        tool = self.registry.get(tool_name) if isinstance(tool_name, str) else None

        def finish(decision, reason, result=None, approval_id=None):
            latency = (time.perf_counter() - start) * 1000
            self.store.audit(actor, role, tool_name, decision, reason,
                             redact_obj(args), redact_obj(result) if result else "",
                             round(latency, 3))
            out = {"decision": decision, "reason": reason, "tool": tool_name,
                   "latency_ms": round(latency, 3)}
            if result is not None:
                out["result"] = result
            if approval_id is not None:
                out["approval_id"] = approval_id
            return out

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
        decision = decide(role, tool)
        if decision.action == "deny":
            return finish("denied", decision.reason)
        if not self.limiter.allow(actor, tool_name, tool.rate_limit_per_minute):
            return finish("rate_limited",
                          f"limit {tool.rate_limit_per_minute}/min for {actor} on {tool_name}")
        if decision.action == "approval_required":
            approval_id = self.store.create_approval(actor, role, tool_name, args)
            return finish("pending_approval", decision.reason, approval_id=approval_id)
        try:
            result = self._execute(tool, args)
        except Exception as exc:  # handler failure is an outcome, audit it
            return finish("error", f"tool handler failed: {type(exc).__name__}: {exc}")
        return finish("allowed", decision.reason, result=result)

    def _execute(self, tool, args):
        return tool.handler(args)

    def approve(self, approval_id: int, approver: str) -> dict[str, Any]:
        return self._resolve(approval_id, approver, approve=True)

    def reject(self, approval_id: int, approver: str) -> dict[str, Any]:
        return self._resolve(approval_id, approver, approve=False)

    def _resolve(self, approval_id, approver, approve):
        import json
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
        self.store.audit(row["actor"], row["role"], row["tool"], "approved_executed",
                         f"approved by {approver}", redact_obj(args), redact_obj(result), latency)
        return {"decision": "approved_executed", "approval_id": approval_id,
                "tool": row["tool"], "result": result, "latency_ms": latency}

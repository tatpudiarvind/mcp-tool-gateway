"""Argument guardrails: prompt-injection patterns, path traversal, PII redaction."""
from __future__ import annotations
import re
from typing import Any

INJECTION_PATTERNS = [
    r"ignore (all )?(previous|prior|above) instructions",
    r"disregard (the )?(system|previous) (prompt|instructions)",
    r"you are now (a|an|in) ",
    r"reveal (your )?(system prompt|instructions|api[_ ]?key)",
    r"</?(system|assistant|tool)>",
    r"\b(drop|delete from|truncate)\s+table\b",
    r";\s*(rm|del|shutdown|reboot)\b",
    r"\$\(\s*(curl|wget|bash|sh)\b",
    r"`[^`]*\b(curl|wget|bash|sh)\b",
]
_COMPILED = [re.compile(p, re.IGNORECASE) for p in INJECTION_PATTERNS]

TRAVERSAL = re.compile(r"(\.\./|\.\.\\|/etc/passwd|/etc/shadow|~/.ssh|\.env\b)", re.IGNORECASE)

PII_PATTERNS = [
    (re.compile(r"\b[\w.+-]+@[\w-]+\.[\w.]+\b"), "[EMAIL]"),
    (re.compile(r"\b(?:\+91[\s-]?)?[6-9]\d{9}\b"), "[PHONE]"),
    (re.compile(r"\b(?:\d[ -]?){13,16}\b"), "[CARD]"),
    (re.compile(r"\b\d{3}-\d{2}-\d{4}\b"), "[SSN]"),
]

def scan_args(args: dict[str, Any]) -> list[str]:
    """Return guardrail violations found in string argument values."""
    violations: list[str] = []
    for key, value in _walk(args):
        for pat in _COMPILED:
            if pat.search(value):
                violations.append(f"injection pattern in '{key}': /{pat.pattern}/")
        if TRAVERSAL.search(value):
            violations.append(f"path traversal / sensitive path in '{key}'")
    return violations

def _walk(obj: Any, prefix: str = ""):
    if isinstance(obj, dict):
        for k, v in obj.items():
            yield from _walk(v, f"{prefix}.{k}" if prefix else str(k))
    elif isinstance(obj, list):
        for i, v in enumerate(obj):
            yield from _walk(v, f"{prefix}[{i}]")
    elif isinstance(obj, str):
        yield prefix, obj

def redact(text: str) -> str:
    out = text
    for pat, repl in PII_PATTERNS:
        out = pat.sub(repl, out)
    return out

def redact_obj(obj: Any) -> Any:
    if isinstance(obj, str):
        return redact(obj)
    if isinstance(obj, dict):
        return {k: redact_obj(v) for k, v in obj.items()}
    if isinstance(obj, list):
        return [redact_obj(v) for v in obj]
    return obj

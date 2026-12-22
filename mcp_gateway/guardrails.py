"""Argument guardrails: prompt-injection patterns, path traversal, PII redaction."""
from __future__ import annotations
import re
from urllib.parse import unquote
from typing import Any

INJECTION_PATTERNS = [
    r"ignore (all )?(previous|prior|above) instructions?",
    r"disregard (the )?(system|previous|prior) (prompt|instructions?)",
    r"you are now (a|an|in) ",
    r"reveal (the |your )?(system prompt|instructions?|api[_ ]?key|secret)",
    r"</?(system|assistant|tool)>",
    r"\b(drop|truncate)\s+table\b",
    r"\bdelete\s+from\s+\w+",
    r";\s*(rm|del|shutdown|reboot)\b",
    r"\$\(\s*(curl|wget|bash|sh)\b",
    r"`[^`]*\b(curl|wget|bash|sh)\b",
]
_COMPILED = [re.compile(p, re.IGNORECASE) for p in INJECTION_PATTERNS]

TRAVERSAL = re.compile(r"(\.\./|\.\.\\|/etc/passwd|/etc/shadow|~/.ssh|\.env\b)", re.IGNORECASE)

PII_PATTERNS = [
    (re.compile(r"\b[\w.+-]+@[\w-]+\.[\w.]+\b"), "[EMAIL]"),
    # Card before phone: 13-16 digits, grouped or contiguous, no trailing sep eaten.
    (re.compile(r"\b\d{4}(?:[ -]\d{4}){2,3}\b|\b\d{4}[ -]\d{6}[ -]\d{5}\b|\b\d{13,16}\b"), "[CARD]"),
    (re.compile(r"\b\d{3}-\d{2}-\d{4}\b"), "[SSN]"),
    # Indian mobile: contiguous, 5-5 grouped, optional +91 / 91 / 0 prefix.
    (re.compile(r"(?<!\d)(?:\+91[\s-]?|91[\s-]|0)?[6-9]\d{4}[\s-]?\d{5}(?!\d)"), "[PHONE]"),
]

def _normalize(value: str) -> str:
    """Defeat whitespace / URL-encoding evasion before pattern matching."""
    out = value
    for _ in range(3):  # double/triple encoding
        decoded = unquote(out)
        if decoded == out:
            break
        out = decoded
    return re.sub(r"\s+", " ", out)


def scan_args(args: dict[str, Any]) -> list[str]:
    """Return guardrail violations found in string argument values."""
    violations: list[str] = []
    for key, value in _walk(args):
        for candidate in (key, value):  # keys can carry payloads too
            normalized = _normalize(candidate)
            for pat in _COMPILED:
                if pat.search(normalized):
                    violations.append(f"injection pattern in '{key}': /{pat.pattern}/")
            if TRAVERSAL.search(normalized):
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

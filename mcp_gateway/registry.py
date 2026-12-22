"""Tool registry: MCP-style tool definitions with schemas and risk classes."""
from __future__ import annotations
from dataclasses import dataclass, field, asdict
from typing import Any, Callable

RISK_READ = "read"
RISK_WRITE = "write"
RISK_DESTRUCTIVE = "destructive"
RISKS = (RISK_READ, RISK_WRITE, RISK_DESTRUCTIVE)

@dataclass
class Tool:
    name: str
    description: str
    risk: str
    input_schema: dict[str, Any]
    handler: Callable[[dict[str, Any]], Any] = field(repr=False, default=None)
    rate_limit_per_minute: int = 60

    def public(self) -> dict[str, Any]:
        d = asdict(self)
        d.pop("handler", None)
        return d

class Registry:
    def __init__(self) -> None:
        self._tools: dict[str, Tool] = {}

    def register(self, tool: Tool) -> Tool:
        if tool.risk not in RISKS:
            raise ValueError(f"unknown risk class: {tool.risk}")
        if tool.name in self._tools:
            raise ValueError(f"duplicate tool: {tool.name}")
        self._tools[tool.name] = tool
        return tool

    def get(self, name: str) -> Tool | None:
        return self._tools.get(name)

    def list(self) -> list[Tool]:
        return [self._tools[k] for k in sorted(self._tools)]

    def validate_args(self, tool: Tool, args: dict[str, Any]) -> list[str]:
        """Minimal JSON-Schema-style validation: required + primitive types."""
        errors: list[str] = []
        schema = tool.input_schema or {}
        props: dict[str, Any] = schema.get("properties", {})
        for req in schema.get("required", []):
            if req not in args or args[req] in (None, ""):
                errors.append(f"missing required argument: {req}")
        type_map = {"string": str, "number": (int, float), "integer": int,
                    "boolean": bool, "object": dict, "array": list}
        for key, value in args.items():
            spec = props.get(key)
            if spec is None:
                if schema.get("additionalProperties") is False:
                    errors.append(f"unexpected argument: {key}")
                continue
            expected = type_map.get(spec.get("type", ""))
            # bool is an int subclass in Python; it is not a valid integer/number.
            if expected and (not isinstance(value, expected)
                             or (isinstance(value, bool) and spec.get("type") in ("integer", "number"))):
                errors.append(f"argument {key} must be {spec['type']}")
            if isinstance(value, str) and "maxLength" in spec and len(value) > spec["maxLength"]:
                errors.append(f"argument {key} exceeds maxLength {spec['maxLength']}")
        return errors

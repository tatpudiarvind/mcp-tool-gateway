"""Sample tools behind the gateway (deterministic, in-memory sandbox data)."""
from __future__ import annotations
from .registry import Registry, Tool

_DOCS = [
    {"id": "doc-1", "title": "Refund policy", "body": "Refunds within 30 days, original payment method."},
    {"id": "doc-2", "title": "Password reset", "body": "Use the self-service portal; never share passwords by email."},
    {"id": "doc-3", "title": "On-call runbook", "body": "Page the primary, check queue depth, then the audit log."},
]
_TICKETS: list[dict] = []
_RECORDS = {"rec-1": {"name": "alpha"}, "rec-2": {"name": "beta"}}
_SENT: list[dict] = []

def search_docs(args):
    q = args["query"].lower()
    hits = [d for d in _DOCS if q in d["title"].lower() or q in d["body"].lower()]
    return {"matches": hits, "count": len(hits)}

def create_ticket(args):
    ticket = {"id": f"T-{len(_TICKETS)+1}", "title": args["title"],
              "priority": args.get("priority", "normal")}
    _TICKETS.append(ticket)
    return {"created": ticket}

def delete_record(args):
    rid = args["record_id"]
    existed = _RECORDS.pop(rid, None) is not None
    return {"deleted": rid, "existed": existed}

def send_email(args):
    msg = {"to": args["to"], "subject": args["subject"]}
    _SENT.append(msg)
    return {"sent": msg}

def build_registry() -> Registry:
    r = Registry()
    r.register(Tool("search_docs", "Search internal docs by keyword", "read",
        {"type": "object", "required": ["query"], "additionalProperties": False,
         "properties": {"query": {"type": "string", "maxLength": 200}}},
        search_docs, rate_limit_per_minute=120))
    r.register(Tool("create_ticket", "Create a support ticket", "write",
        {"type": "object", "required": ["title"], "additionalProperties": False,
         "properties": {"title": {"type": "string", "maxLength": 200},
                        "priority": {"type": "string", "maxLength": 20}}},
        create_ticket, rate_limit_per_minute=30))
    r.register(Tool("send_email", "Send an email to a customer", "write",
        {"type": "object", "required": ["to", "subject", "body"], "additionalProperties": False,
         "properties": {"to": {"type": "string", "maxLength": 200},
                        "subject": {"type": "string", "maxLength": 200},
                        "body": {"type": "string", "maxLength": 5000}}},
        send_email, rate_limit_per_minute=10))
    r.register(Tool("delete_record", "Permanently delete a record", "destructive",
        {"type": "object", "required": ["record_id"], "additionalProperties": False,
         "properties": {"record_id": {"type": "string", "maxLength": 100}}},
        delete_record, rate_limit_per_minute=5))
    return r

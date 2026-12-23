"""SQLite audit log + approval queue. Every call is recorded, allowed or not."""
from __future__ import annotations
import json, sqlite3, threading, time
from typing import Any

SCHEMA = """
CREATE TABLE IF NOT EXISTS audit (
  id INTEGER PRIMARY KEY AUTOINCREMENT,
  ts REAL NOT NULL, actor TEXT, role TEXT, tool TEXT,
  decision TEXT, reason TEXT, args_json TEXT,
  result_summary TEXT, latency_ms REAL
);
CREATE TABLE IF NOT EXISTS approvals (
  id INTEGER PRIMARY KEY AUTOINCREMENT,
  ts REAL NOT NULL, actor TEXT, role TEXT, tool TEXT,
  args_json TEXT, status TEXT DEFAULT 'pending',
  decided_by TEXT, decided_ts REAL
);
CREATE TABLE IF NOT EXISTS idempotency_keys (
  actor TEXT NOT NULL, tool TEXT NOT NULL, key TEXT NOT NULL,
  fingerprint TEXT NOT NULL, decision TEXT NOT NULL, reason TEXT,
  result_json TEXT, approval_id INTEGER, ts REAL NOT NULL,
  PRIMARY KEY (actor, tool, key)
);
"""

class Store:
    def __init__(self, path: str = "mcp_gateway.db"):
        self._lock = threading.Lock()
        self._db = sqlite3.connect(path, check_same_thread=False)
        self._db.row_factory = sqlite3.Row
        with self._lock:
            self._db.executescript(SCHEMA)
            self._db.commit()

    def audit(self, actor, role, tool, decision, reason, args, result_summary, latency_ms):
        with self._lock:
            cur = self._db.execute(
                "INSERT INTO audit(ts,actor,role,tool,decision,reason,args_json,result_summary,latency_ms)"
                " VALUES(?,?,?,?,?,?,?,?,?)",
                (time.time(), actor, role, tool, decision, reason,
                 json.dumps(args, default=str)[:2000], str(result_summary)[:500], latency_ms))
            self._db.commit()
            return cur.lastrowid

    def create_approval(self, actor, role, tool, args) -> int:
        with self._lock:
            cur = self._db.execute(
                "INSERT INTO approvals(ts,actor,role,tool,args_json) VALUES(?,?,?,?,?)",
                (time.time(), actor, role, tool, json.dumps(args, default=str)))
            self._db.commit()
            return cur.lastrowid

    def get_approval(self, approval_id: int) -> dict[str, Any] | None:
        with self._lock:
            row = self._db.execute("SELECT * FROM approvals WHERE id=?", (approval_id,)).fetchone()
        return dict(row) if row else None

    def decide_approval(self, approval_id: int, status: str, decided_by: str) -> bool:
        with self._lock:
            cur = self._db.execute(
                "UPDATE approvals SET status=?, decided_by=?, decided_ts=? WHERE id=? AND status='pending'",
                (status, decided_by, time.time(), approval_id))
            self._db.commit()
            return cur.rowcount == 1

    def get_idempotency(self, actor, tool, key):
        with self._lock:
            row = self._db.execute(
                "SELECT * FROM idempotency_keys WHERE actor=? AND tool=? AND key=?",
                (actor, tool, key)).fetchone()
        return dict(row) if row else None

    def put_idempotency(self, actor, tool, key, fingerprint, decision, reason,
                        result=None, approval_id=None):
        with self._lock:
            self._db.execute(
                "INSERT OR REPLACE INTO idempotency_keys"
                "(actor,tool,key,fingerprint,decision,reason,result_json,approval_id,ts)"
                " VALUES(?,?,?,?,?,?,?,?,?)",
                (actor, tool, key, fingerprint, decision, reason,
                 json.dumps(result, default=str) if result is not None else None,
                 approval_id, time.time()))
            self._db.commit()

    def update_idempotency_by_approval(self, approval_id, decision, reason, result=None):
        with self._lock:
            self._db.execute(
                "UPDATE idempotency_keys SET decision=?, reason=?, result_json=? "
                "WHERE approval_id=?",
                (decision, reason,
                 json.dumps(result, default=str) if result is not None else None,
                 approval_id))
            self._db.commit()

    def list_approvals(self, status: str | None = None, limit: int = 50):
        q = "SELECT * FROM approvals"
        params: tuple = ()
        if status:
            q += " WHERE status=?"; params = (status,)
        q += " ORDER BY id DESC LIMIT ?"; params += (limit,)
        with self._lock:
            return [dict(r) for r in self._db.execute(q, params).fetchall()]

    def list_audit(self, limit: int = 50):
        with self._lock:
            return [dict(r) for r in self._db.execute(
                "SELECT * FROM audit ORDER BY id DESC LIMIT ?", (limit,)).fetchall()]

    def stats(self) -> dict[str, Any]:
        with self._lock:
            rows = self._db.execute(
                "SELECT decision, COUNT(*) c FROM audit GROUP BY decision").fetchall()
            pending = self._db.execute(
                "SELECT COUNT(*) c FROM approvals WHERE status='pending'").fetchone()["c"]
        return {"by_decision": {r["decision"]: r["c"] for r in rows},
                "pending_approvals": pending}

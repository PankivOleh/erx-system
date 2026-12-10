"""Журнал аудиту з ланцюжком хешів (tamper-evident, append-only)."""
import hashlib
import json
import sqlite3
from datetime import datetime, timezone

GENESIS = "0" * 64
FIELDS = ("ts", "event_type", "user_id", "role", "org_id", "prescription_id",
          "patient_ref", "result", "reason", "ip")


def now_iso() -> str:
    return datetime.now(timezone.utc).isoformat(timespec="seconds")


def pseudonymize(patient_id: str | None) -> str | None:
    """Псевдонім пацієнта для журналу: адміністратор DG не бачить реальний ID."""
    if not patient_id:
        return None
    return "P-" + hashlib.sha256(("erx-pseudo:" + patient_id).encode()).hexdigest()[:10]


def _digest(prev_hash: str, record: dict) -> str:
    payload = json.dumps({k: record.get(k) for k in FIELDS}, ensure_ascii=False, sort_keys=True)
    return hashlib.sha256((prev_hash + payload).encode()).hexdigest()


def log_event(conn: sqlite3.Connection, event_type: str, *, user: dict | None = None,
              prescription_id: str | None = None, patient_id: str | None = None,
              result: str = "success", reason: str | None = None, ip: str | None = None) -> None:
    record = {
        "ts": now_iso(),
        "event_type": event_type,
        "user_id": user["id"] if user else None,
        "role": user["role"] if user else None,
        "org_id": user.get("org_id") if user else None,
        "prescription_id": prescription_id,
        "patient_ref": pseudonymize(patient_id),
        "result": result,
        "reason": reason,
        "ip": ip,
    }
    conn.execute("BEGIN IMMEDIATE")
    try:
        row = conn.execute("SELECT hash FROM audit_log ORDER BY seq DESC LIMIT 1").fetchone()
        prev = row["hash"] if row else GENESIS
        record["prev_hash"] = prev
        record["hash"] = _digest(prev, record)
        cols = FIELDS + ("prev_hash", "hash")
        conn.execute(
            f"INSERT INTO audit_log ({','.join(cols)}) VALUES ({','.join('?' * len(cols))})",
            [record[c] for c in cols],
        )
        conn.execute("COMMIT")
    except Exception:
        conn.execute("ROLLBACK")
        raise


def verify_chain(conn: sqlite3.Connection) -> dict:
    prev = GENESIS
    count = 0
    for row in conn.execute("SELECT * FROM audit_log ORDER BY seq"):
        rec = dict(row)
        if rec["prev_hash"] != prev or _digest(prev, rec) != rec["hash"]:
            return {"valid": False, "broken_at_seq": rec["seq"], "checked": count}
        prev = rec["hash"]
        count += 1
    return {"valid": True, "checked": count}

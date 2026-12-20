"""SHA-256 hash-chained audit trail service."""

from __future__ import annotations

import hashlib
import json
import uuid
from typing import Any

from .db import query_all, query_one, transaction, utc_now_iso

GENESIS_HASH = "0" * 64


def compute_record_hash(
    event_id: str,
    timestamp: str,
    user_ref: str | None,
    action: str,
    purpose: str | None,
    actor: str,
    details_json: str,
    prev_hash: str,
) -> str:
    payload = "|".join([
        event_id,
        timestamp,
        user_ref or "",
        action,
        purpose or "",
        actor,
        details_json or "{}",
        prev_hash,
    ])
    return hashlib.sha256(payload.encode("utf-8")).hexdigest()


def record_event_on_conn(
    conn: Any,
    action: str,
    actor: str,
    user_ref: str | None = None,
    purpose: str | None = None,
    details: dict[str, Any] | None = None,
    timestamp: str | None = None,
) -> dict[str, Any]:
    """Append an audit event inside an active DB transaction connection."""
    event_id = f"AUD-{uuid.uuid4().hex[:12].upper()}"
    ts = timestamp or utc_now_iso()
    details_json = json.dumps(details or {}, sort_keys=True, separators=(",", ":"))
    last = conn.execute("SELECT record_hash FROM audit_logs ORDER BY id DESC LIMIT 1").fetchone()
    prev_hash = last[0] if last else GENESIS_HASH
    rec_hash = compute_record_hash(event_id, ts, user_ref, action, purpose, actor, details_json, prev_hash)
    conn.execute(
        """INSERT INTO audit_logs
           (event_id, timestamp, user_ref, action, purpose, actor, details_json, prev_hash, record_hash)
           VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?)""",
        (event_id, ts, user_ref, action, purpose, actor, details_json, prev_hash, rec_hash),
    )
    return {
        "event_id": event_id,
        "timestamp": ts,
        "user_ref": user_ref,
        "action": action,
        "purpose": purpose,
        "actor": actor,
        "prev_hash": prev_hash,
        "record_hash": rec_hash,
    }


def record_event(
    action: str,
    actor: str,
    user_ref: str | None = None,
    purpose: str | None = None,
    details: dict[str, Any] | None = None,
    db_path: str | None = None,
) -> dict[str, Any]:
    with transaction(db_path) as conn:
        return record_event_on_conn(conn, action=action, actor=actor, user_ref=user_ref, purpose=purpose, details=details)


def list_events(
    user_ref: str | None = None,
    action: str | None = None,
    date_from: str | None = None,
    date_to: str | None = None,
    search: str | None = None,
    limit: int = 200,
    db_path: str | None = None,
) -> list[dict[str, Any]]:
    clauses: list[str] = []
    params: list[Any] = []
    if user_ref:
        clauses.append("user_ref = ?")
        params.append(user_ref)
    if action:
        clauses.append("action = ?")
        params.append(action)
    if date_from:
        clauses.append("timestamp >= ?")
        params.append(date_from)
    if date_to:
        clauses.append("timestamp <= ?")
        params.append(date_to if "T" in date_to else date_to + "T23:59:59Z")
    if search:
        like = f"%{search.strip()}%"
        clauses.append("(event_id LIKE ? OR user_ref LIKE ? OR action LIKE ? OR actor LIKE ? OR purpose LIKE ? OR details_json LIKE ?)")
        params.extend([like, like, like, like, like, like])
    where = f"WHERE {' AND '.join(clauses)}" if clauses else ""
    sql = f"SELECT * FROM audit_logs {where} ORDER BY id DESC LIMIT ?"
    params.append(max(1, min(limit, 1000)))
    rows = query_all(sql, tuple(params), db_path=db_path)
    for r in rows:
        try:
            r["details"] = json.loads(r.get("details_json") or "{}")
        except Exception:
            r["details"] = {}
    return rows


def verify_chain(db_path: str | None = None) -> dict[str, Any]:
    """Recompute every SHA-256 hash in sequence and verify prev_hash linkage."""
    rows = query_all("SELECT * FROM audit_logs ORDER BY id ASC", db_path=db_path)
    expected_prev = GENESIS_HASH
    broken_links: list[dict[str, Any]] = []
    for idx, row in enumerate(rows, start=1):
        recomputed = compute_record_hash(
            row["event_id"],
            row["timestamp"],
            row["user_ref"],
            row["action"],
            row["purpose"],
            row["actor"],
            row["details_json"] or "{}",
            row["prev_hash"],
        )
        link_ok = row["prev_hash"] == expected_prev
        hash_ok = row["record_hash"] == recomputed
        if not link_ok or not hash_ok:
            broken_links.append({
                "sequence": idx,
                "event_id": row["event_id"],
                "timestamp": row["timestamp"],
                "reason": "previous_hash_mismatch" if not link_ok else "record_hash_mismatch",
                "expected_prev_hash": expected_prev,
                "stored_prev_hash": row["prev_hash"],
                "expected_record_hash": recomputed,
                "stored_record_hash": row["record_hash"],
            })
        expected_prev = row["record_hash"]

    valid = len(broken_links) == 0
    return {
        "valid": valid,
        "total_records": len(rows),
        "verified_at": utc_now_iso(),
        "head_hash": rows[-1]["record_hash"] if rows else GENESIS_HASH,
        "genesis_hash": GENESIS_HASH,
        "broken_count": len(broken_links),
        "broken_links": broken_links,
        "summary": (
            f"All {len(rows)} audit records match their SHA-256 hash chain."
            if valid
            else f"Integrity check failed: {len(broken_links)} tampered or broken record(s) detected."
        ),
        "limitation_note": (
            "Hash chaining makes unauthorized edits detectable, but does not by itself guarantee "
            "immutability against a party with full database write access who recomputes the entire chain."
        ),
    }


def get_audit_summary(db_path: str | None = None) -> dict[str, Any]:
    total = query_one("SELECT COUNT(*) AS cnt FROM audit_logs", db_path=db_path)["cnt"]
    by_action = query_all(
        "SELECT action, COUNT(*) AS cnt FROM audit_logs GROUP BY action ORDER BY cnt DESC",
        db_path=db_path,
    )
    return {"total": total, "by_action": by_action}

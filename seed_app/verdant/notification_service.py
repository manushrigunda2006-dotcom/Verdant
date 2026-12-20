"""Plain-language user notification service."""

from __future__ import annotations

import uuid
from typing import Any

from .db import query_all, transaction, utc_now_iso


def create_notification_on_conn(
    conn: Any,
    user_id: str,
    category: str,
    title: str,
    message: str,
    severity: str = "info",
    related_ref: str | None = None,
    is_simulated: bool = False,
) -> dict[str, Any]:
    ref = f"NTF-{uuid.uuid4().hex[:10].upper()}"
    ts = utc_now_iso()
    conn.execute(
        """INSERT INTO user_notifications
           (notification_ref, user_id, category, title, message, severity, related_ref, is_read, is_simulated, created_at)
           VALUES (?, ?, ?, ?, ?, ?, ?, 0, ?, ?)""",
        (ref, user_id, category, title, message, severity, related_ref, 1 if is_simulated else 0, ts),
    )
    return {
        "notification_ref": ref,
        "user_id": user_id,
        "category": category,
        "title": title,
        "message": message,
        "severity": severity,
        "related_ref": related_ref,
        "is_simulated": bool(is_simulated),
        "created_at": ts,
    }


def create_notification(
    user_id: str,
    category: str,
    title: str,
    message: str,
    severity: str = "info",
    related_ref: str | None = None,
    is_simulated: bool = False,
    db_path: str | None = None,
) -> dict[str, Any]:
    with transaction(db_path) as conn:
        return create_notification_on_conn(
            conn,
            user_id=user_id,
            category=category,
            title=title,
            message=message,
            severity=severity,
            related_ref=related_ref,
            is_simulated=is_simulated,
        )


def list_notifications(
    user_id: str | None = None,
    category: str | None = None,
    limit: int = 100,
    db_path: str | None = None,
) -> list[dict[str, Any]]:
    clauses: list[str] = []
    params: list[Any] = []
    if user_id:
        clauses.append("user_id = ?")
        params.append(user_id)
    if category:
        clauses.append("category = ?")
        params.append(category)
    where = f"WHERE {' AND '.join(clauses)}" if clauses else ""
    params.append(max(1, min(limit, 500)))
    return query_all(
        f"SELECT * FROM user_notifications {where} ORDER BY id DESC LIMIT ?",
        tuple(params),
        db_path=db_path,
    )


def mark_read(notification_ref: str, user_id: str | None = None, db_path: str | None = None) -> bool:
    with transaction(db_path) as conn:
        if user_id:
            cur = conn.execute(
                "UPDATE user_notifications SET is_read = 1 WHERE notification_ref = ? AND user_id = ?",
                (notification_ref, user_id),
            )
        else:
            cur = conn.execute(
                "UPDATE user_notifications SET is_read = 1 WHERE notification_ref = ?",
                (notification_ref,),
            )
        return cur.rowcount > 0

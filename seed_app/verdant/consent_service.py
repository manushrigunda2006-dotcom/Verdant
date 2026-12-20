"""Granular consent management engine (never bundled, always auditable)."""

from __future__ import annotations

import json
from typing import Any

from .audit_service import record_event_on_conn
from .db import query_all, query_one, transaction, utc_now_iso
from .notification_service import create_notification_on_conn


def list_purposes(db_path: str | None = None) -> list[dict[str, Any]]:
    rows = query_all("SELECT * FROM consent_purposes ORDER BY sort_order ASC", db_path=db_path)
    for r in rows:
        r["data_fields"] = json.loads(r["data_fields_json"])
    return rows


def get_user_consents(user_id: str, db_path: str | None = None) -> dict[str, Any]:
    user = query_one("SELECT id, name, email, dob FROM users WHERE id = ?", (user_id,), db_path=db_path)
    if not user:
        raise ValueError(f"User '{user_id}' not found.")

    purposes = list_purposes(db_path=db_path)
    records = query_all(
        "SELECT * FROM consent_records WHERE user_id = ?",
        (user_id,),
        db_path=db_path,
    )
    by_key = {r["purpose_key"]: r for r in records}

    # Check if user appears in legacy marketing_list without consent
    legacy_marketing = query_one(
        "SELECT COUNT(*) AS cnt FROM marketing_list WHERE lower(email) = lower(?)",
        (user["email"] or "",),
        db_path=db_path,
    )["cnt"] > 0

    categories: list[dict[str, Any]] = []
    for p in purposes:
        rec = by_key.get(p["purpose_key"])
        categories.append({
            "purpose_key": p["purpose_key"],
            "title": p["title"],
            "short_label": p["short_label"],
            "description": p["description"],
            "data_fields": p["data_fields"],
            "why_used": p["why_used"],
            "version": rec["consent_version"] if rec else p["version"],
            "protects_action": p["protects_action"],
            "status": rec["status"] if rec else "not_granted",
            "granted_at": rec["granted_at"] if rec else None,
            "withdrawn_at": rec["withdrawn_at"] if rec else None,
            "updated_at": rec["updated_at"] if rec else None,
            "updated_by": rec["updated_by"] if rec else None,
            "legacy_unverified": (p["purpose_key"] == "marketing_sms" and legacy_marketing and not rec),
        })

    return {
        "user_id": user_id,
        "user_name": user["name"],
        "legacy_marketing_listed": legacy_marketing,
        "is_erased": str(user["name"] or "").startswith("[ERASED"),
        "categories": categories,
    }


def _set_consent(
    user_id: str,
    purpose_key: str,
    new_status: str,
    actor: str,
    source: str = "verdant_ui",
    db_path: str | None = None,
) -> dict[str, Any]:
    if new_status not in ("granted", "withdrawn"):
        raise ValueError("Invalid consent status.")

    now = utc_now_iso()
    with transaction(db_path) as conn:
        user = conn.execute("SELECT id, name FROM users WHERE id = ?", (user_id,)).fetchone()
        if not user:
            raise ValueError(f"User '{user_id}' not found.")
        if str(user["name"] or "").startswith("[ERASED") and new_status == "granted":
            raise ValueError("Cannot grant consent for an erased user profile.")

        purpose = conn.execute("SELECT * FROM consent_purposes WHERE purpose_key = ?", (purpose_key,)).fetchone()
        if not purpose:
            raise ValueError(f"Unknown consent purpose '{purpose_key}'.")

        setting = conn.execute("SELECT value FROM app_settings WHERE key = 'consent_policy_version'").fetchone()
        version = setting[0] if setting else purpose["version"]

        existing = conn.execute(
            "SELECT * FROM consent_records WHERE user_id = ? AND purpose_key = ?",
            (user_id, purpose_key),
        ).fetchone()
        prev_status = existing["status"] if existing else "not_granted"

        granted_at = now if new_status == "granted" else (existing["granted_at"] if existing else None)
        withdrawn_at = now if new_status == "withdrawn" else (existing["withdrawn_at"] if existing else None)

        if existing:
            conn.execute(
                """UPDATE consent_records
                   SET status = ?, data_fields_json = ?, consent_version = ?,
                       granted_at = ?, withdrawn_at = ?, updated_at = ?, updated_by = ?, source = ?
                   WHERE user_id = ? AND purpose_key = ?""",
                (
                    new_status,
                    purpose["data_fields_json"],
                    version,
                    granted_at,
                    withdrawn_at,
                    now,
                    actor,
                    source,
                    user_id,
                    purpose_key,
                ),
            )
        else:
            conn.execute(
                """INSERT INTO consent_records
                   (user_id, purpose_key, status, data_fields_json, consent_version,
                    granted_at, withdrawn_at, updated_at, updated_by, source)
                   VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?)""",
                (
                    user_id,
                    purpose_key,
                    new_status,
                    purpose["data_fields_json"],
                    version,
                    granted_at,
                    withdrawn_at,
                    now,
                    actor,
                    source,
                ),
            )

        action_name = "consent_granted" if new_status == "granted" else "consent_withdrawn"
        audit_evt = record_event_on_conn(
            conn,
            action=action_name,
            actor=actor,
            user_ref=user_id,
            purpose=purpose_key,
            details={
                "purpose_title": purpose["title"],
                "previous_status": prev_status,
                "new_status": new_status,
                "consent_version": version,
                "data_fields": json.loads(purpose["data_fields_json"]),
                "source": source,
            },
            timestamp=now,
        )

        conn.execute(
            """INSERT INTO consent_history
               (user_id, purpose_key, action, previous_status, new_status, consent_version,
                data_fields_json, actor, source, timestamp, audit_event_id)
               VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)""",
            (
                user_id,
                purpose_key,
                new_status,
                prev_status,
                new_status,
                version,
                purpose["data_fields_json"],
                actor,
                source,
                now,
                audit_evt["event_id"],
            ),
        )

        title = (
            f"Permission given: {purpose['title']}"
            if new_status == "granted"
            else f"Permission withdrawn: {purpose['title']}"
        )
        msg = (
            f"You gave permission to use your data for {purpose['title']}. You can withdraw this permission at any time."
            if new_status == "granted"
            else f"You withdrew permission for {purpose['title']}. Future actions using this permission are blocked immediately."
        )
        create_notification_on_conn(
            conn,
            user_id=user_id,
            category="consent",
            title=title,
            message=msg,
            severity="info",
            related_ref=audit_evt["event_id"],
        )

    return {
        "user_id": user_id,
        "purpose_key": purpose_key,
        "purpose_title": purpose["title"],
        "previous_status": prev_status,
        "status": new_status,
        "version": version,
        "granted_at": granted_at,
        "withdrawn_at": withdrawn_at,
        "updated_at": now,
        "audit_event_id": audit_evt["event_id"],
    }


def grant_consent(
    user_id: str,
    purpose_key: str,
    actor: str,
    source: str = "verdant_ui",
    db_path: str | None = None,
) -> dict[str, Any]:
    return _set_consent(user_id, purpose_key, "granted", actor, source=source, db_path=db_path)


def withdraw_consent(
    user_id: str,
    purpose_key: str,
    actor: str,
    source: str = "verdant_ui",
    db_path: str | None = None,
) -> dict[str, Any]:
    return _set_consent(user_id, purpose_key, "withdrawn", actor, source=source, db_path=db_path)


def get_consent_status(user_id: str, purpose_key: str, db_path: str | None = None) -> dict[str, Any]:
    rec = query_one(
        "SELECT * FROM consent_records WHERE user_id = ? AND purpose_key = ?",
        (user_id, purpose_key),
        db_path=db_path,
    )
    if not rec:
        return {"status": "not_granted", "record": None}
    return {"status": rec["status"], "record": rec}


def get_consent_history(
    user_id: str | None = None,
    purpose_key: str | None = None,
    action: str | None = None,
    date_from: str | None = None,
    date_to: str | None = None,
    limit: int = 200,
    db_path: str | None = None,
) -> list[dict[str, Any]]:
    clauses: list[str] = []
    params: list[Any] = []
    if user_id:
        clauses.append("h.user_id = ?")
        params.append(user_id)
    if purpose_key:
        clauses.append("h.purpose_key = ?")
        params.append(purpose_key)
    if action:
        clauses.append("h.action = ?")
        params.append(action)
    if date_from:
        clauses.append("h.timestamp >= ?")
        params.append(date_from)
    if date_to:
        clauses.append("h.timestamp <= ?")
        params.append(date_to if "T" in date_to else date_to + "T23:59:59Z")
    where = f"WHERE {' AND '.join(clauses)}" if clauses else ""
    params.append(max(1, min(limit, 1000)))
    rows = query_all(
        f"""SELECT h.*, p.title AS purpose_title
            FROM consent_history h
            LEFT JOIN consent_purposes p ON p.purpose_key = h.purpose_key
            {where}
            ORDER BY h.id DESC LIMIT ?""",
        tuple(params),
        db_path=db_path,
    )
    for r in rows:
        try:
            r["data_fields"] = json.loads(r.get("data_fields_json") or "[]")
        except Exception:
            r["data_fields"] = []
    return rows


def get_consent_overview(db_path: str | None = None) -> dict[str, Any]:
    purposes = list_purposes(db_path=db_path)
    counts = query_all(
        """SELECT purpose_key, status, COUNT(*) AS cnt
           FROM consent_records GROUP BY purpose_key, status""",
        db_path=db_path,
    )
    cmap: dict[str, dict[str, int]] = {p["purpose_key"]: {"granted": 0, "withdrawn": 0} for p in purposes}
    total_granted = 0
    total_withdrawn = 0
    for c in counts:
        cmap.setdefault(c["purpose_key"], {"granted": 0, "withdrawn": 0})
        cmap[c["purpose_key"]][c["status"]] = c["cnt"]
        if c["status"] == "granted":
            total_granted += c["cnt"]
        elif c["status"] == "withdrawn":
            total_withdrawn += c["cnt"]

    by_purpose = [
        {
            "purpose_key": p["purpose_key"],
            "title": p["title"],
            "short_label": p["short_label"],
            "granted": cmap[p["purpose_key"]]["granted"],
            "withdrawn": cmap[p["purpose_key"]]["withdrawn"],
        }
        for p in purposes
    ]

    legacy_unverified = query_one(
        """SELECT COUNT(DISTINCT u.id) AS cnt
           FROM users u
           JOIN marketing_list m ON lower(m.email) = lower(u.email)
           LEFT JOIN consent_records c ON c.user_id = u.id AND c.purpose_key = 'marketing_sms'
           WHERE c.id IS NULL AND u.name NOT LIKE '[ERASED%'""",
        db_path=db_path,
    )["cnt"]

    return {
        "total_granted": total_granted,
        "total_withdrawn": total_withdrawn,
        "legacy_unverified_marketing": legacy_unverified,
        "by_purpose": by_purpose,
    }

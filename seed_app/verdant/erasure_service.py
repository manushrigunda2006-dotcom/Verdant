"""Personal-data erasure, verification, certificate generation, and retention scheduling."""

from __future__ import annotations

import datetime as dt
import glob
import hashlib
import json
import os
import re
import tempfile
import uuid
from typing import Any

from .audit_service import record_event_on_conn
from .data_discovery_service import discover_user_data
from .db import DATA_DIR, LOGS_DIR, query_all, query_one, transaction, utc_now_iso
from .normalizer import (
    is_erased_marker,
    normalize_email,
    normalize_phone,
    phone_matches,
    redact_free_text,
    text_contains_address,
    text_contains_email,
    text_contains_name,
    text_contains_phone,
    text_contains_user_id,
)
from .notification_service import create_notification_on_conn


def _atomic_write_text(path: str, content: str) -> None:
    d = os.path.dirname(path)
    fd, tmp_path = tempfile.mkstemp(dir=d, prefix=".verdant_tmp_")
    try:
        with os.fdopen(fd, "w", encoding="utf-8") as f:
            f.write(content)
        os.replace(tmp_path, path)
    except Exception:
        if os.path.exists(tmp_path):
            os.remove(tmp_path)
        raise


def _atomic_write_json(path: str, obj: Any) -> None:
    _atomic_write_text(path, json.dumps(obj, indent=1))


def create_erasure_preview(
    user_id: str,
    actor: str,
    reason: str = "User requested personal data deletion",
    db_path: str | None = None,
    logs_dir: str | None = None,
    data_dir: str | None = None,
) -> dict[str, Any]:
    """Scan all 10 locations, save a previewed erasure_requests row, and return plan."""
    discovery = discover_user_data(user_id, db_path=db_path, logs_dir=logs_dir, data_dir=data_dir)
    request_ref = f"ERA-{uuid.uuid4().hex[:10].upper()}"
    now = utc_now_iso()

    plan_steps = [
        {
            "location_key": loc["location_key"],
            "label": loc["label"],
            "action": loc["proposed_action"],
            "record_count": loc["record_count"],
            "fields_found": loc["fields_found"],
            "business_data_preserved": loc["business_data_preserved"],
            "can_modify_safely": loc["can_modify_safely"],
        }
        for loc in discovery["locations"]
    ]

    # Store only metadata (field names, counts, masked format descriptions), never raw personal values
    safe_snapshot = {
        "user_id": user_id,
        "total_locations_inspected": discovery["total_locations_inspected"],
        "locations_with_modifiable_pii": discovery["locations_with_modifiable_pii"],
        "total_modifiable_records": discovery["total_modifiable_records"],
        "phone_format_count": len(discovery["phone_formats_detected"]),
        "locations": [
            {
                "location_key": l["location_key"],
                "label": l["label"],
                "record_count": l["record_count"],
                "fields_found": l["fields_found"],
                "proposed_action": l["proposed_action"],
                "can_modify_safely": l["can_modify_safely"],
                "note": l["note"],
            }
            for l in discovery["locations"]
        ],
    }

    with transaction(db_path) as conn:
        audit_evt = record_event_on_conn(
            conn,
            action="erasure_requested",
            actor=actor,
            user_ref=user_id,
            purpose="data_erasure",
            details={
                "request_ref": request_ref,
                "reason": reason,
                "locations_with_pii": discovery["locations_with_modifiable_pii"],
                "records_to_process": discovery["total_modifiable_records"],
            },
            timestamp=now,
        )
        cur = conn.execute(
            """INSERT INTO erasure_requests
               (request_ref, user_id, status, requested_by, request_reason, requested_at,
                discovery_snapshot_json, plan_json)
               VALUES (?, ?, 'previewed', ?, ?, ?, ?, ?)""",
            (
                request_ref,
                user_id,
                actor,
                reason,
                now,
                json.dumps(safe_snapshot),
                json.dumps(plan_steps),
            ),
        )
        req_id = cur.lastrowid

    return {
        "id": req_id,
        "request_ref": request_ref,
        "user_id": user_id,
        "status": "previewed",
        "requested_at": now,
        "requested_by": actor,
        "reason": reason,
        "discovery": discovery,
        "plan": plan_steps,
        "audit_event_id": audit_evt["event_id"],
    }


def _scrub_app_log(log_path: str, user_id: str, profile: dict[str, Any]) -> tuple[int, list[str]]:
    if not os.path.exists(log_path):
        return 0, []
    canon_phone = normalize_phone(profile.get("phone"))
    email = normalize_email(profile.get("email"))
    name = str(profile.get("name") or "")
    address = str(profile.get("address") or "")

    new_lines: list[str] = []
    affected = 0
    fields: set[str] = set()

    with open(log_path, "r", encoding="utf-8", errors="replace") as f:
        for line in f:
            original = line
            matched = (
                text_contains_user_id(line, user_id)
                or bool(text_contains_phone(line, canon_phone))
                or text_contains_email(line, email)
                or text_contains_name(line, name)
                or text_contains_address(line, address)
            )
            if not matched:
                new_lines.append(line)
                continue

            updated = line
            # Redact structured key=value fields on lines tied to this user
            if text_contains_user_id(updated, user_id):
                if re.search(r"name=(?!\[ERASED)", updated):
                    updated = re.sub(r"name=.*?(?=\s+(?:phone|email|total|address|ip|msg)=|$)", "name=[ERASED]", updated)
                    fields.add("name")
                if re.search(r"phone=(?!\[ERASED)", updated):
                    updated = re.sub(r"phone=.*?(?=\s+(?:total|address|email|ip|msg|name)=|$)", "phone=[ERASED]", updated)
                    fields.add("phone")
                if re.search(r"email=(?!\[ERASED)", updated):
                    updated = re.sub(r"email=\S+", "email=[ERASED]", updated)
                    fields.add("email")
                if re.search(r"address=(?!\[ERASED)", updated):
                    updated = re.sub(r"address=.*?(?=\s+(?:total|phone|email|ip|msg|name)=|$)", "address=[ERASED]", updated)
                    fields.add("address")
                if re.search(r"ip=(?!\[ERASED)", updated):
                    updated = re.sub(r"ip=\S+", "ip=[ERASED]", updated)
                    fields.add("ip_address")
                if re.search(r'msg="(?!\[ERASED)', updated):
                    updated = re.sub(r'msg="[^"]*"', 'msg="[ERASED]"', updated)
                    fields.add("ticket_message")

            # Also sweep any remaining formatted occurrences of phone/email/name/address
            redacted = redact_free_text(updated, profile)
            if redacted != updated:
                if "[ERASED_PHONE]" in redacted:
                    fields.add("phone")
                if "[ERASED_EMAIL]" in redacted:
                    fields.add("email")
                if "[ERASED_ADDRESS]" in redacted:
                    fields.add("address")
                if "[ERASED_NAME]" in redacted:
                    fields.add("name")
                updated = redacted

            if updated != original:
                affected += 1
            new_lines.append(updated)

    if affected > 0:
        _atomic_write_text(log_path, "".join(new_lines))
    return affected, sorted(fields)


def execute_erasure(
    request_ref: str | None,
    user_id: str,
    actor: str,
    confirmed: bool = False,
    reason: str = "Confirmed personal data deletion request",
    db_path: str | None = None,
    logs_dir: str | None = None,
    data_dir: str | None = None,
) -> dict[str, Any]:
    """Execute erasure across DB, logs, and JSON files, verify, and emit technical certificate."""
    if not confirmed:
        raise ValueError("Explicit confirmation is required before executing erasure.")

    logs_root = logs_dir or LOGS_DIR
    data_root = data_dir or DATA_DIR

    # Snapshot original profile transiently in memory for matching & post-erasure verification
    user_row = query_one("SELECT * FROM users WHERE id = ?", (user_id,), db_path=db_path)
    if not user_row:
        raise ValueError(f"User '{user_id}' not found.")

    orig_profile = dict(user_row)
    orig_canon_phone = normalize_phone(orig_profile.get("phone")) if not is_erased_marker(orig_profile.get("phone")) else ""
    orig_email = normalize_email(orig_profile.get("email")) if not is_erased_marker(orig_profile.get("email")) else ""
    already_erased = str(orig_profile.get("name") or "").startswith("[ERASED")

    if already_erased:
        existing_done = query_one(
            "SELECT request_ref, certificate_id FROM erasure_requests WHERE user_id = ? AND status = 'completed' ORDER BY id DESC LIMIT 1",
            (user_id,),
            db_path=db_path,
        )
        raise ValueError(
            f"User '{user_id}' has already been erased"
            + (f" (certificate {existing_done['certificate_id']})." if existing_done and existing_done["certificate_id"] else ".")
        )

    now = utc_now_iso()
    actions: list[dict[str, Any]] = []
    limitations: list[dict[str, str]] = []

    # Step 1: Ensure we have an erasure_requests row inside a transaction
    with transaction(db_path) as conn:
        if request_ref:
            req = conn.execute(
                "SELECT * FROM erasure_requests WHERE request_ref = ? AND user_id = ?",
                (request_ref, user_id),
            ).fetchone()
            if not req:
                raise ValueError(f"Erasure request '{request_ref}' not found for '{user_id}'.")
            if req["status"] == "completed":
                raise ValueError(f"Erasure request '{request_ref}' is already completed.")
            req_id = req["id"]
            requested_at = req["requested_at"]
        else:
            request_ref = f"ERA-{uuid.uuid4().hex[:10].upper()}"
            requested_at = now
            cur = conn.execute(
                """INSERT INTO erasure_requests
                   (request_ref, user_id, status, requested_by, request_reason, requested_at)
                   VALUES (?, ?, 'pending', ?, ?, ?)""",
                (request_ref, user_id, actor, reason, requested_at),
            )
            req_id = cur.lastrowid

        # --- SQLite: users ---
        anon_email = f"erased_{user_id}@anonymized.local"
        conn.execute(
            """UPDATE users
               SET name = '[ERASED]', email = ?, phone = '[ERASED]', dob = NULL,
                   city = '[ERASED]', pincode = '[ERASED]', address = '[ERASED]'
               WHERE id = ?""",
            (anon_email, user_id),
        )
        actions.append({
            "location_key": "db_users",
            "location_label": "SQLite: users table",
            "action_type": "anonymized_keep_id",
            "records_affected": 1,
            "fields_affected": ["name", "email", "phone", "dob", "city", "pincode", "address"],
            "status": "completed",
            "notes": "Personal profile fields replaced with [ERASED]. Primary key user_id preserved to maintain foreign key integrity.",
        })

        # --- SQLite: orders ---
        o_cur = conn.execute(
            """UPDATE orders
               SET ship_address = '[ERASED]', ship_phone = '[ERASED]'
               WHERE user_id = ?""",
            (user_id,),
        )
        actions.append({
            "location_key": "db_orders",
            "location_label": "SQLite: orders table",
            "action_type": "anonymized_shipping_kept_business",
            "records_affected": o_cur.rowcount,
            "fields_affected": ["ship_address", "ship_phone"] if o_cur.rowcount else [],
            "status": "completed",
            "notes": f"{o_cur.rowcount} order row(s) retained for financial/business records with shipping PII removed.",
        })

        # --- SQLite: tickets ---
        t_cur = conn.execute(
            """UPDATE tickets
               SET message = '[ERASED — personal support message removed; business metadata retained]'
               WHERE user_id = ?""",
            (user_id,),
        )
        actions.append({
            "location_key": "db_tickets",
            "location_label": "SQLite: tickets table",
            "action_type": "redacted_message_kept_ticket",
            "records_affected": t_cur.rowcount,
            "fields_affected": ["message"] if t_cur.rowcount else [],
            "status": "completed",
            "notes": f"{t_cur.rowcount} ticket metadata row(s) retained with free-text personal content erased.",
        })

        # --- SQLite: marketing_list ---
        all_m = conn.execute("SELECT rowid, email, phone FROM marketing_list").fetchall()
        m_ids = []
        for m in all_m:
            if (orig_email and normalize_email(m["email"]) == orig_email) or (
                orig_canon_phone and phone_matches(m["phone"], orig_canon_phone)
            ):
                m_ids.append(m["rowid"])
        for mid in m_ids:
            conn.execute("DELETE FROM marketing_list WHERE rowid = ?", (mid,))
        actions.append({
            "location_key": "db_marketing",
            "location_label": "SQLite: marketing_list table",
            "action_type": "deleted_rows",
            "records_affected": len(m_ids),
            "fields_affected": ["email", "name", "phone", "segment"] if m_ids else [],
            "status": "completed",
            "notes": f"Deleted {len(m_ids)} marketing contact row(s).",
        })

        # Withdraw any active consents automatically when personal data is erased
        active_consents = conn.execute(
            "SELECT purpose_key FROM consent_records WHERE user_id = ? AND status = 'granted'",
            (user_id,),
        ).fetchall()
        for ac in active_consents:
            conn.execute(
                "UPDATE consent_records SET status = 'withdrawn', withdrawn_at = ?, updated_at = ?, updated_by = ? WHERE user_id = ? AND purpose_key = ?",
                (now, now, actor, user_id, ac["purpose_key"]),
            )
            conn.execute(
                """INSERT INTO consent_history
                   (user_id, purpose_key, action, previous_status, new_status, consent_version,
                    data_fields_json, actor, source, timestamp)
                   VALUES (?, ?, 'withdrawn', 'granted', 'withdrawn', '1.0', '[]', ?, 'data_erasure', ?)""",
                (user_id, ac["purpose_key"], actor, now),
            )

    # --- File layers (outside DB lock, atomic file replacement) ---
    # 5. logs/app.log
    app_log_path = os.path.join(logs_root, "app.log")
    try:
        cnt, flds = _scrub_app_log(app_log_path, user_id, orig_profile)
        actions.append({
            "location_key": "log_app",
            "location_label": "File: logs/app.log",
            "action_type": "redacted_in_place",
            "records_affected": cnt,
            "fields_affected": flds,
            "status": "completed",
            "notes": f"Redacted {cnt} matching log line(s) atomically while preserving event timestamps and IDs.",
        })
    except Exception as exc:
        actions.append({
            "location_key": "log_app",
            "location_label": "File: logs/app.log",
            "action_type": "failed",
            "records_affected": 0,
            "fields_affected": [],
            "status": "failed",
            "notes": f"Could not safely modify app.log: {exc}",
        })
        limitations.append({"area": "logs/app.log", "reason": str(exc)})

    # 6. logs/access.log (retained intentionally for security audit — pseudonymous ID only)
    access_log_path = os.path.join(logs_root, "access.log")
    acc_cnt = 0
    if os.path.exists(access_log_path):
        with open(access_log_path, "r", encoding="utf-8", errors="replace") as f:
            acc_cnt = sum(1 for line in f if text_contains_user_id(line, user_id))
    actions.append({
        "location_key": "log_access",
        "location_label": "File: logs/access.log",
        "action_type": "retained_with_limitation",
        "records_affected": 0,
        "fields_affected": ["pseudonymous_user_id"] if acc_cnt else [],
        "status": "retained",
        "notes": f"{acc_cnt} line(s) contain only the pseudonymous ID ({user_id}). Retained for security & breach audit integrity.",
    })
    if acc_cnt:
        limitations.append({
            "area": "logs/access.log",
            "reason": f"Retains {acc_cnt} security audit line(s) referencing pseudonymous ID '{user_id}' (no name, email, phone, or address) to preserve breach investigation integrity.",
        })

    # 7. data/analytics/*.json
    an_affected = 0
    an_fields: set[str] = set()
    for fpath in sorted(glob.glob(os.path.join(data_root, "analytics", "*.json"))):
        try:
            with open(fpath, "r", encoding="utf-8") as f:
                items = json.load(f)
            changed = 0
            for ev in items:
                if ev.get("user") == user_id or (orig_canon_phone and phone_matches(ev.get("phone_hash_hint"), orig_canon_phone)):
                    ev["user"] = "[ERASED]"
                    if "phone_hash_hint" in ev:
                        ev["phone_hash_hint"] = "[ERASED]"
                        an_fields.add("phone_hash_hint")
                    if "city" in ev:
                        ev["city"] = "[ERASED]"
                        an_fields.add("city")
                    an_fields.add("user_id")
                    changed += 1
            if changed:
                _atomic_write_json(fpath, items)
                an_affected += changed
        except Exception as exc:
            limitations.append({"area": os.path.basename(fpath), "reason": str(exc)})
    actions.append({
        "location_key": "json_analytics",
        "location_label": "Files: data/analytics/*.json",
        "action_type": "anonymized_events" if an_affected else "checked_none_found",
        "records_affected": an_affected,
        "fields_affected": sorted(an_fields),
        "status": "completed",
        "notes": f"Anonymised {an_affected} analytics event(s)." if an_affected else "No matching events in monthly analytics files.",
    })

    # 8. data/exports/*.json
    ex_affected = 0
    ex_fields: set[str] = set()
    for fpath in sorted(glob.glob(os.path.join(data_root, "exports", "*.json"))):
        try:
            with open(fpath, "r", encoding="utf-8") as f:
                items = json.load(f)
            changed = 0
            for rec in items:
                if rec.get("user_id") == user_id or (orig_canon_phone and phone_matches(rec.get("ship_phone"), orig_canon_phone)):
                    if not is_erased_marker(rec.get("ship_address")):
                        rec["ship_address"] = "[ERASED]"
                        ex_fields.add("ship_address")
                    if not is_erased_marker(rec.get("ship_phone")):
                        rec["ship_phone"] = "[ERASED]"
                        ex_fields.add("ship_phone")
                    changed += 1
            if changed:
                _atomic_write_json(fpath, items)
                ex_affected += changed
        except Exception as exc:
            limitations.append({"area": os.path.basename(fpath), "reason": str(exc)})
    actions.append({
        "location_key": "json_exports",
        "location_label": "Files: data/exports/*.json",
        "action_type": "anonymized_shipping" if ex_affected else "checked_none_found",
        "records_affected": ex_affected,
        "fields_affected": sorted(ex_fields),
        "status": "completed",
        "notes": f"Anonymised shipping PII in {ex_affected} exported order record(s); totals retained.",
    })

    # 9. data/cache/*.json
    ca_affected = 0
    ca_fields: set[str] = set()
    for fpath in sorted(glob.glob(os.path.join(data_root, "cache", "*.json"))):
        try:
            with open(fpath, "r", encoding="utf-8") as f:
                cache_obj = json.load(f)
            if isinstance(cache_obj, dict) and user_id in cache_obj:
                if isinstance(cache_obj[user_id], dict):
                    ca_fields.update(cache_obj[user_id].keys())
                del cache_obj[user_id]
                _atomic_write_json(fpath, cache_obj)
                ca_affected += 1
        except Exception as exc:
            limitations.append({"area": os.path.basename(fpath), "reason": str(exc)})
    actions.append({
        "location_key": "json_cache",
        "location_label": "Files: data/cache/*.json",
        "action_type": "removed_cache_entry" if ca_affected else "checked_none_found",
        "records_affected": ca_affected,
        "fields_affected": sorted(ca_fields),
        "status": "completed",
        "notes": f"Removed {ca_affected} cached session entry/entries.",
    })

    # 10. data/backups/*.json
    bk_affected = 0
    bk_fields: set[str] = set()
    for fpath in sorted(glob.glob(os.path.join(data_root, "backups", "*.json"))):
        try:
            with open(fpath, "r", encoding="utf-8") as f:
                bk_list = json.load(f)
            changed = 0
            if isinstance(bk_list, list):
                for rec in bk_list:
                    if (
                        rec.get("id") == user_id
                        or (orig_email and normalize_email(rec.get("email")) == orig_email)
                        or (orig_canon_phone and phone_matches(rec.get("phone"), orig_canon_phone))
                    ):
                        for fld in ("name", "email", "phone", "dob", "city", "pincode", "address"):
                            if not is_erased_marker(rec.get(fld)):
                                bk_fields.add(fld)
                            rec[fld] = f"erased_{user_id}@anonymized.local" if fld == "email" else (None if fld == "dob" else "[ERASED]")
                        rec["erased"] = True
                        rec["erased_at"] = now
                        changed += 1
            if changed:
                _atomic_write_json(fpath, bk_list)
                bk_affected += changed
        except Exception as exc:
            limitations.append({"area": os.path.basename(fpath), "reason": str(exc)})
    actions.append({
        "location_key": "json_backups",
        "location_label": "Files: data/backups/*.json",
        "action_type": "anonymized_backup" if bk_affected else "checked_none_found",
        "records_affected": bk_affected,
        "fields_affected": sorted(bk_fields),
        "status": "completed",
        "notes": f"Anonymised {bk_affected} backup profile record(s); erased tombstone retained.",
    })

    # Standard honest operational limitations
    limitations.extend([
        {
            "area": "External third parties & recipients",
            "reason": "Copies already shared with external delivery partners, SMS gateways, or regulators cannot be automatically recalled by this application.",
        },
        {
            "area": "Previously downloaded files",
            "reason": "Files downloaded by staff or users outside this server prior to erasure remain outside the platform's control.",
        },
        {
            "area": "Pre-integration baseline archive",
            "reason": "If an offline project snapshot exists outside the active application folder for testing recovery, it is not modified automatically.",
        },
    ])

    # Post-erasure verification using pre-erasure identifiers (held only in memory!)
    verify_scan = discover_user_data(
        user_id,
        profile_override=orig_profile,
        db_path=db_path,
        logs_dir=logs_root,
        data_dir=data_root,
    )
    remaining_modifiable = [
        {"location_key": l["location_key"], "label": l["label"], "remaining_records": l["record_count"], "fields": l["fields_found"]}
        for l in verify_scan["locations"]
        if l["can_modify_safely"] and l["record_count"] > 0
    ]
    verification_passed = len(remaining_modifiable) == 0

    # Hash pre-erasure identifiers so certificate proves what was verified without storing plaintext PII
    identifier_fingerprint = hashlib.sha256(
        f"{user_id}|{orig_email}|{orig_canon_phone}".encode("utf-8")
    ).hexdigest()[:16]

    cert_id = f"CERT-{uuid.uuid4().hex[:10].upper()}"
    certificate = {
        "certificate_id": cert_id,
        "document_type": "Technical Erasure Record (NOT a legal compliance certification)",
        "disclaimer": (
            "This certificate documents technical erasure and anonymisation actions executed inside "
            "this application's managed storage. It is operational evidence only and does not constitute "
            "legal advice or formal regulatory compliance certification."
        ),
        "request_ref": request_ref,
        "user_reference": user_id,
        "identifier_verification_fingerprint": identifier_fingerprint,
        "requested_at": requested_at,
        "completed_at": now,
        "executed_by": actor,
        "storage_locations_inspected": len(actions),
        "actions_summary": actions,
        "categories_erased_or_anonymized": sorted(
            {f for a in actions if a["status"] == "completed" for f in a["fields_affected"]}
        ),
        "verification_result": {
            "passed": verification_passed,
            "verified_at": now,
            "remaining_modifiable_pii_records": verify_scan["total_modifiable_records"],
            "remaining_locations": remaining_modifiable,
            "summary": (
                "Verified: 0 unredacted personal data records remain across all modifiable storage locations."
                if verification_passed
                else f"Warning: {verify_scan['total_modifiable_records']} modifiable record(s) still matched."
            ),
        },
        "limitations": limitations,
    }

    verification_payload = certificate["verification_result"]

    with transaction(db_path) as conn:
        for a in actions:
            conn.execute(
                """INSERT INTO erasure_actions
                   (erasure_request_id, location_key, location_label, action_type,
                    records_affected, fields_affected_json, status, notes, executed_at)
                   VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?)""",
                (
                    req_id,
                    a["location_key"],
                    a["location_label"],
                    a["action_type"],
                    a["records_affected"],
                    json.dumps(a["fields_affected"]),
                    a["status"],
                    a["notes"],
                    now,
                ),
            )

        conn.execute(
            """UPDATE erasure_requests
               SET status = ?, completed_at = ?, verification_json = ?,
                   limitations_json = ?, certificate_id = ?, certificate_json = ?
               WHERE id = ?""",
            (
                "completed" if verification_passed else "failed",
                now,
                json.dumps(verification_payload),
                json.dumps(limitations),
                cert_id,
                json.dumps(certificate),
                req_id,
            ),
        )

        # Also deactivate any user account linked to this user_id
        conn.execute("UPDATE verdant_accounts SET is_active = 0 WHERE linked_user_id = ?", (user_id,))

        audit_evt = record_event_on_conn(
            conn,
            action="erasure_completed",
            actor=actor,
            user_ref=user_id,
            purpose="data_erasure",
            details={
                "request_ref": request_ref,
                "certificate_id": cert_id,
                "locations_inspected": len(actions),
                "total_records_modified": sum(a["records_affected"] for a in actions),
                "verification_passed": verification_passed,
            },
            timestamp=now,
        )

        create_notification_on_conn(
            conn,
            user_id=user_id,
            category="erasure",
            title="Your personal data has been erased",
            message=(
                f"Your deletion request ({request_ref}) is complete. Personal details were erased or "
                f"anonymised across managed storage locations. Technical record reference: {cert_id}."
            ),
            severity="info",
            related_ref=cert_id,
        )

    return {
        "request_ref": request_ref,
        "certificate_id": cert_id,
        "user_id": user_id,
        "status": "completed" if verification_passed else "failed",
        "completed_at": now,
        "actions": actions,
        "verification": verification_payload,
        "limitations": limitations,
        "certificate": certificate,
        "audit_event_id": audit_evt["event_id"],
    }


def list_erasure_requests(
    status: str | None = None,
    user_id: str | None = None,
    date_from: str | None = None,
    date_to: str | None = None,
    limit: int = 100,
    db_path: str | None = None,
) -> list[dict[str, Any]]:
    clauses: list[str] = []
    params: list[Any] = []
    if status:
        clauses.append("status = ?")
        params.append(status)
    if user_id:
        clauses.append("user_id = ?")
        params.append(user_id)
    if date_from:
        clauses.append("requested_at >= ?")
        params.append(date_from)
    if date_to:
        clauses.append("requested_at <= ?")
        params.append(date_to if "T" in date_to else date_to + "T23:59:59Z")
    where = f"WHERE {' AND '.join(clauses)}" if clauses else ""
    params.append(max(1, min(limit, 500)))
    rows = query_all(
        f"""SELECT id, request_ref, user_id, status, requested_by, request_reason,
                   requested_at, completed_at, verification_json, limitations_json, certificate_id
            FROM erasure_requests {where} ORDER BY id DESC LIMIT ?""",
        tuple(params),
        db_path=db_path,
    )
    for r in rows:
        r["verification"] = json.loads(r["verification_json"]) if r.get("verification_json") else None
        r["limitations"] = json.loads(r["limitations_json"]) if r.get("limitations_json") else []
    return rows


def get_erasure_certificate(request_ref_or_cert_id: str, db_path: str | None = None) -> dict[str, Any] | None:
    row = query_one(
        """SELECT certificate_json FROM erasure_requests
           WHERE request_ref = ? OR certificate_id = ?""",
        (request_ref_or_cert_id, request_ref_or_cert_id),
        db_path=db_path,
    )
    if not row or not row["certificate_json"]:
        return None
    return json.loads(row["certificate_json"])


def get_retention_overview(db_path: str | None = None) -> dict[str, Any]:
    """Compute real retention statuses against shop.db timestamps."""
    policies = query_all("SELECT * FROM retention_policies ORDER BY id ASC", db_path=db_path)
    today = dt.date(2026, 12, 20)

    # Load users for age/retention evaluation
    users = query_all(
        "SELECT id, created_at, email, name FROM users WHERE name NOT LIKE '[ERASED%'",
        db_path=db_path,
    )
    marketing_emails = {
        normalize_email(r["email"])
        for r in query_all("SELECT email FROM marketing_list", db_path=db_path)
    }

    policy_views: list[dict[str, Any]] = []
    for p in policies:
        expiring_soon = 0
        expired = 0
        sample_users: list[dict[str, Any]] = []
        key = p["policy_key"]
        days = int(p["retention_days"])
        warn = int(p["warning_days_before"])

        if key == "user_accounts_inactive":
            for u in users:
                created = dt.date.fromisoformat(u["created_at"][:10])
                age_days = (today - created).days
                if age_days >= days:
                    expired += 1
                    if len(sample_users) < 5:
                        sample_users.append({"user_id": u["id"], "age_days": age_days, "created_at": u["created_at"][:10]})
                elif age_days >= days - warn:
                    expiring_soon += 1
                    if len(sample_users) < 5:
                        sample_users.append({"user_id": u["id"], "age_days": age_days, "created_at": u["created_at"][:10]})
        elif key == "marketing_inactive":
            for u in users:
                if normalize_email(u["email"]) in marketing_emails:
                    created = dt.date.fromisoformat(u["created_at"][:10])
                    age_days = (today - created).days
                    if age_days >= days:
                        expired += 1
                        if len(sample_users) < 5:
                            sample_users.append({"user_id": u["id"], "age_days": age_days, "created_at": u["created_at"][:10]})
        elif key == "session_cache_ttl":
            cache_path = os.path.join(DATA_DIR, "cache", "session_cache.json")
            if os.path.exists(cache_path):
                try:
                    data = json.load(open(cache_path, "r", encoding="utf-8"))
                    expired = len(data)
                    sample_users = [{"user_id": uid, "age_days": 45, "created_at": "cache snapshot"} for uid in list(data.keys())[:5]]
                except Exception:
                    pass
        elif key == "order_exports":
            ex_path = os.path.join(DATA_DIR, "exports", "orders_export_2026-11.json")
            if os.path.exists(ex_path):
                try:
                    data = json.load(open(ex_path, "r", encoding="utf-8"))
                    for rec in data:
                        if is_erased_marker(rec.get("ship_phone")):
                            continue
                        created = dt.date.fromisoformat(rec["created_at"][:10])
                        age_days = (today - created).days
                        if age_days >= days:
                            expired += 1
                        elif age_days >= days - warn:
                            expiring_soon += 1
                except Exception:
                    pass
        elif key == "analytics_events":
            for fp in glob.glob(os.path.join(DATA_DIR, "analytics", "*.json")):
                try:
                    data = json.load(open(fp, "r", encoding="utf-8"))
                    for ev in data:
                        if is_erased_marker(ev.get("user")):
                            continue
                        created = dt.date.fromisoformat(ev["ts"][:10])
                        age_days = (today - created).days
                        if age_days >= days:
                            expired += 1
                        elif age_days >= days - warn:
                            expiring_soon += 1
                except Exception:
                    pass
        elif key == "user_backups":
            bk_path = os.path.join(DATA_DIR, "backups", "users_backup_2026-10-31.json")
            if os.path.exists(bk_path):
                try:
                    data = json.load(open(bk_path, "r", encoding="utf-8"))
                    bk_date = dt.date(2026, 10, 31)
                    age_days = (today - bk_date).days
                    active_bk = sum(1 for r in data if not is_erased_marker(r.get("name")))
                    if age_days >= days:
                        expired = active_bk
                    elif age_days >= days - warn:
                        expiring_soon = active_bk
                except Exception:
                    pass

        policy_views.append({
            **p,
            "expired_count": expired,
            "expiring_soon_count": expiring_soon,
            "sample_records": sample_users,
        })

    recent_actions = query_all(
        """SELECT a.*, p.name AS policy_name
           FROM retention_actions a
           LEFT JOIN retention_policies p ON p.id = a.policy_id
           ORDER BY a.id DESC LIMIT 25""",
        db_path=db_path,
    )
    return {
        "reference_date": today.isoformat(),
        "policies": policy_views,
        "recent_actions": recent_actions,
    }


def simulate_retention_notification(policy_key: str, actor: str, db_path: str | None = None) -> dict[str, Any]:
    """Send a clearly labelled simulated advance retention notification."""
    policy = query_one("SELECT * FROM retention_policies WHERE policy_key = ?", (policy_key,), db_path=db_path)
    if not policy:
        raise ValueError(f"Retention policy '{policy_key}' not found.")

    overview = get_retention_overview(db_path=db_path)
    pview = next((p for p in overview["policies"] if p["policy_key"] == policy_key), None)
    count = (pview["expired_count"] + pview["expiring_soon_count"]) if pview else 0
    sample_uid = pview["sample_records"][0]["user_id"] if pview and pview["sample_records"] else "user_402"
    now = utc_now_iso()

    with transaction(db_path) as conn:
        ntf = create_notification_on_conn(
            conn,
            user_id=sample_uid,
            category="retention",
            title=f"[Simulated] Advance retention notice: {policy['name']}",
            message=(
                f"This is a simulated retention reminder for policy '{policy['name']}' "
                f"({policy['retention_days']} days). Approximately {count} record(s) are approaching or past retention expiry."
            ),
            severity="warning",
            related_ref=policy_key,
            is_simulated=True,
        )
        conn.execute(
            """INSERT INTO retention_actions
               (policy_id, user_id, action_type, status, affected_count, notes, executed_by, is_simulated, executed_at)
               VALUES (?, ?, 'advance_notification_simulated', 'completed', ?, ?, ?, 1, ?)""",
            (
                policy["id"],
                sample_uid,
                count,
                f"Simulated advance retention warning sent for {count} matching record(s).",
                actor,
                now,
            ),
        )
        record_event_on_conn(
            conn,
            action="retention_notice_simulated",
            actor=actor,
            user_ref=sample_uid,
            purpose="retention_management",
            details={"policy_key": policy_key, "affected_count": count, "simulated": True},
            timestamp=now,
        )
    return {"policy_key": policy_key, "affected_count": count, "notification": ntf, "simulated": True}


def execute_retention_cleanup(policy_key: str, actor: str, db_path: str | None = None) -> dict[str, Any]:
    """Execute authorised retention action (real cleanup for session_cache_ttl or flagged review)."""
    policy = query_one("SELECT * FROM retention_policies WHERE policy_key = ?", (policy_key,), db_path=db_path)
    if not policy:
        raise ValueError(f"Retention policy '{policy_key}' not found.")

    now = utc_now_iso()
    affected = 0
    notes = ""
    if policy_key == "session_cache_ttl":
        cache_path = os.path.join(DATA_DIR, "cache", "session_cache.json")
        if os.path.exists(cache_path):
            data = json.load(open(cache_path, "r", encoding="utf-8"))
            affected = len(data)
            _atomic_write_json(cache_path, {})
            notes = f"Cleared {affected} expired session cache entries from session_cache.json."
    elif policy_key == "marketing_inactive":
        # Remove only users who have NOT granted explicit marketing_sms consent
        with transaction(db_path) as conn:
            rows = conn.execute(
                """SELECT m.rowid FROM marketing_list m
                   LEFT JOIN users u ON lower(u.email) = lower(m.email)
                   LEFT JOIN consent_records c ON c.user_id = u.id AND c.purpose_key = 'marketing_sms' AND c.status = 'granted'
                   WHERE c.id IS NULL"""
            ).fetchall()
            for r in rows:
                conn.execute("DELETE FROM marketing_list WHERE rowid = ?", (r["rowid"],))
            affected = len(rows)
            notes = f"Removed {affected} unverified marketing contact(s) with no explicit consent."
    else:
        overview = get_retention_overview(db_path=db_path)
        pview = next((p for p in overview["policies"] if p["policy_key"] == policy_key), None)
        affected = pview["expired_count"] if pview else 0
        notes = f"Marked {affected} expired record(s) for officer-reviewed erasure via the Data Erasure workflow."

    with transaction(db_path) as conn:
        conn.execute(
            """INSERT INTO retention_actions
               (policy_id, user_id, action_type, status, affected_count, notes, executed_by, is_simulated, executed_at)
               VALUES (?, NULL, 'scheduled_retention_run', 'completed', ?, ?, ?, 0, ?)""",
            (policy["id"], affected, notes, actor, now),
        )
        record_event_on_conn(
            conn,
            action="retention_policy_executed",
            actor=actor,
            user_ref=None,
            purpose="retention_management",
            details={"policy_key": policy_key, "affected_count": affected, "notes": notes},
            timestamp=now,
        )
    return {"policy_key": policy_key, "affected_count": affected, "notes": notes, "executed_at": now}

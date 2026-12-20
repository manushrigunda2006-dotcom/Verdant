"""Scans all 10 storage locations for personal data across multiple formats."""

from __future__ import annotations

import glob
import json
import os
from typing import Any

from .db import DATA_DIR, LOGS_DIR, query_all, query_one
from .normalizer import (
    is_erased_marker,
    normalize_email,
    normalize_phone,
    phone_matches,
    text_contains_address,
    text_contains_email,
    text_contains_name,
    text_contains_phone,
    text_contains_user_id,
)


def _match_formats(found: set[str], value: str | None, canonical_phone: str) -> None:
    if not value:
        return
    if canonical_phone and phone_matches(value, canonical_phone):
        found.add(str(value))


def discover_user_data(
    user_id: str,
    profile_override: dict[str, Any] | None = None,
    db_path: str | None = None,
    logs_dir: str | None = None,
    data_dir: str | None = None,
) -> dict[str, Any]:
    """Discover all personal data locations and formats for a user across all 10 layers."""
    logs_root = logs_dir or LOGS_DIR
    data_root = data_dir or DATA_DIR

    db_user = query_one("SELECT * FROM users WHERE id = ?", (user_id,), db_path=db_path)
    if not db_user and not profile_override:
        raise ValueError(f"User '{user_id}' not found.")

    profile = dict(profile_override or db_user)
    canon_phone = "" if is_erased_marker(profile.get("phone")) else normalize_phone(profile.get("phone"))
    email = "" if is_erased_marker(profile.get("email")) else normalize_email(profile.get("email"))
    name = "" if is_erased_marker(profile.get("name")) else str(profile.get("name") or "")
    address = "" if is_erased_marker(profile.get("address")) else str(profile.get("address") or "")

    locations: list[dict[str, Any]] = []

    # 1. SQLite users table
    u_fields: list[str] = []
    if db_user:
        for f in ("name", "email", "phone", "dob", "city", "pincode", "address"):
            if not is_erased_marker(db_user.get(f)):
                u_fields.append(f)
    locations.append({
        "location_key": "db_users",
        "label": "SQLite: users table",
        "category": "Core profile",
        "record_count": 1 if u_fields else 0,
        "fields_found": u_fields,
        "formats_seen": [db_user["phone"]] if db_user and "phone" in u_fields else [],
        "proposed_action": "anonymize_keep_id" if u_fields else "no_pii_found",
        "business_data_preserved": "User ID (foreign key reference) and registration timestamp",
        "can_modify_safely": True,
        "note": "Personal profile fields are replaced with [ERASED] markers while keeping users.id intact for order/ticket links." if u_fields else "No active personal data found.",
    })

    # 2. SQLite orders table
    orders = query_all("SELECT * FROM orders WHERE user_id = ?", (user_id,), db_path=db_path)
    o_fields: set[str] = set()
    o_formats: set[str] = set()
    o_pii_rows = 0
    for o in orders:
        row_has = False
        if not is_erased_marker(o.get("ship_address")):
            o_fields.add("ship_address")
            row_has = True
        if not is_erased_marker(o.get("ship_phone")):
            o_fields.add("ship_phone")
            _match_formats(o_formats, o.get("ship_phone"), canon_phone)
            row_has = True
        if row_has:
            o_pii_rows += 1
    locations.append({
        "location_key": "db_orders",
        "label": "SQLite: orders table",
        "category": "Order records",
        "record_count": o_pii_rows,
        "total_records": len(orders),
        "fields_found": sorted(o_fields),
        "formats_seen": sorted(o_formats),
        "proposed_action": "anonymize_pii_keep_business" if o_pii_rows else "no_pii_found",
        "business_data_preserved": f"{len(orders)} order record(s) (item, amount, status, date) preserved for accounting.",
        "can_modify_safely": True,
        "note": "Shipping address and phone numbers (across all formats) are cleared while order history remains intact." if o_pii_rows else "All shipping PII is already erased or absent.",
    })

    # 3. SQLite tickets table
    tickets = query_all("SELECT * FROM tickets WHERE user_id = ?", (user_id,), db_path=db_path)
    t_fields: set[str] = set()
    t_formats: set[str] = set()
    t_pii_rows = 0
    for t in tickets:
        msg = str(t.get("message") or "")
        if is_erased_marker(msg):
            continue
        t_pii_rows += 1
        t_fields.add("message")
        for hit in text_contains_phone(msg, canon_phone):
            t_fields.add("embedded_phone")
            t_formats.add(hit)
        if text_contains_email(msg, email):
            t_fields.add("embedded_email")
        if text_contains_address(msg, address):
            t_fields.add("embedded_address")
        if any(w in msg.lower() for w in ("unwell", "sick", "hospital", "medical", "ill")):
            t_fields.add("sensitive_context_mention")
    locations.append({
        "location_key": "db_tickets",
        "label": "SQLite: tickets table",
        "category": "Support messages",
        "record_count": t_pii_rows,
        "total_records": len(tickets),
        "fields_found": sorted(t_fields),
        "formats_seen": sorted(t_formats),
        "proposed_action": "redact_message_keep_ticket" if t_pii_rows else "no_pii_found",
        "business_data_preserved": f"{len(tickets)} ticket record(s) (ticket ID, subject, created date) preserved.",
        "can_modify_safely": True,
        "note": "Free-text ticket messages may hold emails, phones, addresses, or sensitive notes and are cleared while retaining ticket metadata." if t_pii_rows else "No unredacted personal ticket text found.",
    })

    # 4. SQLite marketing_list table
    m_rows = query_all("SELECT rowid, * FROM marketing_list", db_path=db_path)
    m_matches = []
    m_formats: set[str] = set()
    for m in m_rows:
        hit = False
        if email and normalize_email(m.get("email")) == email:
            hit = True
        if canon_phone and phone_matches(m.get("phone"), canon_phone):
            hit = True
            m_formats.add(str(m.get("phone")))
        if hit:
            m_matches.append(m)
    locations.append({
        "location_key": "db_marketing",
        "label": "SQLite: marketing_list table",
        "category": "Marketing list",
        "record_count": len(m_matches),
        "fields_found": ["email", "name", "phone", "segment"] if m_matches else [],
        "formats_seen": sorted(m_formats),
        "proposed_action": "delete_rows" if m_matches else "no_pii_found",
        "business_data_preserved": "None required (marketing contact list).",
        "can_modify_safely": True,
        "note": "Matching marketing contact rows are deleted completely." if m_matches else "User is not on the marketing list.",
    })

    # 5. logs/app.log
    app_log_path = os.path.join(logs_root, "app.log")
    app_hits = 0
    app_fields: set[str] = set()
    app_formats: set[str] = set()
    if os.path.exists(app_log_path):
        with open(app_log_path, "r", encoding="utf-8", errors="replace") as f:
            for line in f:
                if "[ERASED" in line and not (
                    text_contains_email(line, email)
                    or text_contains_name(line, name)
                    or text_contains_address(line, address)
                    or text_contains_phone(line, canon_phone)
                ):
                    continue
                matched = False
                if text_contains_user_id(line, user_id):
                    # Check if line still carries unredacted PII
                    has_unredacted = (
                        text_contains_email(line, email)
                        or text_contains_name(line, name)
                        or text_contains_address(line, address)
                        or bool(text_contains_phone(line, canon_phone))
                        or ("msg=\"" in line and "[ERASED" not in line)
                        or ("ip=" in line and "ip=[ERASED" not in line)
                    )
                    if has_unredacted:
                        matched = True
                        app_fields.add("user_id")
                p_hits = text_contains_phone(line, canon_phone)
                if p_hits:
                    matched = True
                    app_fields.add("phone")
                    app_formats.update(p_hits)
                if text_contains_email(line, email):
                    matched = True
                    app_fields.add("email")
                if text_contains_name(line, name):
                    matched = True
                    app_fields.add("name")
                if text_contains_address(line, address):
                    matched = True
                    app_fields.add("address")
                if matched:
                    if "ip=" in line and "ip=[ERASED" not in line:
                        app_fields.add("ip_address")
                    if 'msg="' in line and "[ERASED" not in line:
                        app_fields.add("ticket_message")
                    app_hits += 1
    locations.append({
        "location_key": "log_app",
        "label": "File: logs/app.log",
        "category": "Application logs",
        "record_count": app_hits,
        "fields_found": sorted(app_fields),
        "formats_seen": sorted(app_formats),
        "proposed_action": "redact_in_place" if app_hits else "no_pii_found",
        "business_data_preserved": "Event timestamps, event types, order/ticket IDs, and totals remain.",
        "can_modify_safely": True,
        "note": "Names, phones (all formats), emails, addresses, IPs, and ticket messages on matching lines are redacted atomically." if app_hits else "No unredacted PII found in app.log.",
    })

    # 6. logs/access.log
    access_log_path = os.path.join(logs_root, "access.log")
    acc_hits = 0
    if os.path.exists(access_log_path):
        with open(access_log_path, "r", encoding="utf-8", errors="replace") as f:
            for line in f:
                if text_contains_user_id(line, user_id):
                    acc_hits += 1
    locations.append({
        "location_key": "log_access",
        "label": "File: logs/access.log",
        "category": "Staff access log",
        "record_count": acc_hits,
        "fields_found": ["pseudonymous_user_id"] if acc_hits else [],
        "formats_seen": [user_id] if acc_hits else [],
        "proposed_action": "retain_security_audit" if acc_hits else "no_pii_found",
        "business_data_preserved": "Staff access history retained for security and breach investigations.",
        "can_modify_safely": False,
        "note": (
            f"Found {acc_hits} line(s) containing only the pseudonymous ID ({user_id}), no name/email/phone. "
            "Retained intact as a security & breach-investigation audit record (reported as a limitation)."
            if acc_hits
            else "No references found in access.log."
        ),
    })

    # 7. data/analytics/*.json
    an_files = sorted(glob.glob(os.path.join(data_root, "analytics", "*.json")))
    an_hits = 0
    an_fields: set[str] = set()
    an_formats: set[str] = set()
    an_matched_files: list[str] = []
    for fpath in an_files:
        try:
            with open(fpath, "r", encoding="utf-8") as f:
                events = json.load(f)
        except Exception:
            continue
        file_hits = 0
        for ev in events:
            hit = False
            if ev.get("user") == user_id:
                hit = True
                an_fields.add("user_id")
            if canon_phone and phone_matches(ev.get("phone_hash_hint"), canon_phone):
                hit = True
                an_fields.add("phone_hash_hint")
                an_formats.add(str(ev.get("phone_hash_hint")))
            if hit:
                if not is_erased_marker(ev.get("city")):
                    an_fields.add("city")
                file_hits += 1
        if file_hits:
            an_hits += file_hits
            an_matched_files.append(os.path.basename(fpath))
    locations.append({
        "location_key": "json_analytics",
        "label": "Files: data/analytics/*.json",
        "category": "Analytics events",
        "record_count": an_hits,
        "matched_files": an_matched_files,
        "fields_found": sorted(an_fields),
        "formats_seen": sorted(an_formats),
        "proposed_action": "anonymize_json_events" if an_hits else "no_pii_found",
        "business_data_preserved": "Aggregate event type, device category, and timestamp preserved.",
        "can_modify_safely": True,
        "note": (
            f"Found in {', '.join(an_matched_files)}. Replaces user ID, phone hint, and city with [ERASED]."
            if an_hits
            else f"Inspected {len(an_files)} monthly analytics file(s); no records matched this user."
        ),
    })

    # 8. data/exports/*.json
    ex_files = sorted(glob.glob(os.path.join(data_root, "exports", "*.json")))
    ex_hits = 0
    ex_fields: set[str] = set()
    ex_formats: set[str] = set()
    ex_matched_files: list[str] = []
    for fpath in ex_files:
        try:
            with open(fpath, "r", encoding="utf-8") as f:
                items = json.load(f)
        except Exception:
            continue
        file_hits = 0
        for rec in items:
            if rec.get("user_id") == user_id or (canon_phone and phone_matches(rec.get("ship_phone"), canon_phone)):
                has_pii = False
                if not is_erased_marker(rec.get("ship_address")):
                    ex_fields.add("ship_address")
                    has_pii = True
                if not is_erased_marker(rec.get("ship_phone")):
                    ex_fields.add("ship_phone")
                    _match_formats(ex_formats, rec.get("ship_phone"), canon_phone)
                    has_pii = True
                if has_pii:
                    file_hits += 1
        if file_hits:
            ex_hits += file_hits
            ex_matched_files.append(os.path.basename(fpath))
    locations.append({
        "location_key": "json_exports",
        "label": "Files: data/exports/*.json",
        "category": "Order exports",
        "record_count": ex_hits,
        "matched_files": ex_matched_files,
        "fields_found": sorted(ex_fields),
        "formats_seen": sorted(ex_formats),
        "proposed_action": "anonymize_export_records" if ex_hits else "no_pii_found",
        "business_data_preserved": "Exported order ID, item, amount, status, and date preserved.",
        "can_modify_safely": True,
        "note": (
            f"Found in {', '.join(ex_matched_files)}. Scrubs shipping address and phone fields while keeping order totals."
            if ex_hits
            else f"Inspected {len(ex_files)} export file(s); no active shipping PII matched."
        ),
    })

    # 9. data/cache/*.json
    cache_files = sorted(glob.glob(os.path.join(data_root, "cache", "*.json")))
    ca_hits = 0
    ca_fields: set[str] = set()
    ca_matched_files: list[str] = []
    for fpath in cache_files:
        try:
            with open(fpath, "r", encoding="utf-8") as f:
                cache_obj = json.load(f)
        except Exception:
            continue
        if isinstance(cache_obj, dict) and user_id in cache_obj:
            ca_hits += 1
            ca_matched_files.append(os.path.basename(fpath))
            entry = cache_obj[user_id]
            if isinstance(entry, dict):
                ca_fields.update(entry.keys())
    locations.append({
        "location_key": "json_cache",
        "label": "Files: data/cache/*.json",
        "category": "Session cache",
        "record_count": ca_hits,
        "matched_files": ca_matched_files,
        "fields_found": sorted(ca_fields),
        "formats_seen": [],
        "proposed_action": "remove_cache_entry" if ca_hits else "no_pii_found",
        "business_data_preserved": "None required (ephemeral session cache).",
        "can_modify_safely": True,
        "note": f"Removes user session key from {', '.join(ca_matched_files)}." if ca_hits else "No active session cache entry found.",
    })

    # 10. data/backups/*.json
    backup_files = sorted(glob.glob(os.path.join(data_root, "backups", "*.json")))
    bk_hits = 0
    bk_fields: set[str] = set()
    bk_formats: set[str] = set()
    bk_matched_files: list[str] = []
    for fpath in backup_files:
        try:
            with open(fpath, "r", encoding="utf-8") as f:
                bk_list = json.load(f)
        except Exception:
            continue
        file_hits = 0
        if isinstance(bk_list, list):
            for rec in bk_list:
                if rec.get("id") == user_id or (email and normalize_email(rec.get("email")) == email) or (canon_phone and phone_matches(rec.get("phone"), canon_phone)):
                    for fld in ("name", "email", "phone", "dob", "city", "pincode", "address"):
                        if not is_erased_marker(rec.get(fld)):
                            bk_fields.add(fld)
                            if fld == "phone":
                                bk_formats.add(str(rec.get(fld)))
                    if any(not is_erased_marker(rec.get(fld)) for fld in ("name", "email", "phone", "dob", "city", "pincode", "address")):
                        file_hits += 1
        if file_hits:
            bk_hits += file_hits
            bk_matched_files.append(os.path.basename(fpath))
    locations.append({
        "location_key": "json_backups",
        "label": "Files: data/backups/*.json",
        "category": "Backup snapshots",
        "record_count": bk_hits,
        "matched_files": bk_matched_files,
        "fields_found": sorted(bk_fields),
        "formats_seen": sorted(bk_formats),
        "proposed_action": "anonymize_backup_record" if bk_hits else "no_pii_found",
        "business_data_preserved": "Pseudonymous erased tombstone ID kept so backup stays structurally valid.",
        "can_modify_safely": True,
        "note": f"Scrubs all personal fields in {', '.join(bk_matched_files)}." if bk_hits else "No unredacted personal backup record found.",
    })

    total_modifiable_hits = sum(loc["record_count"] for loc in locations if loc["can_modify_safely"])
    total_locations_with_pii = sum(1 for loc in locations if loc["record_count"] > 0 and loc["can_modify_safely"])

    all_phone_formats = sorted({f for loc in locations for f in loc.get("formats_seen", []) if f and f != user_id})

    return {
        "user_id": user_id,
        "display_name": db_user["name"] if db_user else user_id,
        "total_locations_inspected": len(locations),
        "locations_with_modifiable_pii": total_locations_with_pii,
        "total_modifiable_records": total_modifiable_hits,
        "phone_formats_detected": all_phone_formats,
        "locations": locations,
    }

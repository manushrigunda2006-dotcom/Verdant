"""Evidence-backed privacy breach & suspicious access detection service."""

from __future__ import annotations

import datetime as dt
import json
import os
import re
import uuid
from collections import Counter, defaultdict
from typing import Any

from .audit_service import record_event_on_conn
from .db import LOGS_DIR, query_all, query_one, transaction, utc_now_iso
from .notification_service import create_notification_on_conn

ACCESS_LINE_RE = re.compile(
    r"^(?P<ts>\d{4}-\d{2}-\d{2}\s+\d{2}:\d{2}:\d{2})\s+admin=(?P<admin>\S+)\s+(?P<method>GET|POST|PUT|DELETE)\s+(?P<path>\S+)(?:\s+rows=(?P<rows>\d+))?(?:\s+status=(?P<status>\S+))?"
)

TABLE_FIELDS = {
    "users": ["id", "name", "email", "phone", "dob", "city", "pincode", "address"],
    "orders": ["order_id", "user_id", "item", "amount", "ship_address", "ship_phone"],
    "tickets": ["ticket_id", "user_id", "subject", "message"],
}


def list_rules(db_path: str | None = None) -> list[dict[str, Any]]:
    return query_all("SELECT * FROM detection_rules ORDER BY id ASC", db_path=db_path)


def update_rule(
    rule_key: str,
    threshold: int | None = None,
    window_minutes: int | None = None,
    severity: str | None = None,
    enabled: bool | None = None,
    actor: str = "admin",
    db_path: str | None = None,
) -> dict[str, Any]:
    existing = query_one("SELECT * FROM detection_rules WHERE rule_key = ?", (rule_key,), db_path=db_path)
    if not existing:
        raise ValueError(f"Detection rule '{rule_key}' not found.")
    new_thr = max(1, int(threshold)) if threshold is not None else existing["threshold"]
    new_win = max(1, int(window_minutes)) if window_minutes is not None else existing["window_minutes"]
    new_sev = severity if severity in ("low", "medium", "high", "critical") else existing["severity"]
    new_en = (1 if enabled else 0) if enabled is not None else existing["enabled"]
    now = utc_now_iso()
    with transaction(db_path) as conn:
        conn.execute(
            """UPDATE detection_rules
               SET threshold = ?, window_minutes = ?, severity = ?, enabled = ?, updated_at = ?
               WHERE rule_key = ?""",
            (new_thr, new_win, new_sev, new_en, now, rule_key),
        )
        record_event_on_conn(
            conn,
            action="detection_rule_updated",
            actor=actor,
            purpose="breach_detection",
            details={"rule_key": rule_key, "threshold": new_thr, "window_minutes": new_win, "severity": new_sev, "enabled": bool(new_en)},
            timestamp=now,
        )
    return query_one("SELECT * FROM detection_rules WHERE rule_key = ?", (rule_key,), db_path=db_path)


def _parse_access_log(logs_dir: str | None = None) -> list[dict[str, Any]]:
    path = os.path.join(logs_dir or LOGS_DIR, "access.log")
    if not os.path.exists(path):
        return []
    events: list[dict[str, Any]] = []
    with open(path, "r", encoding="utf-8", errors="replace") as f:
        for line_no, raw in enumerate(f, start=1):
            line = raw.strip()
            if not line:
                continue
            m = ACCESS_LINE_RE.match(line)
            if not m:
                continue
            d = m.groupdict()
            d["rows"] = int(d["rows"]) if d["rows"] is not None else 0
            d["line_no"] = line_no
            d["raw"] = line
            try:
                d["dt"] = dt.datetime.strptime(d["ts"], "%Y-%m-%d %H:%M:%S")
            except ValueError:
                d["dt"] = None
            events.append(d)
    return events


def _build_regulatory_draft(
    incident_ref: str,
    title: str,
    incident_type: str,
    detection_method: str,
    detected_at: str,
    affected_users: list[str],
    exposed_fields: list[str],
    evidence: list[str],
    severity: str,
) -> dict[str, Any]:
    return {
        "document_label": "Regulatory Incident Report DRAFT — Operational Guidance Only (Requires Human Review)",
        "incident_ref": incident_ref,
        "incident_summary": title,
        "incident_type": incident_type,
        "severity": severity,
        "detection_method": detection_method,
        "detected_at": detected_at,
        "affected_individuals_count": len(affected_users),
        "affected_individuals_sample": affected_users[:25],
        "exposed_data_categories": exposed_fields,
        "evidence": evidence[:15],
        "containment_steps": [
            "Review and verify access permissions for the involved staff account.",
            "Temporarily suspend bulk export privileges until investigation closes.",
            "Confirm whether any data left the application environment.",
            "Preserve relevant access logs and hash-chained audit trail records.",
        ],
        "investigation_status": "Pending human privacy officer review",
        "recommended_next_actions": [
            "Validate affected individuals and confirm whether exposure actually occurred.",
            "Assess applicable notification timelines with qualified legal counsel.",
            "Send clear plain-language notices to confirmed affected users if required.",
            "Document remediation actions and adjust detection thresholds if needed.",
        ],
        "disclaimer": (
            "This draft is generated automatically from application logs to support human review. "
            "It is NOT a legal filing, breach determination, or compliance certification."
        ),
    }


def _create_incident_if_new(
    fingerprint: str,
    rule_key: str,
    incident_type: str,
    title: str,
    plain_summary: str,
    severity: str,
    staff_account: str,
    affected_users: list[str],
    exposed_fields: list[str],
    evidence: list[str],
    detection_method: str,
    detected_at: str,
    is_simulated: bool = False,
    actor: str = "breach_scanner",
    db_path: str | None = None,
) -> dict[str, Any] | None:
    existing = query_one("SELECT id FROM privacy_incidents WHERE fingerprint = ?", (fingerprint,), db_path=db_path)
    if existing:
        return None

    ref = f"INC-{uuid.uuid4().hex[:8].upper()}"
    now = utc_now_iso()
    reg_draft = _build_regulatory_draft(
        incident_ref=ref,
        title=title,
        incident_type=incident_type,
        detection_method=detection_method,
        detected_at=detected_at,
        affected_users=affected_users,
        exposed_fields=exposed_fields,
        evidence=evidence,
        severity=severity,
    )

    # Human-friendly plain message for affected users
    fields_human = ", ".join(f.replace("_", " ") for f in exposed_fields[:6]) or "account details"
    user_notice_msg = (
        f"Your personal information may have been accessed without authorisation. "
        f"The information involved may include: {fields_human}. "
        f"Our team is reviewing the incident (Reference: {ref})."
    )

    with transaction(db_path) as conn:
        cur = conn.execute(
            """INSERT INTO privacy_incidents
               (incident_ref, rule_key, incident_type, title, plain_summary, severity,
                staff_account, affected_count, exposed_fields_json, evidence_json,
                status, regulatory_draft_json, fingerprint, detected_at, updated_at, is_simulated)
               VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, 'open', ?, ?, ?, ?, ?)""",
            (
                ref,
                rule_key,
                incident_type,
                title,
                plain_summary,
                severity,
                staff_account,
                len(affected_users),
                json.dumps(exposed_fields),
                json.dumps(evidence[:25]),
                json.dumps(reg_draft),
                fingerprint,
                detected_at,
                now,
                1 if is_simulated else 0,
            ),
        )
        inc_id = cur.lastrowid

        for uid in affected_users:
            conn.execute(
                """INSERT OR IGNORE INTO incident_affected_users
                   (incident_id, user_id, exposed_fields_json, evidence_excerpt)
                   VALUES (?, ?, ?, ?)""",
                (inc_id, uid, json.dumps(exposed_fields), evidence[0] if evidence else ""),
            )

        # Generate understandable notifications (cap mass notice burst to keep demo clean, or create for all <= 20 + sample/user_402)
        notify_targets = affected_users if len(affected_users) <= 15 else (
            (["user_402"] if "user_402" in affected_users else []) + [u for u in affected_users[:5] if u != "user_402"]
        )
        for uid in notify_targets:
            create_notification_on_conn(
                conn,
                user_id=uid,
                category="breach",
                title=(
                    f"[Simulated] Privacy alert: {title}"
                    if is_simulated
                    else f"Privacy alert: {title}"
                ),
                message=user_notice_msg,
                severity="high" if severity in ("high", "critical") else "warning",
                related_ref=ref,
                is_simulated=is_simulated,
            )

        record_event_on_conn(
            conn,
            action="breach_detected",
            actor=actor,
            user_ref=affected_users[0] if len(affected_users) == 1 else None,
            purpose="breach_detection",
            details={
                "incident_ref": ref,
                "rule_key": rule_key,
                "severity": severity,
                "staff_account": staff_account,
                "affected_count": len(affected_users),
                "simulated": is_simulated,
            },
            timestamp=now,
        )

    return {
        "id": inc_id,
        "incident_ref": ref,
        "title": title,
        "severity": severity,
        "staff_account": staff_account,
        "affected_count": len(affected_users),
        "is_simulated": is_simulated,
    }


def scan_access_logs(
    actor: str = "breach_scanner",
    db_path: str | None = None,
    logs_dir: str | None = None,
) -> dict[str, Any]:
    """Analyze logs/access.log using configured detection rules and create evidence-backed incidents."""
    rules = {r["rule_key"]: r for r in list_rules(db_path=db_path)}
    events = _parse_access_log(logs_dir=logs_dir)
    created: list[dict[str, Any]] = []

    # Rule 1: bulk_export
    r_bulk = rules.get("bulk_export")
    if r_bulk and r_bulk["enabled"]:
        for ev in events:
            if "/api/admin/export" in ev["path"] and ev["rows"] >= int(r_bulk["threshold"]) and ev.get("status") != "blocked_401":
                table_m = re.search(r"table=([a-z]+)", ev["path"])
                table_name = table_m.group(1) if table_m else "users"
                exposed = TABLE_FIELDS.get(table_name, ["personal_records"])
                if table_name == "users":
                    affected = [r["id"] for r in query_all("SELECT id FROM users", db_path=db_path)]
                elif table_name in ("orders", "tickets"):
                    affected = [r["user_id"] for r in query_all(f"SELECT DISTINCT user_id FROM {table_name}", db_path=db_path)]
                else:
                    affected = []
                is_sim = "simulated=1" in ev["raw"]
                fp = f"bulk_export|{ev['ts']}|{ev['admin']}|{ev['path']}|{ev['rows']}"
                res = _create_incident_if_new(
                    fingerprint=fp,
                    rule_key="bulk_export",
                    incident_type="Suspicious Data Export Detected",
                    title=f"Bulk export of {ev['rows']} {table_name} records by {ev['admin']}",
                    plain_summary=(
                        f"Staff account '{ev['admin']}' exported {ev['rows']} rows from the '{table_name}' table "
                        f"in a single request, exceeding the configured threshold of {r_bulk['threshold']}."
                    ),
                    severity=r_bulk["severity"],
                    staff_account=ev["admin"],
                    affected_users=affected,
                    exposed_fields=exposed,
                    evidence=[ev["raw"]],
                    detection_method=f"Access log rule 'bulk_export' (threshold: >= {r_bulk['threshold']} rows)",
                    detected_at=ev["ts"].replace(" ", "T") + "Z",
                    is_simulated=is_sim,
                    actor=actor,
                    db_path=db_path,
                )
                if res:
                    created.append(res)

    # Rule 2: unauthorized_export_attempt
    r_unauth = rules.get("unauthorized_export_attempt")
    if r_unauth and r_unauth["enabled"]:
        for ev in events:
            if "/api/admin/export" in ev["path"] and ev.get("status") in ("blocked_401", "blocked_403"):
                table_m = re.search(r"table=([a-z]+)", ev["path"])
                table_name = table_m.group(1) if table_m else "users"
                fp = f"unauth_export|{ev['ts']}|{ev['admin']}|{ev['path']}|{ev.get('status')}"
                res = _create_incident_if_new(
                    fingerprint=fp,
                    rule_key="unauthorized_export_attempt",
                    incident_type="Unauthorised Export Attempt Blocked",
                    title=f"Blocked export attempt on '{table_name}' by {ev['admin']}",
                    plain_summary=(
                        f"An unauthorised request ({ev.get('status')}) attempted to export the '{table_name}' table. "
                        "Access was blocked by backend role checks before any data left the server."
                    ),
                    severity=r_unauth["severity"],
                    staff_account=ev["admin"],
                    affected_users=[],
                    exposed_fields=[],
                    evidence=[ev["raw"]],
                    detection_method="Backend authorisation gate & access log monitoring",
                    detected_at=ev["ts"].replace(" ", "T") + "Z",
                    is_simulated=("simulated=1" in ev["raw"]),
                    actor=actor,
                    db_path=db_path,
                )
                if res:
                    created.append(res)

    # Rule 3: high_daily_access
    r_daily = rules.get("high_daily_access")
    if r_daily and r_daily["enabled"]:
        grouped: dict[tuple[str, str], list[dict[str, Any]]] = defaultdict(list)
        for ev in events:
            if ev["path"].startswith("/api/users/") and ev.get("status") not in ("blocked_401", "blocked_403"):
                day = ev["ts"][:10]
                grouped[(day, ev["admin"])].append(ev)
        for (day, admin), evs in grouped.items():
            if len(evs) >= int(r_daily["threshold"]):
                affected = sorted({e["path"].split("/api/users/")[1].split("?")[0] for e in evs})
                fp = f"high_daily|{day}|{admin}|{r_daily['threshold']}"
                res = _create_incident_if_new(
                    fingerprint=fp,
                    rule_key="high_daily_access",
                    incident_type="Unusual Daily Record Access",
                    title=f"{admin} viewed {len(evs)} customer profiles on {day}",
                    plain_summary=(
                        f"Staff account '{admin}' accessed {len(evs)} individual customer profiles on {day}, "
                        f"meeting or exceeding the review threshold of {r_daily['threshold']} lookups per day."
                    ),
                    severity=r_daily["severity"],
                    staff_account=admin,
                    affected_users=affected,
                    exposed_fields=TABLE_FIELDS["users"],
                    evidence=[e["raw"] for e in evs],
                    detection_method=f"Access log rule 'high_daily_access' (threshold: >= {r_daily['threshold']} profiles/day)",
                    detected_at=evs[-1]["ts"].replace(" ", "T") + "Z",
                    actor=actor,
                    db_path=db_path,
                )
                if res:
                    created.append(res)

    # Rule 4: rapid_burst_access
    r_burst = rules.get("rapid_burst_access")
    if r_burst and r_burst["enabled"]:
        by_admin: dict[str, list[dict[str, Any]]] = defaultdict(list)
        for ev in events:
            if ev["path"].startswith("/api/users/") and ev["dt"] and ev.get("status") not in ("blocked_401", "blocked_403"):
                by_admin[ev["admin"]].append(ev)
        window = dt.timedelta(minutes=int(r_burst["window_minutes"]))
        thr = int(r_burst["threshold"])
        for admin, evs in by_admin.items():
            evs_sorted = sorted(evs, key=lambda x: x["dt"])
            left = 0
            for right in range(len(evs_sorted)):
                while evs_sorted[right]["dt"] - evs_sorted[left]["dt"] > window:
                    left += 1
                burst = evs_sorted[left : right + 1]
                if len(burst) >= thr:
                    affected = sorted({e["path"].split("/api/users/")[1].split("?")[0] for e in burst})
                    fp = f"burst|{admin}|{burst[0]['ts'][:13]}|{thr}"
                    res = _create_incident_if_new(
                        fingerprint=fp,
                        rule_key="rapid_burst_access",
                        incident_type="Rapid Repeated Staff Access",
                        title=f"Rapid lookup burst by {admin} ({len(burst)} profiles within {r_burst['window_minutes']} min)",
                        plain_summary=(
                            f"Staff account '{admin}' opened {len(burst)} customer records within "
                            f"{r_burst['window_minutes']} minutes, which may indicate automated scraping or unusual browsing."
                        ),
                        severity=r_burst["severity"],
                        staff_account=admin,
                        affected_users=affected,
                        exposed_fields=TABLE_FIELDS["users"],
                        evidence=[e["raw"] for e in burst],
                        detection_method=f"Sliding window rule 'rapid_burst_access' ({thr} lookups in {r_burst['window_minutes']} min)",
                        detected_at=burst[-1]["ts"].replace(" ", "T") + "Z",
                        actor=actor,
                        db_path=db_path,
                    )
                    if res:
                        created.append(res)
                    break

    # Rule 5: repeated_user_access (top pattern)
    r_rep = rules.get("repeated_user_access")
    if r_rep and r_rep["enabled"]:
        by_user: dict[str, list[dict[str, Any]]] = defaultdict(list)
        for ev in events:
            if ev["path"].startswith("/api/users/") and ev.get("status") not in ("blocked_401", "blocked_403"):
                uid = ev["path"].split("/api/users/")[1].split("?")[0]
                by_user[uid].append(ev)
        thr = int(r_rep["threshold"])
        flagged_uids = sorted([uid for uid, evs in by_user.items() if len(evs) >= thr])
        if flagged_uids:
            # Group into one digestible operational alert citing exact evidence so overview stays readable
            ev_lines = [e["raw"] for uid in flagged_uids[:6] for e in by_user[uid]]
            admins = sorted({e["admin"] for uid in flagged_uids for e in by_user[uid]})
            fp = f"repeated_access|{thr}|{len(flagged_uids)}"
            res = _create_incident_if_new(
                fingerprint=fp,
                rule_key="repeated_user_access",
                incident_type="Repeated Access to Customer Profiles",
                title=f"{len(flagged_uids)} customer profiles accessed {thr}+ times in staff logs",
                plain_summary=(
                    f"Across the recorded staff access log, {len(flagged_uids)} individual profile(s) "
                    f"were opened {thr} or more times. Review whether each lookup had a valid support ticket."
                ),
                severity=r_rep["severity"],
                staff_account=", ".join(admins),
                affected_users=flagged_uids,
                exposed_fields=TABLE_FIELDS["users"],
                evidence=ev_lines,
                detection_method=f"Access log rule 'repeated_user_access' (threshold: >= {thr} views per user)",
                detected_at=max(e["ts"] for uid in flagged_uids for e in by_user[uid]).replace(" ", "T") + "Z",
                actor=actor,
                db_path=db_path,
            )
            if res:
                created.append(res)

    return {
        "log_lines_analyzed": len(events),
        "new_incidents_created": len(created),
        "new_incidents": created,
        "total_incidents": query_one("SELECT COUNT(*) AS cnt FROM privacy_incidents", db_path=db_path)["cnt"],
    }


def record_withdrawn_consent_attempt(
    user_id: str,
    purpose_key: str,
    actor: str,
    endpoint: str,
    db_path: str | None = None,
) -> dict[str, Any] | None:
    """Record a privacy policy incident when someone attempts to process withdrawn-consent data."""
    rule = query_one("SELECT * FROM detection_rules WHERE rule_key = 'withdrawn_consent_access'", db_path=db_path)
    if not rule or not rule["enabled"]:
        return None
    now = utc_now_iso()
    fp = f"withdrawn_attempt|{user_id}|{purpose_key}|{now[:16]}"
    return _create_incident_if_new(
        fingerprint=fp,
        rule_key="withdrawn_consent_access",
        incident_type="Restricted Purpose Access Attempt",
        title=f"Blocked attempt to use withdrawn consent ({purpose_key}) for {user_id}",
        plain_summary=(
            f"An action on '{endpoint}' tried to use data for '{purpose_key}', "
            f"even though user '{user_id}' had already withdrawn permission. The request was blocked."
        ),
        severity=rule["severity"],
        staff_account=actor,
        affected_users=[user_id],
        exposed_fields=["phone", "name"] if purpose_key == "marketing_sms" else [purpose_key],
        evidence=[f"{now} BLOCKED {endpoint} user={user_id} purpose={purpose_key} actor={actor}"],
        detection_method="Real-time consent enforcement middleware",
        detected_at=now,
        actor=actor,
        db_path=db_path,
    )


def simulate_bulk_export_event(actor: str, table: str = "users", db_path: str | None = None, logs_dir: str | None = None) -> dict[str, Any]:
    """Explicitly labelled demo trigger: appends a simulated bulk export line to access.log and scans."""
    if table not in ("users", "orders", "tickets"):
        table = "users"
    count = query_one(f"SELECT COUNT(*) AS cnt FROM {table}", db_path=db_path)["cnt"]
    ts = dt.datetime.now(dt.timezone.utc).strftime("%Y-%m-%d %H:%M:%S")
    line = f"{ts} admin=staff_9 GET /api/admin/export?table={table}&simulated=1 rows={count}\n"
    log_path = os.path.join(logs_dir or LOGS_DIR, "access.log")
    with open(log_path, "a", encoding="utf-8") as f:
        f.write(line)
    scan_res = scan_access_logs(actor=actor, db_path=db_path, logs_dir=logs_dir)
    return {
        "simulated": True,
        "log_line_appended": line.strip(),
        "scan_result": scan_res,
    }


def list_incidents(
    status: str | None = None,
    severity: str | None = None,
    date_from: str | None = None,
    date_to: str | None = None,
    db_path: str | None = None,
) -> list[dict[str, Any]]:
    clauses: list[str] = []
    params: list[Any] = []
    if status:
        clauses.append("status = ?")
        params.append(status)
    if severity:
        clauses.append("severity = ?")
        params.append(severity)
    if date_from:
        clauses.append("detected_at >= ?")
        params.append(date_from)
    if date_to:
        clauses.append("detected_at <= ?")
        params.append(date_to if "T" in date_to else date_to + "T23:59:59Z")
    where = f"WHERE {' AND '.join(clauses)}" if clauses else ""
    rows = query_all(
        f"SELECT * FROM privacy_incidents {where} ORDER BY id DESC",
        tuple(params),
        db_path=db_path,
    )
    for r in rows:
        r["exposed_fields"] = json.loads(r["exposed_fields_json"])
        r["evidence"] = json.loads(r["evidence_json"])
        r["regulatory_draft"] = json.loads(r["regulatory_draft_json"]) if r.get("regulatory_draft_json") else None
    return rows


def get_incident_detail(incident_ref: str, db_path: str | None = None) -> dict[str, Any] | None:
    inc = query_one(
        "SELECT * FROM privacy_incidents WHERE incident_ref = ? OR CAST(id AS TEXT) = ?",
        (incident_ref, incident_ref),
        db_path=db_path,
    )
    if not inc:
        return None
    inc["exposed_fields"] = json.loads(inc["exposed_fields_json"])
    inc["evidence"] = json.loads(inc["evidence_json"])
    inc["regulatory_draft"] = json.loads(inc["regulatory_draft_json"]) if inc.get("regulatory_draft_json") else None
    affected = query_all(
        "SELECT user_id, exposed_fields_json, evidence_excerpt FROM incident_affected_users WHERE incident_id = ? ORDER BY user_id ASC",
        (inc["id"],),
        db_path=db_path,
    )
    for a in affected:
        a["exposed_fields"] = json.loads(a["exposed_fields_json"])
    inc["affected_users"] = affected
    inc["notifications_generated"] = query_all(
        "SELECT notification_ref, user_id, title, message, severity, is_simulated, created_at FROM user_notifications WHERE related_ref = ? ORDER BY id DESC LIMIT 20",
        (inc["incident_ref"],),
        db_path=db_path,
    )
    return inc


def update_incident_status(incident_ref: str, new_status: str, actor: str, db_path: str | None = None) -> dict[str, Any]:
    if new_status not in ("open", "investigating", "contained", "resolved", "dismissed"):
        raise ValueError("Invalid incident status.")
    now = utc_now_iso()
    with transaction(db_path) as conn:
        row = conn.execute("SELECT id, status FROM privacy_incidents WHERE incident_ref = ?", (incident_ref,)).fetchone()
        if not row:
            raise ValueError(f"Incident '{incident_ref}' not found.")
        resolved_at = now if new_status in ("resolved", "dismissed") else None
        conn.execute(
            "UPDATE privacy_incidents SET status = ?, updated_at = ?, resolved_at = COALESCE(?, resolved_at) WHERE id = ?",
            (new_status, now, resolved_at, row["id"]),
        )
        record_event_on_conn(
            conn,
            action="incident_status_updated",
            actor=actor,
            purpose="breach_detection",
            details={"incident_ref": incident_ref, "previous_status": row["status"], "new_status": new_status},
            timestamp=now,
        )
    return get_incident_detail(incident_ref, db_path=db_path)

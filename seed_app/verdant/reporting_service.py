"""Operational reporting and CSV/JSON export service."""

from __future__ import annotations

import csv
import io
import json
from typing import Any

from .audit_service import list_events
from .breach_detection_service import list_incidents
from .consent_service import get_consent_history
from .db import utc_now_iso
from .erasure_service import list_erasure_requests

DISCLAIMER = (
    "Operational guidance only — generated from live application records. "
    "This report is NOT a legal compliance certification or regulatory opinion."
)


def generate_report(
    report_type: str,
    date_from: str | None = None,
    date_to: str | None = None,
    status: str | None = None,
    db_path: str | None = None,
) -> dict[str, Any]:
    now = utc_now_iso()
    if report_type == "consent_activity":
        rows = get_consent_history(action=status if status in ("granted", "withdrawn") else None, date_from=date_from, date_to=date_to, limit=1000, db_path=db_path)
        title = "Consent Activity Report"
        columns = ["timestamp", "user_id", "purpose_key", "purpose_title", "action", "previous_status", "consent_version", "actor", "source", "audit_event_id"]
    elif report_type == "consent_withdrawals":
        rows = get_consent_history(action="withdrawn", date_from=date_from, date_to=date_to, limit=1000, db_path=db_path)
        title = "Consent Withdrawal Report"
        columns = ["timestamp", "user_id", "purpose_key", "purpose_title", "previous_status", "consent_version", "actor", "source", "audit_event_id"]
    elif report_type == "erasure_activity":
        rows = list_erasure_requests(status=status or None, date_from=date_from, date_to=date_to, limit=500, db_path=db_path)
        title = "Erasure Activity Report"
        columns = ["request_ref", "user_id", "status", "requested_by", "requested_at", "completed_at", "certificate_id", "request_reason"]
    elif report_type == "privacy_incidents":
        rows = list_incidents(status=status or None, date_from=date_from, date_to=date_to, db_path=db_path)
        title = "Privacy Incident Report"
        columns = ["incident_ref", "detected_at", "incident_type", "severity", "staff_account", "affected_count", "status", "is_simulated", "title"]
    elif report_type == "audit_activity":
        rows = list_events(action=status or None, date_from=date_from, date_to=date_to, limit=1000, db_path=db_path)
        title = "Audit Trail Activity Report"
        columns = ["event_id", "timestamp", "user_ref", "action", "purpose", "actor", "prev_hash", "record_hash"]
    else:
        raise ValueError(f"Unknown report type '{report_type}'.")

    clean_rows = []
    for r in rows:
        item = {}
        for col in columns:
            val = r.get(col)
            if isinstance(val, (list, dict)):
                item[col] = json.dumps(val)
            else:
                item[col] = val
        clean_rows.append(item)

    return {
        "report_type": report_type,
        "title": title,
        "generated_at": now,
        "filters": {"date_from": date_from, "date_to": date_to, "status": status},
        "row_count": len(clean_rows),
        "columns": columns,
        "rows": clean_rows,
        "disclaimer": DISCLAIMER,
    }


def to_csv(report: dict[str, Any]) -> str:
    buf = io.StringIO()
    writer = csv.writer(buf)
    writer.writerow([f"# {report['title']} — {report['disclaimer']}"])
    writer.writerow([f"# Generated: {report['generated_at']} | Rows: {report['row_count']}"])
    writer.writerow(report["columns"])
    for r in report["rows"]:
        writer.writerow(["" if r.get(c) is None else str(r.get(c)) for c in report["columns"]])
    return buf.getvalue()

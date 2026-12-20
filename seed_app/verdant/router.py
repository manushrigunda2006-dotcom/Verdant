"""HTTP router, RBAC enforcement, static serving, and seed app hooks for VERDANT."""

from __future__ import annotations

import datetime as dt
import http.cookies
import json
import mimetypes
import os
import time
import urllib.parse
from typing import Any

from . import PRODUCT_NAME, SUBTITLE, TAGLINE, __version__
from .audit_service import get_audit_summary, list_events, record_event, verify_chain
from .auth import (
    actor_label,
    authenticate,
    can_manage_consent,
    can_view_user,
    get_session_account,
    is_admin,
    is_privileged,
    list_accounts,
    revoke_session,
)
from .breach_detection_service import (
    get_incident_detail,
    list_incidents,
    list_rules,
    scan_access_logs,
    simulate_bulk_export_event,
    update_incident_status,
    update_rule,
)
from .consent_middleware import check_purpose_consent
from .consent_service import (
    get_consent_history,
    get_consent_overview,
    get_user_consents,
    grant_consent,
    list_purposes,
    withdraw_consent,
)
from .data_discovery_service import discover_user_data
from .db import BASE_DIR, IS_VERCEL, LOGS_DIR, SOURCE_DIR, init_db, query_all, query_one, transaction, utc_now_iso
from .erasure_service import (
    create_erasure_preview,
    execute_erasure,
    execute_retention_cleanup,
    get_erasure_certificate,
    get_retention_overview,
    list_erasure_requests,
    simulate_retention_notification,
)
from .notification_service import list_notifications, mark_read
from .reporting_service import generate_report, to_csv
from .certificate_renderer import render_certificate_html
from .sql_export_service import generate_mysql_dump

STATIC_DIR = os.path.join(SOURCE_DIR, "static")
SESSION_COOKIE_NAME = "verdant_session"


def bootstrap_verdant() -> None:
    """Initialize schema, default accounts, and analyze existing access logs."""
    init_db()
    scan_access_logs(actor="startup_scanner")


def _append_log(filename: str, line: str) -> None:
    path = os.path.join(LOGS_DIR, filename)
    os.makedirs(LOGS_DIR, exist_ok=True)
    with open(path, "a", encoding="utf-8") as f:
        f.write(time.strftime("%Y-%m-%d %H:%M:%S ") + line + "\n")


def _extract_token(handler: Any) -> str | None:
    auth_header = handler.headers.get("Authorization", "")
    if auth_header.startswith("Bearer "):
        return auth_header[7:].strip()
    cookie_header = handler.headers.get("Cookie", "")
    if cookie_header:
        c = http.cookies.SimpleCookie()
        try:
            c.load(cookie_header)
            if SESSION_COOKIE_NAME in c:
                return c[SESSION_COOKIE_NAME].value
        except Exception:
            pass
    return None


def _send_json(handler: Any, status: int, payload: Any, extra_headers: dict[str, str] | None = None) -> None:
    body = json.dumps(payload, indent=1).encode("utf-8")
    handler.send_response(status)
    handler.send_header("Content-Type", "application/json; charset=utf-8")
    handler.send_header("Content-Length", str(len(body)))
    handler.send_header("X-Content-Type-Options", "nosniff")
    handler.send_header("X-Frame-Options", "DENY")
    handler.send_header("Cache-Control", "no-store")
    if extra_headers:
        for k, v in extra_headers.items():
            handler.send_header(k, v)
    handler.end_headers()
    handler.wfile.write(body)


def _send_text(
    handler: Any,
    status: int,
    text: str,
    content_type: str = "text/plain; charset=utf-8",
    filename: str | None = None,
) -> None:
    body = text.encode("utf-8")
    handler.send_response(status)
    handler.send_header("Content-Type", content_type)
    handler.send_header("Content-Length", str(len(body)))
    handler.send_header("X-Content-Type-Options", "nosniff")
    if filename:
        handler.send_header("Content-Disposition", f'attachment; filename="{filename}"')
    handler.end_headers()
    handler.wfile.write(body)


def _read_json_body(handler: Any) -> dict[str, Any]:
    length_s = handler.headers.get("Content-Length", "0")
    try:
        length = int(length_s)
    except ValueError:
        return {}
    if length <= 0:
        return {}
    if length > 2_000_000:
        raise ValueError("Request body too large.")
    raw = handler.rfile.read(length)
    data = json.loads(raw.decode("utf-8"))
    if not isinstance(data, dict):
        raise ValueError("JSON body must be an object.")
    return data


def _serve_static(handler: Any, req_path: str) -> bool:
    if req_path == "/" or req_path == "":
        target = os.path.join(STATIC_DIR, "index.html")
    else:
        rel = req_path.lstrip("/")
        if rel.startswith("static/"):
            rel = rel[7:]
        candidate = os.path.normpath(os.path.join(STATIC_DIR, rel))
        if not candidate.startswith(os.path.normpath(STATIC_DIR)):
            return False
        if os.path.isfile(candidate):
            target = candidate
        else:
            # SPA route fallback (never hijack /api/)
            if req_path.startswith("/api/"):
                return False
            target = os.path.join(STATIC_DIR, "index.html")

    if not os.path.isfile(target):
        return False
    mime, _ = mimetypes.guess_type(target)
    if target.endswith(".svg"):
        mime = "image/svg+xml"
    elif target.endswith(".js"):
        mime = "application/javascript; charset=utf-8"
    elif target.endswith(".css"):
        mime = "text/css; charset=utf-8"
    elif target.endswith(".html"):
        mime = "text/html; charset=utf-8"
    with open(target, "rb") as f:
        data = f.read()
    handler.send_response(200)
    handler.send_header("Content-Type", mime or "application/octet-stream")
    handler.send_header("Content-Length", str(len(data)))
    handler.send_header("X-Content-Type-Options", "nosniff")
    handler.end_headers()
    handler.wfile.write(data)
    return True


def _is_minor(dob_str: str | None, threshold: int = 18) -> bool:
    if not dob_str:
        return False
    try:
        dob = dt.date.fromisoformat(dob_str[:10])
        today = dt.date(2026, 12, 20)
        age = today.year - dob.year - ((today.month, today.day) < (dob.month, dob.day))
        return age < threshold
    except Exception:
        return False


def _calc_age(dob_str: str | None) -> int | None:
    if not dob_str:
        return None
    try:
        dob = dt.date.fromisoformat(dob_str[:10])
        today = dt.date(2026, 12, 20)
        return today.year - dob.year - ((today.month, today.day) < (dob.month, dob.day))
    except Exception:
        return None


def _build_dashboard_data(account: dict[str, Any]) -> dict[str, Any]:
    total_users = query_one("SELECT COUNT(*) AS cnt FROM users")["cnt"]
    erased_users = query_one("SELECT COUNT(*) AS cnt FROM users WHERE name LIKE '[ERASED%'")["cnt"]
    minor_users = query_one("SELECT COUNT(*) AS cnt FROM users WHERE dob IS NOT NULL AND dob > '2008-12-20'")["cnt"]
    total_orders = query_one("SELECT COUNT(*) AS cnt FROM orders")["cnt"]
    total_tickets = query_one("SELECT COUNT(*) AS cnt FROM tickets")["cnt"]
    marketing_rows = query_one("SELECT COUNT(*) AS cnt FROM marketing_list")["cnt"]

    consent_ov = get_consent_overview()
    pending_erasure = query_one("SELECT COUNT(*) AS cnt FROM erasure_requests WHERE status IN ('pending', 'previewed')")["cnt"]
    completed_erasure = query_one("SELECT COUNT(*) AS cnt FROM erasure_requests WHERE status = 'completed'")["cnt"]
    failed_erasure = query_one("SELECT COUNT(*) AS cnt FROM erasure_requests WHERE status = 'failed'")["cnt"]

    inc_total = query_one("SELECT COUNT(*) AS cnt FROM privacy_incidents")["cnt"]
    inc_by_status = query_all("SELECT status, COUNT(*) AS cnt FROM privacy_incidents GROUP BY status")
    inc_by_sev = query_all("SELECT severity, COUNT(*) AS cnt FROM privacy_incidents GROUP BY severity")

    recent_events = list_events(limit=12)
    audit_sum = get_audit_summary()

    # Check unread notifications for this user (or all for officers/admins)
    if account["role"] == "user" and account.get("linked_user_id"):
        unread_ntf = query_one(
            "SELECT COUNT(*) AS cnt FROM user_notifications WHERE user_id = ? AND is_read = 0",
            (account["linked_user_id"],),
        )["cnt"]
    else:
        unread_ntf = query_one("SELECT COUNT(*) AS cnt FROM user_notifications WHERE is_read = 0")["cnt"]

    return {
        "summary": {
            "total_users": total_users,
            "active_users": total_users - erased_users,
            "erased_users": erased_users,
            "minor_users": minor_users,
            "total_orders": total_orders,
            "total_tickets": total_tickets,
            "marketing_list_count": marketing_rows,
            "active_consents": consent_ov["total_granted"],
            "withdrawn_consents": consent_ov["total_withdrawn"],
            "legacy_unverified_marketing": consent_ov["legacy_unverified_marketing"],
            "pending_erasures": pending_erasure,
            "completed_erasures": completed_erasure,
            "failed_erasures": failed_erasure,
            "detected_incidents": inc_total,
            "open_incidents": sum(r["cnt"] for r in inc_by_status if r["status"] in ("open", "investigating")),
            "audit_events": audit_sum["total"],
            "unread_notifications": unread_ntf,
        },
        "consent_distribution": consent_ov["by_purpose"],
        "erasure_status": [
            {"status": "Pending / Previewed", "count": pending_erasure},
            {"status": "Completed", "count": completed_erasure},
            {"status": "Failed", "count": failed_erasure},
        ],
        "incidents_by_status": inc_by_status,
        "incidents_by_severity": inc_by_sev,
        "recent_activity": recent_events,
    }


def _require_auth(handler: Any) -> dict[str, Any] | None:
    token = _extract_token(handler)
    acct = get_session_account(token)
    if not acct:
        _send_json(handler, 401, {"error": "Authentication required. Please sign in to access this resource."})
        return None
    return acct


def _require_privileged(handler: Any) -> dict[str, Any] | None:
    acct = _require_auth(handler)
    if not acct:
        return None
    if not is_privileged(acct):
        _send_json(handler, 403, {"error": "Access denied. Privacy Officer or Admin role required."})
        return None
    return acct


def _handle_seed_api(handler: Any, method: str, path: str, qs: dict[str, list[str]]) -> bool:
    parts = [x for x in path.strip("/").split("/") if x]
    token = _extract_token(handler)
    acct = get_session_account(token)

    # Protected legacy GET /api/users/<id>
    if method == "GET" and len(parts) == 3 and parts[:2] == ["api", "users"]:
        target_id = parts[2]
        if not acct:
            _append_log("access.log", f"admin=anonymous GET /api/users/{target_id} rows=0 status=blocked_401")
            _send_json(handler, 401, {"error": "Authentication required to read personal user records."})
            return True
        if not can_view_user(acct, target_id):
            _append_log("access.log", f"admin={actor_label(acct)} GET /api/users/{target_id} rows=0 status=blocked_403")
            _send_json(handler, 403, {"error": "You do not have permission to view another user's record."})
            return True
        rows = query_all("SELECT * FROM users WHERE id = ?", (target_id,))
        _append_log("access.log", f"admin={actor_label(acct)} GET /api/users/{target_id} rows={len(rows)}")
        record_event(
            action="data_access",
            actor=actor_label(acct),
            user_ref=target_id,
            purpose="user_lookup",
            details={"endpoint": f"/api/users/{target_id}", "rows": len(rows)},
        )
        _send_json(handler, 200, rows[0] if rows else {})
        return True

    # Protected legacy GET /api/orders/<id>
    if method == "GET" and len(parts) == 3 and parts[:2] == ["api", "orders"]:
        target_id = parts[2]
        if not acct:
            _send_json(handler, 401, {"error": "Authentication required to read order records."})
            return True
        if not can_view_user(acct, target_id):
            _send_json(handler, 403, {"error": "You do not have permission to view another user's orders."})
            return True
        rows = query_all("SELECT * FROM orders WHERE user_id = ?", (target_id,))
        _send_json(handler, 200, rows)
        return True

    # Protected legacy GET /api/admin/export?table=users|orders|tickets
    if method == "GET" and parts == ["api", "admin", "export"]:
        table = (qs.get("table", ["users"])[0] or "users").strip()
        if table not in ("users", "orders", "tickets"):
            _send_json(handler, 400, {"error": "Invalid table. Allowed: users, orders, tickets."})
            return True
        if not acct:
            _append_log("access.log", f"admin=anonymous GET /api/admin/export?table={table} rows=0 status=blocked_401")
            scan_access_logs(actor="realtime_guard")
            _send_json(handler, 401, {"error": "Administrative authentication required for bulk exports."})
            return True
        if not is_privileged(acct):
            _append_log("access.log", f"admin={actor_label(acct)} GET /api/admin/export?table={table} rows=0 status=blocked_403")
            scan_access_logs(actor="realtime_guard")
            _send_json(handler, 403, {"error": "Access denied. Only Privacy Officer or Admin accounts can export tables."})
            return True
        rows = query_all(f"SELECT * FROM {table}")
        _append_log("access.log", f"admin={actor_label(acct)} GET /api/admin/export?table={table} rows={len(rows)}")
        record_event(
            action="export_activity",
            actor=actor_label(acct),
            purpose="admin_export",
            details={"table": table, "rows": len(rows)},
        )
        scan_access_logs(actor="realtime_guard")
        _send_json(handler, 200, rows)
        return True

    # Consent-guarded POST /api/marketing/send/<id>
    if method == "POST" and len(parts) == 4 and parts[:3] == ["api", "marketing", "send"]:
        target_id = parts[3]
        actor = actor_label(acct) if acct else "marketing_api_client"
        gate = check_purpose_consent(
            user_id=target_id,
            purpose_key="marketing_sms",
            actor=actor,
            endpoint=f"POST /api/marketing/send/{target_id}",
        )
        if not gate["allowed"]:
            _send_json(
                handler,
                gate["status_code"],
                {
                    "sent": False,
                    "blocked": True,
                    "user_id": target_id,
                    "purpose": "marketing_sms",
                    "consent_status": gate["consent_status"],
                    "message": gate["reason"],
                    "error": gate["reason"],
                },
            )
            return True
        user = gate["user"]
        _append_log("app.log", f"INFO marketing_sms_sent user={target_id} name={user['name']} phone={user['phone']}")
        record_event(
            action="marketing_sms_sent",
            actor=actor,
            user_ref=target_id,
            purpose="marketing_sms",
            details={"endpoint": f"POST /api/marketing/send/{target_id}", "consent_verified": True},
        )
        _send_json(
            handler,
            200,
            {
                "sent": True,
                "blocked": False,
                "sent_to": user["phone"],
                "user_id": target_id,
                "consent_status": "granted",
                "message": "Festive offer for you!",
                "note": "Simulated SMS delivery recorded in logs/app.log after verifying active consent.",
            },
        )
        return True

    return False


def dispatch(handler: Any, method: str) -> None:
    parsed = urllib.parse.urlparse(handler.path)
    path = parsed.path
    qs = urllib.parse.parse_qs(parsed.query)

    try:
        # 1. Existing seed endpoints (protected with auth + consent middleware)
        if _handle_seed_api(handler, method, path, qs):
            return

        # 2. Static UI & SPA routes
        if method == "GET" and not path.startswith("/api/"):
            if _serve_static(handler, path):
                return
            _send_json(handler, 404, {"error": "Not found"})
            return

        # 3. Public VERDANT endpoints (no PII)
        if method == "GET" and path == "/api/verdant/public/health":
            _send_json(handler, 200, {"status": "ok", "product": PRODUCT_NAME, "version": __version__, "time": utc_now_iso()})
            return

        if method == "GET" and path == "/api/verdant/public/branding":
            _send_json(
                handler,
                200,
                {
                    "product_name": PRODUCT_NAME,
                    "subtitle": SUBTITLE,
                    "tagline": TAGLINE,
                    "version": __version__,
                    "demo_accounts": [
                        {"label": "Privacy Officer", "email": "officer@verdant.local", "role": "privacy_officer"},
                        {"label": "System Admin", "email": "admin@verdant.local", "role": "admin"},
                        {"label": "Support Staff", "email": "staff_1@verdant.local", "role": "staff"},
                        {"label": "Demo User (user_402)", "email": "ananya.kulkarni402@example.com", "role": "user"},
                    ],
                },
            )
            return

        # 4. Auth endpoints
        if method == "POST" and path == "/api/verdant/auth/login":
            body = _read_json_body(handler)
            email = str(body.get("email", "")).strip()
            password = str(body.get("password", ""))
            if not email or not password:
                _send_json(handler, 400, {"error": "Email and password are required."})
                return
            res = authenticate(email, password)
            if not res:
                _send_json(handler, 401, {"error": "Invalid email or password."})
                return
            secure_attr = "; Secure" if IS_VERCEL else ""
            cookie = f"{SESSION_COOKIE_NAME}={res['token']}; HttpOnly; Path=/; SameSite=Lax; Max-Age=86400{secure_attr}"
            record_event(
                action="auth_login",
                actor=actor_label(res["account"]),
                user_ref=res["account"].get("linked_user_id"),
                purpose="authentication",
                details={"role": res["account"]["role"]},
            )
            _send_json(handler, 200, res, extra_headers={"Set-Cookie": cookie})
            return

        if method == "POST" and path == "/api/verdant/auth/logout":
            token = _extract_token(handler)
            revoke_session(token)
            secure_attr = "; Secure" if IS_VERCEL else ""
            cookie = f"{SESSION_COOKIE_NAME}=; HttpOnly; Path=/; SameSite=Lax; Max-Age=0{secure_attr}"
            _send_json(handler, 200, {"logged_out": True}, extra_headers={"Set-Cookie": cookie})
            return

        if method == "GET" and path == "/api/verdant/auth/me":
            acct = get_session_account(_extract_token(handler))
            if not acct:
                _send_json(handler, 401, {"authenticated": False, "account": None})
                return
            _send_json(handler, 200, {"authenticated": True, "account": acct})
            return

        # 5. Dashboard
        if method == "GET" and path == "/api/verdant/dashboard":
            acct = _require_auth(handler)
            if not acct:
                return
            _send_json(handler, 200, _build_dashboard_data(acct))
            return

        # 6. Users
        if method == "GET" and path == "/api/verdant/users":
            acct = _require_auth(handler)
            if not acct:
                return
            search = (qs.get("search", [""])[0] or "").strip()
            status_filter = (qs.get("status", [""])[0] or "").strip()
            limit = max(1, min(int(qs.get("limit", ["50"])[0] or 50), 200))
            offset = max(0, int(qs.get("offset", ["0"])[0] or 0))

            clauses: list[str] = []
            params: list[Any] = []
            if acct["role"] == "user":
                clauses.append("u.id = ?")
                params.append(acct.get("linked_user_id") or "")
            if search:
                like = f"%{search}%"
                clauses.append("(u.id LIKE ? OR u.name LIKE ? OR u.email LIKE ? OR u.city LIKE ? OR u.phone LIKE ?)")
                params.extend([like, like, like, like, like])
            if status_filter == "erased":
                clauses.append("u.name LIKE '[ERASED%'")
            elif status_filter == "active":
                clauses.append("u.name NOT LIKE '[ERASED%'")
            elif status_filter == "minor":
                clauses.append("u.dob IS NOT NULL AND u.dob > '2008-12-20'")

            where = f"WHERE {' AND '.join(clauses)}" if clauses else ""
            total = query_one(f"SELECT COUNT(*) AS cnt FROM users u {where}", tuple(params))["cnt"]
            rows = query_all(
                f"""SELECT u.*,
                       (SELECT COUNT(*) FROM consent_records c WHERE c.user_id = u.id AND c.status = 'granted') AS granted_consents,
                       (SELECT COUNT(*) FROM consent_records c WHERE c.user_id = u.id AND c.status = 'withdrawn') AS withdrawn_consents,
                       (SELECT COUNT(*) FROM orders o WHERE o.user_id = u.id) AS order_count,
                       (SELECT COUNT(*) FROM tickets t WHERE t.user_id = u.id) AS ticket_count,
                       (SELECT COUNT(*) FROM erasure_requests e WHERE e.user_id = u.id AND e.status = 'completed') AS is_erased_flag
                    FROM users u {where}
                    ORDER BY CASE WHEN u.id = 'user_402' THEN 0 ELSE 1 END, u.id ASC
                    LIMIT ? OFFSET ?""",
                tuple(params + [limit, offset]),
            )
            for r in rows:
                r["is_erased"] = str(r.get("name") or "").startswith("[ERASED") or bool(r["is_erased_flag"])
                r["age"] = _calc_age(r.get("dob"))
                r["is_minor"] = _is_minor(r.get("dob"))
                r["privacy_status"] = (
                    "Erased"
                    if r["is_erased"]
                    else ("Withdrawn Consent" if r["withdrawn_consents"] > 0 else ("Consent Granted" if r["granted_consents"] > 0 else "Consent Pending"))
                )
            _send_json(handler, 200, {"total": total, "limit": limit, "offset": offset, "users": rows})
            return

        if method == "GET" and path.startswith("/api/verdant/users/"):
            acct = _require_auth(handler)
            if not acct:
                return
            uid = path.split("/api/verdant/users/", 1)[1].strip("/")
            if not can_view_user(acct, uid):
                _send_json(handler, 403, {"error": "Access denied for this user profile."})
                return
            user = query_one("SELECT * FROM users WHERE id = ?", (uid,))
            if not user:
                _send_json(handler, 404, {"error": f"User '{uid}' not found."})
                return
            orders = query_all("SELECT * FROM orders WHERE user_id = ? ORDER BY id DESC", (uid,))
            tickets = query_all("SELECT * FROM tickets WHERE user_id = ? ORDER BY id DESC", (uid,))
            consents = get_user_consents(uid)
            consent_hist = get_consent_history(user_id=uid, limit=50)
            erasures = list_erasure_requests(user_id=uid, limit=20)
            ntfs = list_notifications(user_id=uid, limit=20)
            audits = list_events(user_ref=uid, limit=30)
            _append_log("access.log", f"admin={actor_label(acct)} GET /api/users/{uid} rows=1")

            personal_fields = {
                "name": user["name"],
                "email": user["email"],
                "phone": user["phone"],
                "dob": user["dob"],
                "city": user["city"],
                "pincode": user["pincode"],
                "address": user["address"],
            }
            business_summary = {
                "user_id": user["id"],
                "created_at": user["created_at"],
                "orders_count": len(orders),
                "total_order_value": sum(o["amount"] or 0 for o in orders),
                "tickets_count": len(tickets),
            }
            _send_json(
                handler,
                200,
                {
                    "user": {
                        **user,
                        "is_erased": str(user.get("name") or "").startswith("[ERASED"),
                        "age": _calc_age(user.get("dob")),
                        "is_minor": _is_minor(user.get("dob")),
                    },
                    "personal_data": personal_fields,
                    "business_records_summary": business_summary,
                    "orders": orders,
                    "tickets": tickets,
                    "consents": consents,
                    "consent_history": consent_hist,
                    "erasure_history": erasures,
                    "notifications": ntfs,
                    "audit_events": audits,
                },
            )
            return

        # 7. Consent endpoints
        if method == "GET" and path == "/api/verdant/consents/purposes":
            acct = _require_auth(handler)
            if not acct:
                return
            _send_json(handler, 200, {"purposes": list_purposes(), "overview": get_consent_overview()})
            return

        if method == "GET" and path == "/api/verdant/consents/history":
            acct = _require_auth(handler)
            if not acct:
                return
            uid = qs.get("user_id", [None])[0]
            if acct["role"] == "user":
                uid = acct.get("linked_user_id")
            rows = get_consent_history(
                user_id=uid,
                purpose_key=qs.get("purpose_key", [None])[0],
                action=qs.get("action", [None])[0],
                limit=200,
            )
            _send_json(handler, 200, {"history": rows})
            return

        if method == "GET" and path.startswith("/api/verdant/consents/"):
            acct = _require_auth(handler)
            if not acct:
                return
            uid = path.split("/api/verdant/consents/", 1)[1].strip("/")
            if not can_view_user(acct, uid):
                _send_json(handler, 403, {"error": "Access denied."})
                return
            _send_json(handler, 200, get_user_consents(uid))
            return

        if method == "POST" and path.startswith("/api/verdant/consents/") and path.endswith("/grant"):
            acct = _require_auth(handler)
            if not acct:
                return
            uid = path.split("/api/verdant/consents/", 1)[1].rsplit("/grant", 1)[0].strip("/")
            if not can_manage_consent(acct, uid):
                _send_json(handler, 403, {"error": "You do not have permission to change consent for this user."})
                return
            body = _read_json_body(handler)
            purpose_key = str(body.get("purpose_key", "")).strip()
            res = grant_consent(uid, purpose_key, actor=actor_label(acct), source="verdant_ui")
            _send_json(handler, 200, res)
            return

        if method == "POST" and path.startswith("/api/verdant/consents/") and path.endswith("/withdraw"):
            acct = _require_auth(handler)
            if not acct:
                return
            uid = path.split("/api/verdant/consents/", 1)[1].rsplit("/withdraw", 1)[0].strip("/")
            if not can_manage_consent(acct, uid):
                _send_json(handler, 403, {"error": "You do not have permission to change consent for this user."})
                return
            body = _read_json_body(handler)
            purpose_key = str(body.get("purpose_key", "")).strip()
            res = withdraw_consent(uid, purpose_key, actor=actor_label(acct), source="verdant_ui")
            _send_json(handler, 200, res)
            return

        # 8. Erasure & Retention
        if method == "GET" and path.startswith("/api/verdant/erasure/discover/"):
            acct = _require_auth(handler)
            if not acct:
                return
            uid = path.split("/api/verdant/erasure/discover/", 1)[1].strip("/")
            if not (is_privileged(acct) or acct.get("linked_user_id") == uid):
                _send_json(handler, 403, {"error": "Access denied."})
                return
            _send_json(handler, 200, discover_user_data(uid))
            return

        if method == "POST" and path == "/api/verdant/erasure/preview":
            acct = _require_auth(handler)
            if not acct:
                return
            body = _read_json_body(handler)
            uid = str(body.get("user_id", "")).strip()
            reason = str(body.get("reason", "User requested personal data deletion")).strip()
            if not uid:
                _send_json(handler, 400, {"error": "user_id is required."})
                return
            if not (is_privileged(acct) or acct.get("linked_user_id") == uid):
                _send_json(handler, 403, {"error": "Access denied."})
                return
            res = create_erasure_preview(uid, actor=actor_label(acct), reason=reason)
            _send_json(handler, 200, res)
            return

        if method == "POST" and path == "/api/verdant/erasure/execute":
            acct = _require_auth(handler)
            if not acct:
                return
            body = _read_json_body(handler)
            uid = str(body.get("user_id", "")).strip()
            req_ref = body.get("request_ref")
            confirmed = bool(body.get("confirmed", False))
            reason = str(body.get("reason", "Confirmed personal data deletion request")).strip()
            if not uid:
                _send_json(handler, 400, {"error": "user_id is required."})
                return
            if not (is_privileged(acct) or acct.get("linked_user_id") == uid):
                _send_json(handler, 403, {"error": "Only Privacy Officer, Admin, or the user themselves can execute erasure."})
                return
            res = execute_erasure(req_ref, uid, actor=actor_label(acct), confirmed=confirmed, reason=reason)
            _send_json(handler, 200, res)
            return

        if method == "GET" and path == "/api/verdant/erasure/requests":
            acct = _require_auth(handler)
            if not acct:
                return
            uid = qs.get("user_id", [None])[0]
            if acct["role"] == "user":
                uid = acct.get("linked_user_id")
            _send_json(handler, 200, {"requests": list_erasure_requests(user_id=uid, status=qs.get("status", [None])[0])})
            return

        if method == "GET" and path.startswith("/api/verdant/erasure/certificate/"):
            acct = _require_auth(handler)
            if not acct:
                return
            ref = path.split("/api/verdant/erasure/certificate/", 1)[1].strip("/")
            cert = get_erasure_certificate(ref)
            if not cert:
                _send_json(handler, 404, {"error": "Erasure certificate not found."})
                return
            if acct["role"] == "user" and cert.get("user_reference") != acct.get("linked_user_id"):
                _send_json(handler, 403, {"error": "Access denied."})
                return
            fmt = (qs.get("format", ["json"])[0] or "json").lower()
            if fmt == "html":
                _send_text(
                    handler,
                    200,
                    render_certificate_html(cert),
                    content_type="text/html; charset=utf-8",
                )
                return
            if fmt == "html_download":
                _send_text(
                    handler,
                    200,
                    render_certificate_html(cert),
                    content_type="text/html; charset=utf-8",
                    filename=f"{cert['certificate_id']}.html",
                )
                return
            if fmt == "download":
                _send_text(
                    handler,
                    200,
                    json.dumps(cert, indent=2),
                    content_type="application/json; charset=utf-8",
                    filename=f"{cert['certificate_id']}.json",
                )
                return
            _send_json(handler, 200, cert)
            return

        if method == "GET" and path == "/api/verdant/database/export-mysql":
            acct = _require_privileged(handler)
            if not acct:
                return
            include_data = (qs.get("data", ["1"])[0] or "1") != "0"
            dump_sql = generate_mysql_dump(include_data=include_data)
            _send_text(
                handler,
                200,
                dump_sql,
                content_type="application/sql; charset=utf-8",
                filename="verdant_mysql.sql",
            )
            return

        if method == "GET" and path == "/api/verdant/retention":
            acct = _require_privileged(handler)
            if not acct:
                return
            _send_json(handler, 200, get_retention_overview())
            return

        if method == "POST" and path == "/api/verdant/retention/simulate-notice":
            acct = _require_privileged(handler)
            if not acct:
                return
            body = _read_json_body(handler)
            _send_json(handler, 200, simulate_retention_notification(str(body.get("policy_key", "")), actor=actor_label(acct)))
            return

        if method == "POST" and path == "/api/verdant/retention/execute":
            acct = _require_privileged(handler)
            if not acct:
                return
            body = _read_json_body(handler)
            _send_json(handler, 200, execute_retention_cleanup(str(body.get("policy_key", "")), actor=actor_label(acct)))
            return

        # 9. Breach detection
        if method == "GET" and path == "/api/verdant/breaches/rules":
            acct = _require_privileged(handler)
            if not acct:
                return
            _send_json(handler, 200, {"rules": list_rules()})
            return

        if method == "PUT" and path.startswith("/api/verdant/breaches/rules/"):
            acct = _require_privileged(handler)
            if not acct:
                return
            rule_key = path.split("/api/verdant/breaches/rules/", 1)[1].strip("/")
            body = _read_json_body(handler)
            res = update_rule(
                rule_key,
                threshold=body.get("threshold"),
                window_minutes=body.get("window_minutes"),
                severity=body.get("severity"),
                enabled=body.get("enabled"),
                actor=actor_label(acct),
            )
            _send_json(handler, 200, res)
            return

        if method == "POST" and path == "/api/verdant/breaches/scan":
            acct = _require_privileged(handler)
            if not acct:
                return
            _send_json(handler, 200, scan_access_logs(actor=actor_label(acct)))
            return

        if method == "POST" and path == "/api/verdant/breaches/simulate-export":
            acct = _require_privileged(handler)
            if not acct:
                return
            body = _read_json_body(handler)
            _send_json(handler, 200, simulate_bulk_export_event(actor=actor_label(acct), table=str(body.get("table", "users"))))
            return

        if method == "GET" and path == "/api/verdant/breaches":
            acct = _require_privileged(handler)
            if not acct:
                return
            _send_json(
                handler,
                200,
                {
                    "incidents": list_incidents(status=qs.get("status", [None])[0], severity=qs.get("severity", [None])[0]),
                    "rules": list_rules(),
                },
            )
            return

        if method == "POST" and path.startswith("/api/verdant/breaches/") and path.endswith("/status"):
            acct = _require_privileged(handler)
            if not acct:
                return
            inc_ref = path.split("/api/verdant/breaches/", 1)[1].rsplit("/status", 1)[0].strip("/")
            body = _read_json_body(handler)
            _send_json(handler, 200, update_incident_status(inc_ref, str(body.get("status", "")), actor=actor_label(acct)))
            return

        if method == "GET" and path.startswith("/api/verdant/breaches/"):
            acct = _require_privileged(handler)
            if not acct:
                return
            inc_ref = path.split("/api/verdant/breaches/", 1)[1].strip("/")
            inc = get_incident_detail(inc_ref)
            if not inc:
                _send_json(handler, 404, {"error": "Incident not found."})
                return
            _send_json(handler, 200, inc)
            return

        # 10. Notifications
        if method == "GET" and path == "/api/verdant/notifications":
            acct = _require_auth(handler)
            if not acct:
                return
            uid = acct.get("linked_user_id") if acct["role"] == "user" else qs.get("user_id", [None])[0]
            _send_json(handler, 200, {"notifications": list_notifications(user_id=uid, category=qs.get("category", [None])[0])})
            return

        if method == "POST" and path.startswith("/api/verdant/notifications/") and path.endswith("/read"):
            acct = _require_auth(handler)
            if not acct:
                return
            ref = path.split("/api/verdant/notifications/", 1)[1].rsplit("/read", 1)[0].strip("/")
            uid = acct.get("linked_user_id") if acct["role"] == "user" else None
            _send_json(handler, 200, {"updated": mark_read(ref, user_id=uid)})
            return

        # 11. Audit Trail
        if method == "GET" and path == "/api/verdant/audit/verify":
            acct = _require_privileged(handler)
            if not acct:
                return
            _send_json(handler, 200, verify_chain())
            return

        if method == "GET" and path == "/api/verdant/audit":
            acct = _require_auth(handler)
            if not acct:
                return
            if not is_privileged(acct) and acct["role"] != "user":
                _send_json(handler, 403, {"error": "Access denied."})
                return
            user_ref = acct.get("linked_user_id") if acct["role"] == "user" else qs.get("user_ref", [None])[0]
            rows = list_events(
                user_ref=user_ref,
                action=qs.get("action", [None])[0],
                date_from=qs.get("date_from", [None])[0],
                date_to=qs.get("date_to", [None])[0],
                search=qs.get("search", [None])[0],
                limit=int(qs.get("limit", ["200"])[0] or 200),
            )
            _send_json(handler, 200, {"events": rows, "summary": get_audit_summary()})
            return

        # 12. Reports
        if method == "GET" and path.startswith("/api/verdant/reports/"):
            acct = _require_privileged(handler)
            if not acct:
                return
            rtype = path.split("/api/verdant/reports/", 1)[1].strip("/")
            rep = generate_report(
                report_type=rtype,
                date_from=qs.get("date_from", [None])[0],
                date_to=qs.get("date_to", [None])[0],
                status=qs.get("status", [None])[0],
            )
            fmt = (qs.get("format", ["json"])[0] or "json").lower()
            if fmt == "csv":
                _send_text(handler, 200, to_csv(rep), content_type="text/csv; charset=utf-8", filename=f"verdant_{rtype}.csv")
                return
            if fmt == "download":
                _send_text(handler, 200, json.dumps(rep, indent=2), content_type="application/json; charset=utf-8", filename=f"verdant_{rtype}.json")
                return
            _send_json(handler, 200, rep)
            return

        # 13. Settings
        if method == "GET" and path == "/api/verdant/settings":
            acct = _require_privileged(handler)
            if not acct:
                return
            settings = query_all("SELECT * FROM app_settings ORDER BY key ASC")
            accounts = list_accounts() if is_admin(acct) else []
            _send_json(
                handler,
                200,
                {
                    "settings": settings,
                    "accounts": accounts,
                    "detection_rules": list_rules(),
                    "limitations": [
                        "Copies held by external third parties cannot be automatically erased.",
                        "Previously downloaded files outside the application cannot be recalled.",
                        "Hash chaining makes audit tampering detectable, but does not independently guarantee immutability.",
                        "Breach detection rules flag suspicious patterns and cannot guarantee detection of every breach.",
                        "All reports and certificates are operational guidance records, not legal compliance certifications.",
                    ],
                },
            )
            return

        if method == "PUT" and path == "/api/verdant/settings":
            acct = _require_privileged(handler)
            if not acct:
                return
            body = _read_json_body(handler)
            updates = body.get("settings", {})
            if not isinstance(updates, dict):
                _send_json(handler, 400, {"error": "Expected 'settings' object."})
                return
            now = utc_now_iso()
            with transaction() as conn:
                for k, v in updates.items():
                    conn.execute(
                        "UPDATE app_settings SET value = ?, updated_at = ? WHERE key = ?",
                        (str(v), now, str(k)),
                    )
            record_event(
                action="settings_updated",
                actor=actor_label(acct),
                purpose="configuration",
                details={"keys": list(updates.keys())},
            )
            _send_json(handler, 200, {"updated": list(updates.keys())})
            return

        _send_json(handler, 404, {"error": f"Endpoint not found: {method} {path}"})

    except ValueError as exc:
        _send_json(handler, 400, {"error": str(exc)})
    except Exception as exc:
        _send_json(handler, 500, {"error": f"Internal server error: {exc}"})

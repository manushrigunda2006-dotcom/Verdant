"""Backend consent enforcement middleware for protected seed endpoints."""

from __future__ import annotations

from typing import Any

from .audit_service import record_event
from .consent_service import get_consent_status
from .db import query_one


def check_purpose_consent(
    user_id: str,
    purpose_key: str,
    actor: str = "system",
    endpoint: str = "",
    db_path: str | None = None,
) -> dict[str, Any]:
    """Check whether processing is allowed right now. Logs blocked attempts to audit trail."""
    user = query_one("SELECT id, name, phone, email FROM users WHERE id = ?", (user_id,), db_path=db_path)
    if not user:
        return {"allowed": False, "status_code": 404, "reason": f"User '{user_id}' not found.", "consent_status": "unknown"}

    if str(user["name"] or "").startswith("[ERASED"):
        reason = "Marketing SMS was not sent because the user's personal data has been erased."
        if purpose_key != "marketing_sms":
            reason = f"Action blocked because personal data for '{user_id}' has been erased."
        record_event(
            action="consent_blocked",
            actor=actor,
            user_ref=user_id,
            purpose=purpose_key,
            details={"endpoint": endpoint, "consent_status": "erased", "reason": reason},
            db_path=db_path,
        )
        return {"allowed": False, "status_code": 403, "reason": reason, "consent_status": "erased"}

    st = get_consent_status(user_id, purpose_key, db_path=db_path)
    status = st["status"]

    if status == "granted":
        return {"allowed": True, "status_code": 200, "reason": "Consent is active.", "consent_status": "granted", "user": user}

    if status == "withdrawn":
        reason = (
            "Marketing SMS was not sent because the user has withdrawn consent."
            if purpose_key == "marketing_sms"
            else f"Action was blocked because the user has withdrawn consent for {purpose_key}."
        )
    else:
        reason = (
            "Marketing SMS was not sent because the user has not given explicit permission."
            if purpose_key == "marketing_sms"
            else f"Action was blocked because explicit permission for {purpose_key} has not been given."
        )

    record_event(
        action="consent_blocked",
        actor=actor,
        user_ref=user_id,
        purpose=purpose_key,
        details={"endpoint": endpoint, "consent_status": status, "reason": reason},
        db_path=db_path,
    )

    # Trigger breach/policy violation detection for withdrawn-consent access attempt
    if status == "withdrawn":
        try:
            from .breach_detection_service import record_withdrawn_consent_attempt
            record_withdrawn_consent_attempt(
                user_id=user_id,
                purpose_key=purpose_key,
                actor=actor,
                endpoint=endpoint,
                db_path=db_path,
            )
        except Exception:
            pass

    return {
        "allowed": False,
        "status_code": 403,
        "reason": reason,
        "consent_status": status,
    }

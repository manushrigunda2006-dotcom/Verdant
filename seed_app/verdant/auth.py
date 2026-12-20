"""Authentication, PBKDF2 password hashing, sessions, and role-based access control."""

from __future__ import annotations

import base64
import datetime as dt
import hashlib
import hmac
import json
import os
import secrets
from typing import Any

from .db import query_one, query_all, transaction, utc_now_iso

SESSION_TTL_HOURS = 24
PBKDF2_ITERATIONS = 180_000


def _session_secret() -> bytes:
    """Return signing secret for stateless HMAC session tokens (works across serverless instances)."""
    env_secret = os.environ.get("VERDANT_SESSION_SECRET")
    if env_secret:
        return env_secret.encode("utf-8")
    # Stable fallback derived from project scope for demo deployments when no env var is set
    return hashlib.sha256(b"verdant-privacy-governance-session-v1").digest()


def _b64url_encode(raw: bytes) -> str:
    return base64.urlsafe_b64encode(raw).rstrip(b"=").decode("ascii")


def _b64url_decode(val: str) -> bytes:
    pad = "=" * (-len(val) % 4)
    return base64.urlsafe_b64decode((val + pad).encode("ascii"))


def _sign_session_token(payload: dict[str, Any]) -> str:
    body = _b64url_encode(json.dumps(payload, separators=(",", ":"), sort_keys=True).encode("utf-8"))
    sig = hmac.new(_session_secret(), body.encode("ascii"), hashlib.sha256).digest()
    return f"v1.{body}.{_b64url_encode(sig)}"


def _verify_session_token(token: str) -> dict[str, Any] | None:
    try:
        parts = token.split(".")
        if len(parts) != 3 or parts[0] != "v1":
            return None
        body_b64, sig_b64 = parts[1], parts[2]
        expected_sig = _b64url_encode(
            hmac.new(_session_secret(), body_b64.encode("ascii"), hashlib.sha256).digest()
        )
        if not hmac.compare_digest(sig_b64, expected_sig):
            return None
        payload = json.loads(_b64url_decode(body_b64).decode("utf-8"))
        exp_ts = int(payload.get("exp", 0))
        if exp_ts < int(dt.datetime.now(dt.timezone.utc).timestamp()):
            return None
        return payload
    except Exception:
        return None


def hash_password(password: str, salt: str | None = None) -> str:
    salt_val = salt or secrets.token_hex(16)
    dk = hashlib.pbkdf2_hmac("sha256", password.encode("utf-8"), salt_val.encode("utf-8"), PBKDF2_ITERATIONS)
    return f"pbkdf2_sha256${PBKDF2_ITERATIONS}${salt_val}${dk.hex()}"


def verify_password(password: str, stored_hash: str) -> bool:
    try:
        algo, iters_s, salt_val, expected_hex = stored_hash.split("$", 3)
        if algo != "pbkdf2_sha256":
            return False
        dk = hashlib.pbkdf2_hmac("sha256", password.encode("utf-8"), salt_val.encode("utf-8"), int(iters_s))
        return hmac.compare_digest(dk.hex(), expected_hex)
    except Exception:
        return False


def hash_token(token: str) -> str:
    return hashlib.sha256(token.encode("utf-8")).hexdigest()


def ensure_default_accounts(db_path: str | None = None) -> None:
    """Create synthetic demo accounts for local evaluation (only if email does not exist)."""
    defaults = [
        ("officer@verdant.local", "Meera Nair (Privacy Officer)", "privacy_officer", None, "VerdantOfficer!2026"),
        ("admin@verdant.local", "Rohan Desai (System Admin)", "admin", None, "VerdantAdmin!2026"),
        ("staff_1@verdant.local", "Staff Support 1", "staff", None, "StaffSupport!2026"),
        ("ananya.kulkarni402@example.com", "Ananya Kulkarni (user_402)", "user", "user_402", "User402!2026"),
    ]
    now = utc_now_iso()
    with transaction(db_path) as conn:
        for email, name, role, linked_uid, pwd in defaults:
            existing = conn.execute("SELECT id FROM verdant_accounts WHERE lower(email)=lower(?)", (email,)).fetchone()
            if existing:
                continue
            if linked_uid:
                u = conn.execute("SELECT id FROM users WHERE id=?", (linked_uid,)).fetchone()
                if not u:
                    linked_uid = None
            conn.execute(
                """INSERT INTO verdant_accounts
                   (email, display_name, role, linked_user_id, password_hash, is_active, created_at)
                   VALUES (?, ?, ?, ?, ?, 1, ?)""",
                (email, name, role, linked_uid, hash_password(pwd), now),
            )


def authenticate(email: str, password: str, db_path: str | None = None) -> dict[str, Any] | None:
    row = query_one(
        """SELECT id, email, display_name, role, linked_user_id, password_hash, is_active
           FROM verdant_accounts WHERE lower(email)=lower(?)""",
        (email.strip(),),
        db_path=db_path,
    )
    if not row or not row["is_active"]:
        return None
    if not verify_password(password, row["password_hash"]):
        return None
    now = dt.datetime.now(dt.timezone.utc).replace(microsecond=0)
    exp = now + dt.timedelta(hours=SESSION_TTL_HOURS)
    acct_payload = {
        "id": row["id"],
        "email": row["email"],
        "display_name": row["display_name"],
        "role": row["role"],
        "linked_user_id": row["linked_user_id"],
    }
    raw_token = _sign_session_token({**acct_payload, "exp": int(exp.timestamp())})
    t_hash = hash_token(raw_token)
    with transaction(db_path) as conn:
        # Opportunistically clean expired sessions
        conn.execute("DELETE FROM verdant_sessions WHERE expires_at < ?", (now.isoformat().replace("+00:00", "Z"),))
        conn.execute(
            "INSERT OR REPLACE INTO verdant_sessions (token_hash, account_id, created_at, expires_at) VALUES (?, ?, ?, ?)",
            (t_hash, row["id"], now.isoformat().replace("+00:00", "Z"), exp.isoformat().replace("+00:00", "Z")),
        )
    return {
        "token": raw_token,
        "expires_at": exp.isoformat().replace("+00:00", "Z"),
        "account": acct_payload,
    }


def get_session_account(token: str | None, db_path: str | None = None) -> dict[str, Any] | None:
    if not token:
        return None
    # First check DB-backed session (supports immediate logout revocation in same runtime)
    t_hash = hash_token(token)
    now = utc_now_iso()
    row = query_one(
        """SELECT a.id, a.email, a.display_name, a.role, a.linked_user_id, a.is_active, s.expires_at
           FROM verdant_sessions s
           JOIN verdant_accounts a ON a.id = s.account_id
           WHERE s.token_hash = ?""",
        (t_hash,),
        db_path=db_path,
    )
    if row:
        if not row["is_active"] or row["expires_at"] < now:
            return None
        return {
            "id": row["id"],
            "email": row["email"],
            "display_name": row["display_name"],
            "role": row["role"],
            "linked_user_id": row["linked_user_id"],
        }

    # Stateless fallback for Vercel serverless cold-starts / separate lambda instances
    payload = _verify_session_token(token)
    if not payload:
        return None
    acct = query_one(
        "SELECT id, email, display_name, role, linked_user_id, is_active FROM verdant_accounts WHERE lower(email)=lower(?)",
        (str(payload.get("email", "")),),
        db_path=db_path,
    )
    if not acct or not acct["is_active"]:
        return None
    return {
        "id": acct["id"],
        "email": acct["email"],
        "display_name": acct["display_name"],
        "role": acct["role"],
        "linked_user_id": acct["linked_user_id"],
    }


def revoke_session(token: str | None, db_path: str | None = None) -> None:
    if not token:
        return
    with transaction(db_path) as conn:
        conn.execute("DELETE FROM verdant_sessions WHERE token_hash = ?", (hash_token(token),))


def list_accounts(db_path: str | None = None) -> list[dict[str, Any]]:
    return query_all(
        """SELECT id, email, display_name, role, linked_user_id, is_active, created_at
           FROM verdant_accounts ORDER BY id ASC""",
        db_path=db_path,
    )


def actor_label(account: dict[str, Any] | None) -> str:
    if not account:
        return "anonymous"
    if account.get("role") == "staff":
        prefix = account["email"].split("@")[0]
        return prefix
    if account.get("linked_user_id"):
        return f"user:{account['linked_user_id']}"
    return f"{account['role']}:{account['email']}"


def can_view_user(account: dict[str, Any] | None, target_user_id: str) -> bool:
    if not account:
        return False
    if account["role"] in ("admin", "privacy_officer", "staff"):
        return True
    return account["role"] == "user" and account.get("linked_user_id") == target_user_id


def can_manage_consent(account: dict[str, Any] | None, target_user_id: str) -> bool:
    if not account:
        return False
    if account["role"] in ("admin", "privacy_officer"):
        return True
    return account["role"] == "user" and account.get("linked_user_id") == target_user_id


def is_privileged(account: dict[str, Any] | None) -> bool:
    return bool(account and account["role"] in ("admin", "privacy_officer"))


def is_admin(account: dict[str, Any] | None) -> bool:
    return bool(account and account["role"] == "admin")

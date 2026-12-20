"""Database helpers, transactional context manager, and schema migrations."""

from __future__ import annotations

import json
import os
import shutil
import sqlite3
import tempfile
import threading
import datetime as dt
from contextlib import contextmanager
from typing import Any, Iterator

SOURCE_DIR = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
IS_VERCEL = bool(os.environ.get("VERCEL") or os.environ.get("VERCEL_ENV"))

if os.environ.get("VERDANT_RUNTIME_DIR"):
    BASE_DIR = os.environ["VERDANT_RUNTIME_DIR"]
elif IS_VERCEL:
    BASE_DIR = os.path.join(tempfile.gettempdir(), "verdant_runtime")
else:
    BASE_DIR = SOURCE_DIR

DB_PATH = os.path.join(BASE_DIR, "shop.db")
LOGS_DIR = os.path.join(BASE_DIR, "logs")
DATA_DIR = os.path.join(BASE_DIR, "data")


def ensure_runtime_files() -> None:
    """When running on a read-only serverless filesystem (e.g. Vercel), initialize mutable seed data in /tmp."""
    if os.path.abspath(BASE_DIR) == os.path.abspath(SOURCE_DIR):
        return
    os.makedirs(BASE_DIR, exist_ok=True)
    src_db = os.path.join(SOURCE_DIR, "shop.db")
    if os.path.exists(DB_PATH):
        return
    if os.path.exists(src_db):
        shutil.copy2(src_db, DB_PATH)
        for folder in ("logs", "data"):
            src_dir = os.path.join(SOURCE_DIR, folder)
            dst_dir = os.path.join(BASE_DIR, folder)
            if not os.path.exists(dst_dir) and os.path.exists(src_dir):
                shutil.copytree(src_dir, dst_dir)
        return
    # Lightweight serverless deploy fallback: generate the deterministic dataset via seed.py
    seed_src = os.path.join(SOURCE_DIR, "seed.py")
    if os.path.exists(seed_src):
        import runpy
        os.makedirs(os.path.join(BASE_DIR, "logs"), exist_ok=True)
        for sub in ("analytics", "exports", "cache", "backups"):
            os.makedirs(os.path.join(BASE_DIR, "data", sub), exist_ok=True)
        seed_dst = os.path.join(BASE_DIR, "seed.py")
        shutil.copy2(seed_src, seed_dst)
        runpy.run_path(seed_dst, run_name="__main__")

_WRITE_LOCK = threading.RLock()


def utc_now_iso() -> str:
    return dt.datetime.now(dt.timezone.utc).replace(microsecond=0).isoformat().replace("+00:00", "Z")


def get_conn(db_path: str | None = None) -> sqlite3.Connection:
    conn = sqlite3.connect(db_path or DB_PATH, timeout=30.0)
    conn.row_factory = sqlite3.Row
    conn.execute("PRAGMA foreign_keys = ON")
    conn.execute("PRAGMA busy_timeout = 30000")
    return conn


@contextmanager
def transaction(db_path: str | None = None) -> Iterator[sqlite3.Connection]:
    """Thread-safe SQLite write transaction."""
    with _WRITE_LOCK:
        conn = get_conn(db_path)
        try:
            conn.execute("BEGIN IMMEDIATE")
            yield conn
            conn.commit()
        except Exception:
            conn.rollback()
            raise
        finally:
            conn.close()


def query_all(sql: str, params: tuple[Any, ...] = (), db_path: str | None = None) -> list[dict[str, Any]]:
    conn = get_conn(db_path)
    try:
        rows = conn.execute(sql, params).fetchall()
        return [dict(r) for r in rows]
    finally:
        conn.close()


def query_one(sql: str, params: tuple[Any, ...] = (), db_path: str | None = None) -> dict[str, Any] | None:
    conn = get_conn(db_path)
    try:
        row = conn.execute(sql, params).fetchone()
        return dict(row) if row else None
    finally:
        conn.close()


SCHEMA_SQL = """
CREATE TABLE IF NOT EXISTS verdant_accounts (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    email TEXT NOT NULL UNIQUE,
    display_name TEXT NOT NULL,
    role TEXT NOT NULL CHECK(role IN ('admin', 'privacy_officer', 'staff', 'user')),
    linked_user_id TEXT REFERENCES users(id),
    password_hash TEXT NOT NULL,
    is_active INTEGER NOT NULL DEFAULT 1,
    created_at TEXT NOT NULL
);

CREATE TABLE IF NOT EXISTS verdant_sessions (
    token_hash TEXT PRIMARY KEY,
    account_id INTEGER NOT NULL REFERENCES verdant_accounts(id) ON DELETE CASCADE,
    created_at TEXT NOT NULL,
    expires_at TEXT NOT NULL
);

CREATE TABLE IF NOT EXISTS consent_purposes (
    purpose_key TEXT PRIMARY KEY,
    title TEXT NOT NULL,
    short_label TEXT NOT NULL,
    description TEXT NOT NULL,
    data_fields_json TEXT NOT NULL,
    why_used TEXT NOT NULL,
    version TEXT NOT NULL DEFAULT '1.0',
    sort_order INTEGER NOT NULL DEFAULT 0,
    protects_action TEXT
);

CREATE TABLE IF NOT EXISTS consent_records (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    user_id TEXT NOT NULL REFERENCES users(id),
    purpose_key TEXT NOT NULL REFERENCES consent_purposes(purpose_key),
    status TEXT NOT NULL CHECK(status IN ('granted', 'withdrawn')),
    data_fields_json TEXT NOT NULL,
    consent_version TEXT NOT NULL,
    granted_at TEXT,
    withdrawn_at TEXT,
    updated_at TEXT NOT NULL,
    updated_by TEXT NOT NULL,
    source TEXT NOT NULL DEFAULT 'verdant_ui',
    UNIQUE(user_id, purpose_key)
);

CREATE TABLE IF NOT EXISTS consent_history (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    user_id TEXT NOT NULL REFERENCES users(id),
    purpose_key TEXT NOT NULL REFERENCES consent_purposes(purpose_key),
    action TEXT NOT NULL CHECK(action IN ('granted', 'withdrawn')),
    previous_status TEXT,
    new_status TEXT NOT NULL,
    consent_version TEXT NOT NULL,
    data_fields_json TEXT NOT NULL,
    actor TEXT NOT NULL,
    source TEXT NOT NULL,
    timestamp TEXT NOT NULL,
    audit_event_id TEXT
);

CREATE TABLE IF NOT EXISTS erasure_requests (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    request_ref TEXT NOT NULL UNIQUE,
    user_id TEXT NOT NULL REFERENCES users(id),
    status TEXT NOT NULL CHECK(status IN ('pending', 'previewed', 'completed', 'failed', 'cancelled')),
    requested_by TEXT NOT NULL,
    request_reason TEXT,
    requested_at TEXT NOT NULL,
    completed_at TEXT,
    discovery_snapshot_json TEXT,
    plan_json TEXT,
    verification_json TEXT,
    limitations_json TEXT,
    certificate_id TEXT UNIQUE,
    certificate_json TEXT
);

CREATE TABLE IF NOT EXISTS erasure_actions (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    erasure_request_id INTEGER NOT NULL REFERENCES erasure_requests(id) ON DELETE CASCADE,
    location_key TEXT NOT NULL,
    location_label TEXT NOT NULL,
    action_type TEXT NOT NULL,
    records_affected INTEGER NOT NULL DEFAULT 0,
    fields_affected_json TEXT NOT NULL,
    status TEXT NOT NULL,
    notes TEXT,
    executed_at TEXT NOT NULL
);

CREATE TABLE IF NOT EXISTS retention_policies (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    policy_key TEXT NOT NULL UNIQUE,
    name TEXT NOT NULL,
    data_category TEXT NOT NULL,
    store_location TEXT NOT NULL,
    retention_days INTEGER NOT NULL,
    warning_days_before INTEGER NOT NULL DEFAULT 30,
    action_on_expiry TEXT NOT NULL,
    description TEXT NOT NULL,
    enabled INTEGER NOT NULL DEFAULT 1,
    updated_at TEXT NOT NULL
);

CREATE TABLE IF NOT EXISTS retention_actions (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    policy_id INTEGER NOT NULL REFERENCES retention_policies(id) ON DELETE CASCADE,
    user_id TEXT,
    action_type TEXT NOT NULL,
    status TEXT NOT NULL,
    affected_count INTEGER NOT NULL DEFAULT 0,
    notes TEXT,
    executed_by TEXT NOT NULL,
    is_simulated INTEGER NOT NULL DEFAULT 0,
    executed_at TEXT NOT NULL
);

CREATE TABLE IF NOT EXISTS detection_rules (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    rule_key TEXT NOT NULL UNIQUE,
    name TEXT NOT NULL,
    description TEXT NOT NULL,
    threshold INTEGER NOT NULL,
    window_minutes INTEGER NOT NULL DEFAULT 60,
    severity TEXT NOT NULL CHECK(severity IN ('low', 'medium', 'high', 'critical')),
    enabled INTEGER NOT NULL DEFAULT 1,
    updated_at TEXT NOT NULL
);

CREATE TABLE IF NOT EXISTS privacy_incidents (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    incident_ref TEXT NOT NULL UNIQUE,
    rule_key TEXT NOT NULL,
    incident_type TEXT NOT NULL,
    title TEXT NOT NULL,
    plain_summary TEXT NOT NULL,
    severity TEXT NOT NULL CHECK(severity IN ('low', 'medium', 'high', 'critical')),
    staff_account TEXT,
    affected_count INTEGER NOT NULL DEFAULT 0,
    exposed_fields_json TEXT NOT NULL,
    evidence_json TEXT NOT NULL,
    status TEXT NOT NULL CHECK(status IN ('open', 'investigating', 'contained', 'resolved', 'dismissed')),
    regulatory_draft_json TEXT,
    fingerprint TEXT UNIQUE,
    detected_at TEXT NOT NULL,
    updated_at TEXT NOT NULL,
    resolved_at TEXT,
    is_simulated INTEGER NOT NULL DEFAULT 0
);

CREATE TABLE IF NOT EXISTS incident_affected_users (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    incident_id INTEGER NOT NULL REFERENCES privacy_incidents(id) ON DELETE CASCADE,
    user_id TEXT NOT NULL,
    exposed_fields_json TEXT NOT NULL,
    evidence_excerpt TEXT,
    UNIQUE(incident_id, user_id)
);

CREATE TABLE IF NOT EXISTS user_notifications (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    notification_ref TEXT NOT NULL UNIQUE,
    user_id TEXT NOT NULL,
    category TEXT NOT NULL CHECK(category IN ('breach', 'consent', 'erasure', 'retention')),
    title TEXT NOT NULL,
    message TEXT NOT NULL,
    severity TEXT NOT NULL CHECK(severity IN ('info', 'warning', 'high')),
    related_ref TEXT,
    is_read INTEGER NOT NULL DEFAULT 0,
    is_simulated INTEGER NOT NULL DEFAULT 0,
    created_at TEXT NOT NULL
);

CREATE TABLE IF NOT EXISTS audit_logs (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    event_id TEXT NOT NULL UNIQUE,
    timestamp TEXT NOT NULL,
    user_ref TEXT,
    action TEXT NOT NULL,
    purpose TEXT,
    actor TEXT NOT NULL,
    details_json TEXT,
    prev_hash TEXT NOT NULL,
    record_hash TEXT NOT NULL
);

CREATE TABLE IF NOT EXISTS app_settings (
    key TEXT PRIMARY KEY,
    value TEXT NOT NULL,
    description TEXT,
    updated_at TEXT NOT NULL
);

CREATE INDEX IF NOT EXISTS idx_consent_records_user ON consent_records(user_id);
CREATE INDEX IF NOT EXISTS idx_consent_records_status ON consent_records(status);
CREATE INDEX IF NOT EXISTS idx_consent_history_user ON consent_history(user_id);
CREATE INDEX IF NOT EXISTS idx_consent_history_ts ON consent_history(timestamp);
CREATE INDEX IF NOT EXISTS idx_erasure_requests_user ON erasure_requests(user_id);
CREATE INDEX IF NOT EXISTS idx_erasure_requests_status ON erasure_requests(status);
CREATE INDEX IF NOT EXISTS idx_audit_logs_ts ON audit_logs(timestamp);
CREATE INDEX IF NOT EXISTS idx_audit_logs_user ON audit_logs(user_ref);
CREATE INDEX IF NOT EXISTS idx_audit_logs_action ON audit_logs(action);
CREATE INDEX IF NOT EXISTS idx_notifications_user ON user_notifications(user_id);
CREATE INDEX IF NOT EXISTS idx_incident_users_uid ON incident_affected_users(user_id);
CREATE INDEX IF NOT EXISTS idx_orders_user ON orders(user_id);
CREATE INDEX IF NOT EXISTS idx_tickets_user ON tickets(user_id);
CREATE INDEX IF NOT EXISTS idx_marketing_email ON marketing_list(email);
"""

DEFAULT_PURPOSES = [
    (
        "marketing_sms",
        "Marketing SMS",
        "Promotional text messages",
        "Allow promotional offers, seasonal discounts, and product announcements to be sent to your mobile number.",
        json.dumps(["name", "phone"]),
        "To send occasional offers and festive campaigns directly via SMS. Blocking this stops the marketing SMS endpoint immediately.",
        "1.0",
        1,
        "POST /api/marketing/send/<id>",
    ),
    (
        "marketing_email",
        "Marketing Email",
        "Promotional emails",
        "Allow newsletters, new-arrival updates, and promotional email campaigns.",
        json.dumps(["name", "email"]),
        "To share product announcements and offers via email. You can turn this off anytime without affecting order receipts.",
        "1.0",
        2,
        "email_campaigns",
    ),
    (
        "personalized_recommendations",
        "Personalised Recommendations",
        "Tailored suggestions",
        "Use past shopping activity and city preferences to suggest items you may like.",
        json.dumps(["order_history", "city", "device"]),
        "To highlight relevant products instead of generic catalogues.",
        "1.0",
        3,
        "recommendation_engine",
    ),
    (
        "analytics_tracking",
        "Analytics and Behaviour Tracking",
        "Usage analytics",
        "Measure page views, cart actions, and checkout trends to improve how the store works.",
        json.dumps(["user_id", "device", "city", "phone_hash_hint", "event_history"]),
        "To understand which features work well and identify issues across devices.",
        "1.0",
        4,
        "analytics_pipeline",
    ),
    (
        "support_processing",
        "Customer Support Data Processing",
        "Help desk support",
        "Use your contact details and support messages to investigate orders, refunds, and delivery requests.",
        json.dumps(["name", "email", "phone", "address", "ticket_messages"]),
        "To respond to help requests and resolve delivery or refund issues.",
        "1.0",
        5,
        "support_tickets",
    ),
]

DEFAULT_RULES = [
    (
        "bulk_export",
        "Bulk Data Export",
        "Flags any administrative export returning a large number of personal records at once.",
        50,
        60,
        "critical",
        1,
    ),
    (
        "unauthorized_export_attempt",
        "Unauthorised Export Attempt",
        "Flags blocked attempts to call data export endpoints without valid role authorisation.",
        1,
        60,
        "high",
        1,
    ),
    (
        "high_daily_access",
        "Unusual Daily Record Access",
        "Flags a staff account accessing an unusually high number of individual user profiles in a single day.",
        6,
        1440,
        "medium",
        1,
    ),
    (
        "rapid_burst_access",
        "Rapid Repeated Access Burst",
        "Flags multiple user profile lookups by the same staff account inside a short time window.",
        4,
        60,
        "high",
        1,
    ),
    (
        "repeated_user_access",
        "Repeated Access to Same Profile",
        "Flags when the same customer profile is opened repeatedly across staff access logs.",
        3,
        43200,
        "low",
        1,
    ),
    (
        "withdrawn_consent_access",
        "Restricted Purpose Access Attempt",
        "Flags attempts to send marketing SMS or process personal data when consent is withdrawn or missing.",
        1,
        60,
        "medium",
        1,
    ),
]

DEFAULT_RETENTION_POLICIES = [
    (
        "session_cache_ttl",
        "Session Cache Records",
        "Session & cart cache",
        "data/cache/session_cache.json",
        30,
        7,
        "remove_entry",
        "Temporary browsing sessions and carts should not persist long term.",
    ),
    (
        "marketing_inactive",
        "Legacy Marketing Contacts",
        "Marketing contact lists",
        "shop.db:marketing_list",
        180,
        30,
        "review_and_remove",
        "Legacy contacts without explicit opt-in consent should be reviewed and cleared after 180 days.",
    ),
    (
        "analytics_events",
        "Behavioural Analytics Events",
        "Analytics JSON logs",
        "data/analytics/*.json",
        365,
        30,
        "anonymize",
        "Monthly analytics events containing phone hints and user IDs should be anonymised after 1 year.",
    ),
    (
        "user_accounts_inactive",
        "Customer Account Profiles",
        "Core account PII",
        "shop.db:users",
        730,
        60,
        "notify_then_anonymize",
        "Inactive accounts older than 2 years are flagged for advance warning and review.",
    ),
    (
        "order_exports",
        "Order Export Snapshots",
        "Exported JSON files",
        "data/exports/*.json",
        90,
        15,
        "anonymize_shipping",
        "Flat export snapshots with shipping addresses and phones should be scrubbed after 90 days.",
    ),
    (
        "user_backups",
        "Legacy User Backups",
        "Backup JSON files",
        "data/backups/*.json",
        90,
        15,
        "anonymize_or_purge",
        "Backup snapshots containing full customer profiles should be reviewed and scrubbed periodically.",
    ),
]

DEFAULT_SETTINGS = [
    ("organization_name", "VERDANT Demo Store", "Organisation shown in operational reports and notices."),
    ("privacy_contact_email", "privacy@verdant.local", "Point of contact for user privacy enquiries."),
    ("consent_policy_version", "1.0", "Current policy version stamped on new consent actions."),
    ("require_explicit_marketing_opt_in", "true", "Block marketing SMS when no explicit grant exists."),
    ("minor_age_threshold", "18", "Age below which profiles are flagged for guardian consent checks."),
    ("demo_mode_banner", "true", "Show clear notice that records belong to the synthetic demo dataset."),
]


def init_db(db_path: str | None = None) -> None:
    """Create VERDANT tables and seed reference catalogs idempotently."""
    if db_path is None:
        ensure_runtime_files()
    now = utc_now_iso()
    with transaction(db_path) as conn:
        conn.executescript(SCHEMA_SQL)
        for row in DEFAULT_PURPOSES:
            conn.execute(
                """INSERT OR IGNORE INTO consent_purposes
                   (purpose_key, title, short_label, description, data_fields_json, why_used, version, sort_order, protects_action)
                   VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?)""",
                row,
            )
        for row in DEFAULT_RULES:
            conn.execute(
                """INSERT OR IGNORE INTO detection_rules
                   (rule_key, name, description, threshold, window_minutes, severity, enabled, updated_at)
                   VALUES (?, ?, ?, ?, ?, ?, ?, ?)""",
                (*row, now),
            )
        for row in DEFAULT_RETENTION_POLICIES:
            conn.execute(
                """INSERT OR IGNORE INTO retention_policies
                   (policy_key, name, data_category, store_location, retention_days, warning_days_before, action_on_expiry, description, enabled, updated_at)
                   VALUES (?, ?, ?, ?, ?, ?, ?, ?, 1, ?)""",
                (*row, now),
            )
        for key, value, desc in DEFAULT_SETTINGS:
            conn.execute(
                """INSERT OR IGNORE INTO app_settings (key, value, description, updated_at)
                   VALUES (?, ?, ?, ?)""",
                (key, value, desc, now),
            )

    # Seed default demo accounts if none exist
    from .auth import ensure_default_accounts
    ensure_default_accounts(db_path)

    # Ensure genesis audit record is ready if table is empty? Wait: leaving empty until real events occur is cleaner!

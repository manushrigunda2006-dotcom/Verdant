"""Generates a MySQL 8.0 compatible SQL schema and data dump from shop.db."""

from __future__ import annotations

import datetime as dt
import os
import sqlite3
from typing import Any

from .db import DB_PATH, utc_now_iso

# Tables exported with full synthetic/operational rows
DATA_TABLES = [
    "users",
    "orders",
    "tickets",
    "marketing_list",
    "consent_purposes",
    "consent_records",
    "consent_history",
    "erasure_requests",
    "erasure_actions",
    "retention_policies",
    "retention_actions",
    "detection_rules",
    "privacy_incidents",
    "incident_affected_users",
    "user_notifications",
    "audit_logs",
    "app_settings",
]

MYSQL_SCHEMA = """-- VERDANT Privacy Governance Platform — MySQL 8.0 Schema & Data Export
-- Generated from live SQLite database (synthetic demo dataset only).
-- Operational guidance record; NOT a legal compliance certification.
--
-- Usage:
--   mysql -u root -p -e "CREATE DATABASE IF NOT EXISTS verdant CHARACTER SET utf8mb4 COLLATE utf8mb4_unicode_ci;"
--   mysql -u root -p verdant < verdant_mysql.sql

SET NAMES utf8mb4;
SET FOREIGN_KEY_CHECKS = 0;

CREATE TABLE IF NOT EXISTS `users` (
  `id` VARCHAR(64) NOT NULL PRIMARY KEY,
  `name` VARCHAR(255),
  `email` VARCHAR(255),
  `phone` VARCHAR(64),
  `dob` VARCHAR(32),
  `city` VARCHAR(128),
  `pincode` VARCHAR(32),
  `address` TEXT,
  `created_at` VARCHAR(64)
) ENGINE=InnoDB DEFAULT CHARSET=utf8mb4 COLLATE=utf8mb4_unicode_ci;

CREATE TABLE IF NOT EXISTS `orders` (
  `id` INT NOT NULL PRIMARY KEY,
  `user_id` VARCHAR(64) NOT NULL,
  `item` VARCHAR(255),
  `amount` INT,
  `status` VARCHAR(64),
  `ship_address` TEXT,
  `ship_phone` VARCHAR(64),
  `created_at` VARCHAR(64),
  KEY `idx_orders_user` (`user_id`),
  CONSTRAINT `fk_orders_user` FOREIGN KEY (`user_id`) REFERENCES `users` (`id`)
) ENGINE=InnoDB DEFAULT CHARSET=utf8mb4 COLLATE=utf8mb4_unicode_ci;

CREATE TABLE IF NOT EXISTS `tickets` (
  `id` INT NOT NULL PRIMARY KEY,
  `user_id` VARCHAR(64) NOT NULL,
  `subject` VARCHAR(255),
  `message` TEXT,
  `created_at` VARCHAR(64),
  KEY `idx_tickets_user` (`user_id`),
  CONSTRAINT `fk_tickets_user` FOREIGN KEY (`user_id`) REFERENCES `users` (`id`)
) ENGINE=InnoDB DEFAULT CHARSET=utf8mb4 COLLATE=utf8mb4_unicode_ci;

CREATE TABLE IF NOT EXISTS `marketing_list` (
  `id` INT NOT NULL AUTO_INCREMENT PRIMARY KEY,
  `email` VARCHAR(255),
  `name` VARCHAR(255),
  `phone` VARCHAR(64),
  `segment` VARCHAR(64),
  KEY `idx_marketing_email` (`email`)
) ENGINE=InnoDB DEFAULT CHARSET=utf8mb4 COLLATE=utf8mb4_unicode_ci;

CREATE TABLE IF NOT EXISTS `verdant_accounts` (
  `id` INT NOT NULL AUTO_INCREMENT PRIMARY KEY,
  `email` VARCHAR(255) NOT NULL UNIQUE,
  `display_name` VARCHAR(255) NOT NULL,
  `role` ENUM('admin','privacy_officer','staff','user') NOT NULL,
  `linked_user_id` VARCHAR(64),
  `password_hash` VARCHAR(512) NOT NULL,
  `is_active` TINYINT(1) NOT NULL DEFAULT 1,
  `created_at` VARCHAR(64) NOT NULL,
  CONSTRAINT `fk_accounts_user` FOREIGN KEY (`linked_user_id`) REFERENCES `users` (`id`)
) ENGINE=InnoDB DEFAULT CHARSET=utf8mb4 COLLATE=utf8mb4_unicode_ci;

CREATE TABLE IF NOT EXISTS `verdant_sessions` (
  `token_hash` VARCHAR(128) NOT NULL PRIMARY KEY,
  `account_id` INT NOT NULL,
  `created_at` VARCHAR(64) NOT NULL,
  `expires_at` VARCHAR(64) NOT NULL,
  CONSTRAINT `fk_sessions_account` FOREIGN KEY (`account_id`) REFERENCES `verdant_accounts` (`id`) ON DELETE CASCADE
) ENGINE=InnoDB DEFAULT CHARSET=utf8mb4 COLLATE=utf8mb4_unicode_ci;

CREATE TABLE IF NOT EXISTS `consent_purposes` (
  `purpose_key` VARCHAR(64) NOT NULL PRIMARY KEY,
  `title` VARCHAR(255) NOT NULL,
  `short_label` VARCHAR(128) NOT NULL,
  `description` TEXT NOT NULL,
  `data_fields_json` JSON NOT NULL,
  `why_used` TEXT NOT NULL,
  `version` VARCHAR(32) NOT NULL DEFAULT '1.0',
  `sort_order` INT NOT NULL DEFAULT 0,
  `protects_action` VARCHAR(255)
) ENGINE=InnoDB DEFAULT CHARSET=utf8mb4 COLLATE=utf8mb4_unicode_ci;

CREATE TABLE IF NOT EXISTS `consent_records` (
  `id` INT NOT NULL AUTO_INCREMENT PRIMARY KEY,
  `user_id` VARCHAR(64) NOT NULL,
  `purpose_key` VARCHAR(64) NOT NULL,
  `status` ENUM('granted','withdrawn') NOT NULL,
  `data_fields_json` JSON NOT NULL,
  `consent_version` VARCHAR(32) NOT NULL,
  `granted_at` VARCHAR(64),
  `withdrawn_at` VARCHAR(64),
  `updated_at` VARCHAR(64) NOT NULL,
  `updated_by` VARCHAR(255) NOT NULL,
  `source` VARCHAR(64) NOT NULL DEFAULT 'verdant_ui',
  UNIQUE KEY `uq_consent_user_purpose` (`user_id`, `purpose_key`),
  KEY `idx_consent_status` (`status`),
  CONSTRAINT `fk_consent_user` FOREIGN KEY (`user_id`) REFERENCES `users` (`id`),
  CONSTRAINT `fk_consent_purpose` FOREIGN KEY (`purpose_key`) REFERENCES `consent_purposes` (`purpose_key`)
) ENGINE=InnoDB DEFAULT CHARSET=utf8mb4 COLLATE=utf8mb4_unicode_ci;

CREATE TABLE IF NOT EXISTS `consent_history` (
  `id` INT NOT NULL AUTO_INCREMENT PRIMARY KEY,
  `user_id` VARCHAR(64) NOT NULL,
  `purpose_key` VARCHAR(64) NOT NULL,
  `action` ENUM('granted','withdrawn') NOT NULL,
  `previous_status` VARCHAR(64),
  `new_status` VARCHAR(64) NOT NULL,
  `consent_version` VARCHAR(32) NOT NULL,
  `data_fields_json` JSON NOT NULL,
  `actor` VARCHAR(255) NOT NULL,
  `source` VARCHAR(64) NOT NULL,
  `timestamp` VARCHAR(64) NOT NULL,
  `audit_event_id` VARCHAR(64),
  KEY `idx_ch_user` (`user_id`),
  KEY `idx_ch_ts` (`timestamp`),
  CONSTRAINT `fk_ch_user` FOREIGN KEY (`user_id`) REFERENCES `users` (`id`),
  CONSTRAINT `fk_ch_purpose` FOREIGN KEY (`purpose_key`) REFERENCES `consent_purposes` (`purpose_key`)
) ENGINE=InnoDB DEFAULT CHARSET=utf8mb4 COLLATE=utf8mb4_unicode_ci;

CREATE TABLE IF NOT EXISTS `erasure_requests` (
  `id` INT NOT NULL AUTO_INCREMENT PRIMARY KEY,
  `request_ref` VARCHAR(64) NOT NULL UNIQUE,
  `user_id` VARCHAR(64) NOT NULL,
  `status` ENUM('pending','previewed','completed','failed','cancelled') NOT NULL,
  `requested_by` VARCHAR(255) NOT NULL,
  `request_reason` TEXT,
  `requested_at` VARCHAR(64) NOT NULL,
  `completed_at` VARCHAR(64),
  `discovery_snapshot_json` LONGTEXT,
  `plan_json` LONGTEXT,
  `verification_json` LONGTEXT,
  `limitations_json` LONGTEXT,
  `certificate_id` VARCHAR(64) UNIQUE,
  `certificate_json` LONGTEXT,
  KEY `idx_er_user` (`user_id`),
  KEY `idx_er_status` (`status`),
  CONSTRAINT `fk_er_user` FOREIGN KEY (`user_id`) REFERENCES `users` (`id`)
) ENGINE=InnoDB DEFAULT CHARSET=utf8mb4 COLLATE=utf8mb4_unicode_ci;

CREATE TABLE IF NOT EXISTS `erasure_actions` (
  `id` INT NOT NULL AUTO_INCREMENT PRIMARY KEY,
  `erasure_request_id` INT NOT NULL,
  `location_key` VARCHAR(64) NOT NULL,
  `location_label` VARCHAR(255) NOT NULL,
  `action_type` VARCHAR(128) NOT NULL,
  `records_affected` INT NOT NULL DEFAULT 0,
  `fields_affected_json` LONGTEXT NOT NULL,
  `status` VARCHAR(64) NOT NULL,
  `notes` TEXT,
  `executed_at` VARCHAR(64) NOT NULL,
  CONSTRAINT `fk_ea_req` FOREIGN KEY (`erasure_request_id`) REFERENCES `erasure_requests` (`id`) ON DELETE CASCADE
) ENGINE=InnoDB DEFAULT CHARSET=utf8mb4 COLLATE=utf8mb4_unicode_ci;

CREATE TABLE IF NOT EXISTS `retention_policies` (
  `id` INT NOT NULL AUTO_INCREMENT PRIMARY KEY,
  `policy_key` VARCHAR(64) NOT NULL UNIQUE,
  `name` VARCHAR(255) NOT NULL,
  `data_category` VARCHAR(128) NOT NULL,
  `store_location` VARCHAR(255) NOT NULL,
  `retention_days` INT NOT NULL,
  `warning_days_before` INT NOT NULL DEFAULT 30,
  `action_on_expiry` VARCHAR(128) NOT NULL,
  `description` TEXT NOT NULL,
  `enabled` TINYINT(1) NOT NULL DEFAULT 1,
  `updated_at` VARCHAR(64) NOT NULL
) ENGINE=InnoDB DEFAULT CHARSET=utf8mb4 COLLATE=utf8mb4_unicode_ci;

CREATE TABLE IF NOT EXISTS `retention_actions` (
  `id` INT NOT NULL AUTO_INCREMENT PRIMARY KEY,
  `policy_id` INT NOT NULL,
  `user_id` VARCHAR(64),
  `action_type` VARCHAR(128) NOT NULL,
  `status` VARCHAR(64) NOT NULL,
  `affected_count` INT NOT NULL DEFAULT 0,
  `notes` TEXT,
  `executed_by` VARCHAR(255) NOT NULL,
  `is_simulated` TINYINT(1) NOT NULL DEFAULT 0,
  `executed_at` VARCHAR(64) NOT NULL,
  CONSTRAINT `fk_ra_policy` FOREIGN KEY (`policy_id`) REFERENCES `retention_policies` (`id`) ON DELETE CASCADE
) ENGINE=InnoDB DEFAULT CHARSET=utf8mb4 COLLATE=utf8mb4_unicode_ci;

CREATE TABLE IF NOT EXISTS `detection_rules` (
  `id` INT NOT NULL AUTO_INCREMENT PRIMARY KEY,
  `rule_key` VARCHAR(64) NOT NULL UNIQUE,
  `name` VARCHAR(255) NOT NULL,
  `description` TEXT NOT NULL,
  `threshold` INT NOT NULL,
  `window_minutes` INT NOT NULL DEFAULT 60,
  `severity` ENUM('low','medium','high','critical') NOT NULL,
  `enabled` TINYINT(1) NOT NULL DEFAULT 1,
  `updated_at` VARCHAR(64) NOT NULL
) ENGINE=InnoDB DEFAULT CHARSET=utf8mb4 COLLATE=utf8mb4_unicode_ci;

CREATE TABLE IF NOT EXISTS `privacy_incidents` (
  `id` INT NOT NULL AUTO_INCREMENT PRIMARY KEY,
  `incident_ref` VARCHAR(64) NOT NULL UNIQUE,
  `rule_key` VARCHAR(64) NOT NULL,
  `incident_type` VARCHAR(255) NOT NULL,
  `title` VARCHAR(512) NOT NULL,
  `plain_summary` TEXT NOT NULL,
  `severity` ENUM('low','medium','high','critical') NOT NULL,
  `staff_account` VARCHAR(255),
  `affected_count` INT NOT NULL DEFAULT 0,
  `exposed_fields_json` LONGTEXT NOT NULL,
  `evidence_json` LONGTEXT NOT NULL,
  `status` ENUM('open','investigating','contained','resolved','dismissed') NOT NULL,
  `regulatory_draft_json` LONGTEXT,
  `fingerprint` VARCHAR(255) UNIQUE,
  `detected_at` VARCHAR(64) NOT NULL,
  `updated_at` VARCHAR(64) NOT NULL,
  `resolved_at` VARCHAR(64),
  `is_simulated` TINYINT(1) NOT NULL DEFAULT 0
) ENGINE=InnoDB DEFAULT CHARSET=utf8mb4 COLLATE=utf8mb4_unicode_ci;

CREATE TABLE IF NOT EXISTS `incident_affected_users` (
  `id` INT NOT NULL AUTO_INCREMENT PRIMARY KEY,
  `incident_id` INT NOT NULL,
  `user_id` VARCHAR(64) NOT NULL,
  `exposed_fields_json` LONGTEXT NOT NULL,
  `evidence_excerpt` TEXT,
  UNIQUE KEY `uq_inc_user` (`incident_id`, `user_id`),
  KEY `idx_iau_user` (`user_id`),
  CONSTRAINT `fk_iau_inc` FOREIGN KEY (`incident_id`) REFERENCES `privacy_incidents` (`id`) ON DELETE CASCADE
) ENGINE=InnoDB DEFAULT CHARSET=utf8mb4 COLLATE=utf8mb4_unicode_ci;

CREATE TABLE IF NOT EXISTS `user_notifications` (
  `id` INT NOT NULL AUTO_INCREMENT PRIMARY KEY,
  `notification_ref` VARCHAR(64) NOT NULL UNIQUE,
  `user_id` VARCHAR(64) NOT NULL,
  `category` ENUM('breach','consent','erasure','retention') NOT NULL,
  `title` VARCHAR(512) NOT NULL,
  `message` TEXT NOT NULL,
  `severity` ENUM('info','warning','high') NOT NULL,
  `related_ref` VARCHAR(128),
  `is_read` TINYINT(1) NOT NULL DEFAULT 0,
  `is_simulated` TINYINT(1) NOT NULL DEFAULT 0,
  `created_at` VARCHAR(64) NOT NULL,
  KEY `idx_ntf_user` (`user_id`)
) ENGINE=InnoDB DEFAULT CHARSET=utf8mb4 COLLATE=utf8mb4_unicode_ci;

CREATE TABLE IF NOT EXISTS `audit_logs` (
  `id` INT NOT NULL AUTO_INCREMENT PRIMARY KEY,
  `event_id` VARCHAR(64) NOT NULL UNIQUE,
  `timestamp` VARCHAR(64) NOT NULL,
  `user_ref` VARCHAR(64),
  `action` VARCHAR(128) NOT NULL,
  `purpose` VARCHAR(128),
  `actor` VARCHAR(255) NOT NULL,
  `details_json` LONGTEXT,
  `prev_hash` CHAR(64) NOT NULL,
  `record_hash` CHAR(64) NOT NULL,
  KEY `idx_aud_ts` (`timestamp`),
  KEY `idx_aud_user` (`user_ref`),
  KEY `idx_aud_action` (`action`)
) ENGINE=InnoDB DEFAULT CHARSET=utf8mb4 COLLATE=utf8mb4_unicode_ci;

CREATE TABLE IF NOT EXISTS `app_settings` (
  `key` VARCHAR(128) NOT NULL PRIMARY KEY,
  `value` TEXT NOT NULL,
  `description` TEXT,
  `updated_at` VARCHAR(64) NOT NULL
) ENGINE=InnoDB DEFAULT CHARSET=utf8mb4 COLLATE=utf8mb4_unicode_ci;
"""


def _sql_literal(val: Any) -> str:
    if val is None:
        return "NULL"
    if isinstance(val, bool):
        return "1" if val else "0"
    if isinstance(val, (int, float)):
        return str(val)
    s = str(val)
    s = s.replace("\\", "\\\\").replace("'", "\\'").replace("\n", "\\n").replace("\r", "\\r").replace("\x00", "")
    return f"'{s}'"


def generate_mysql_dump(db_path: str | None = None, include_data: bool = True) -> str:
    """Return a complete MySQL 8.0 SQL script containing schema and (optionally) non-secret rows."""
    lines: list[str] = [MYSQL_SCHEMA.strip(), ""]
    lines.append(f"-- Export generated at: {utc_now_iso()}")
    lines.append("-- Note: verdant_accounts password hashes and active session tokens are intentionally omitted for security.")
    lines.append("")

    if include_data:
        conn = sqlite3.connect(db_path or DB_PATH)
        conn.row_factory = sqlite3.Row
        try:
            for table in DATA_TABLES:
                exists = conn.execute(
                    "SELECT name FROM sqlite_master WHERE type='table' AND name=?", (table,)
                ).fetchone()
                if not exists:
                    continue
                rows = conn.execute(f"SELECT * FROM {table}").fetchall()
                if not rows:
                    continue
                cols = list(rows[0].keys())
                col_list = ", ".join(f"`{c}`" for c in cols)
                lines.append(f"-- Table: `{table}` ({len(rows)} rows)")
                lines.append(f"TRUNCATE TABLE `{table}`;")
                for i in range(0, len(rows), 100):
                    chunk = rows[i : i + 100]
                    vals_sql = ",\n  ".join(
                        "(" + ", ".join(_sql_literal(r[c]) for c in cols) + ")"
                        for r in chunk
                    )
                    lines.append(f"INSERT INTO `{table}` ({col_list}) VALUES\n  {vals_sql};")
                lines.append("")
        finally:
            conn.close()

    lines.append("SET FOREIGN_KEY_CHECKS = 1;")
    lines.append("-- End of VERDANT MySQL dump")
    return "\n".join(lines) + "\n"

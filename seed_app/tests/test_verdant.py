"""End-to-end verification suite for VERDANT (Scenarios A, B, C, D).

Uses an isolated temp copy of the untouched seed data for destructive tests (erasure,
audit tamper check, simulated export) so the live demo workspace keeps user_402 intact.
"""

from __future__ import annotations

import json
import os
import shutil
import sqlite3
import sys
import tempfile

BASE_DIR = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
sys.path.insert(0, BASE_DIR)

from verdant import audit_service, auth, breach_detection_service, consent_middleware, consent_service, data_discovery_service, db, erasure_service, reporting_service


def make_sandbox() -> tuple[str, str, str, str]:
    tmp = tempfile.mkdtemp(prefix="verdant_test_")
    shutil.copy2(os.path.join(BASE_DIR, "shop.db"), os.path.join(tmp, "shop.db"))
    shutil.copytree(os.path.join(BASE_DIR, "logs"), os.path.join(tmp, "logs"))
    shutil.copytree(os.path.join(BASE_DIR, "data"), os.path.join(tmp, "data"))
    return tmp, os.path.join(tmp, "shop.db"), os.path.join(tmp, "logs"), os.path.join(tmp, "data")


def run_all() -> None:
    tmp, db_path, logs_dir, data_dir = make_sandbox()
    try:
        db.init_db(db_path)

        # ---- Test Auth & RBAC ----
        print("[1/5] Auth & RBAC...")
        login_ok = auth.authenticate("officer@verdant.local", "VerdantOfficer!2026", db_path=db_path)
        assert login_ok and login_ok["account"]["role"] == "privacy_officer"
        acct_chk = auth.get_session_account(login_ok["token"], db_path=db_path)
        assert acct_chk and acct_chk["email"] == "officer@verdant.local"
        assert auth.authenticate("officer@verdant.local", "wrong", db_path=db_path) is None
        u402_login = auth.authenticate("ananya.kulkarni402@example.com", "User402!2026", db_path=db_path)
        assert u402_login and u402_login["account"]["linked_user_id"] == "user_402"
        assert auth.can_manage_consent(u402_login["account"], "user_402") is True
        assert auth.can_manage_consent(u402_login["account"], "user_001") is False
        print("  OK")

        # ---- Scenario A: Consent ----
        print("[2/5] Scenario A: Consent grant, allow SMS, withdraw, block SMS...")
        pre = consent_middleware.check_purpose_consent("user_402", "marketing_sms", actor="test", endpoint="POST /api/marketing/send/user_402", db_path=db_path)
        assert pre["allowed"] is False and pre["consent_status"] == "not_granted"

        g = consent_service.grant_consent("user_402", "marketing_sms", actor="user:user_402", db_path=db_path)
        assert g["status"] == "granted"
        row = db.query_one("SELECT * FROM consent_records WHERE user_id='user_402' AND purpose_key='marketing_sms'", db_path=db_path)
        assert row and row["status"] == "granted"

        allow = consent_middleware.check_purpose_consent("user_402", "marketing_sms", actor="test", endpoint="POST /api/marketing/send/user_402", db_path=db_path)
        assert allow["allowed"] is True

        w = consent_service.withdraw_consent("user_402", "marketing_sms", actor="user:user_402", db_path=db_path)
        assert w["status"] == "withdrawn"

        blocked = consent_middleware.check_purpose_consent("user_402", "marketing_sms", actor="test", endpoint="POST /api/marketing/send/user_402", db_path=db_path)
        assert blocked["allowed"] is False
        assert blocked["reason"] == "Marketing SMS was not sent because the user has withdrawn consent.", blocked["reason"]

        hist = consent_service.get_consent_history(user_id="user_402", db_path=db_path)
        assert len(hist) == 2 and hist[0]["action"] == "withdrawn" and hist[1]["action"] == "granted"
        print("  OK")

        # ---- Scenario C: Privacy Breach Detection ----
        print("[3/5] Scenario C: Breach detection on real logs/access.log + simulated export...")
        scan = breach_detection_service.scan_access_logs(actor="test_scanner", db_path=db_path, logs_dir=logs_dir)
        assert scan["log_lines_analyzed"] == 300
        assert scan["new_incidents_created"] >= 1, f"Expected incidents from access.log, got {scan}"
        sim = breach_detection_service.simulate_bulk_export_event(actor="test", table="users", db_path=db_path, logs_dir=logs_dir)
        assert sim["simulated"] is True and sim["scan_result"]["new_incidents_created"] >= 1
        incs = breach_detection_service.list_incidents(db_path=db_path)
        bulk = next(i for i in incs if i["rule_key"] == "bulk_export")
        assert bulk["affected_count"] == 500 and bulk["is_simulated"] == 1
        detail = breach_detection_service.get_incident_detail(bulk["incident_ref"], db_path=db_path)
        assert detail["regulatory_draft"] and "NOT a legal filing" in detail["regulatory_draft"]["disclaimer"]
        assert len(detail["notifications_generated"]) >= 1
        print(f"  OK ({len(incs)} incidents detected, bulk export affects {bulk['affected_count']} users)")

        # ---- Scenario B: Data Discovery & Erasure ----
        print("[4/5] Scenario B: Discovery, preview, execute, verify & certificate for user_402...")
        disc = data_discovery_service.discover_user_data("user_402", db_path=db_path, logs_dir=logs_dir, data_dir=data_dir)
        assert disc["total_locations_inspected"] == 10
        assert len(disc["phone_formats_detected"]) >= 3, f"Expected multiple formats, got {disc['phone_formats_detected']}"
        print("  Phone formats matched:", disc["phone_formats_detected"])

        prev = erasure_service.create_erasure_preview("user_402", actor="officer@verdant.local", db_path=db_path, logs_dir=logs_dir, data_dir=data_dir)
        assert prev["status"] == "previewed"

        exec_res = erasure_service.execute_erasure(
            prev["request_ref"], "user_402", actor="officer@verdant.local", confirmed=True,
            db_path=db_path, logs_dir=logs_dir, data_dir=data_dir,
        )
        assert exec_res["status"] == "completed", exec_res["verification"]
        assert exec_res["verification"]["passed"] is True
        assert exec_res["verification"]["remaining_modifiable_pii_records"] == 0

        # Confirm business records preserved while PII scrubbed
        u_after = db.query_one("SELECT * FROM users WHERE id='user_402'", db_path=db_path)
        assert u_after["name"] == "[ERASED]" and u_after["phone"] == "[ERASED]"
        orders_after = db.query_all("SELECT * FROM orders WHERE user_id='user_402'", db_path=db_path)
        assert len(orders_after) == 5 and all(o["ship_phone"] == "[ERASED]" and o["amount"] > 0 for o in orders_after)
        tickets_after = db.query_all("SELECT * FROM tickets WHERE user_id='user_402'", db_path=db_path)
        assert len(tickets_after) == 2 and all(t["message"].startswith("[ERASED") for t in tickets_after)
        mkt_after = db.query_all("SELECT * FROM marketing_list WHERE lower(email) LIKE '%402%'", db_path=db_path)
        assert len(mkt_after) == 0

        # Confirm JSON layers scrubbed
        cache = json.load(open(os.path.join(data_dir, "cache", "session_cache.json")))
        assert "user_402" not in cache
        bk = json.load(open(os.path.join(data_dir, "backups", "users_backup_2026-10-31.json")))
        u_bk = next(x for x in bk if x["id"] == "user_402")
        assert u_bk["name"] == "[ERASED]" and u_bk["phone"] == "[ERASED]"
        ex = json.load(open(os.path.join(data_dir, "exports", "orders_export_2026-11.json")))
        u_ex = [x for x in ex if x["user_id"] == "user_402"]
        assert len(u_ex) == 5 and all(x["ship_phone"] == "[ERASED]" and x["ship_address"] == "[ERASED]" for x in u_ex)

        # Confirm app.log scrubbed for user_402 (note: other users may share template phrase 'my son is unwell')
        app_log = open(os.path.join(logs_dir, "app.log")).read()
        for bad in ("Ananya Kulkarni", "ananya.kulkarni402@example.com", "9999912402", "99999 12402", "99999-12402", "12, 4th Cross, Hubballi"):
            assert bad not in app_log, f"Leaked '{bad}' in app.log!"
        u402_lines = [ln for ln in app_log.splitlines() if "user_402" in ln]
        assert len(u402_lines) >= 8
        for ln in u402_lines:
            assert "my son is unwell" not in ln, f"Leaked ticket msg on user_402 line: {ln}"
            assert "[ERASED]" in ln, f"Expected [ERASED] marker on user_402 line: {ln}"

        # Confirm marketing SMS blocked after erasure
        post_erase = consent_middleware.check_purpose_consent("user_402", "marketing_sms", actor="test", db_path=db_path)
        assert post_erase["allowed"] is False

        # Confirm foreign keys intact
        fk_err = db.query_all("PRAGMA foreign_key_check", db_path=db_path)
        assert fk_err == [], f"Foreign key errors: {fk_err}"

        # Certificate check
        cert = erasure_service.get_erasure_certificate(exec_res["certificate_id"], db_path=db_path)
        assert cert and "NOT a legal compliance certification" in cert["document_type"]

        # Report generation & CSV export
        rep = reporting_service.generate_report("audit_activity", db_path=db_path)
        assert rep["row_count"] > 0
        csv_text = reporting_service.to_csv(rep)
        assert "Operational guidance only" in csv_text
        print(f"  OK (certificate {exec_res['certificate_id']} verified, 0 PII leaked, 5 orders + 2 tickets preserved)")

        # ---- Scenario D: Audit Hash Chain Verification + Tamper Detection ----
        print("[5/5] Scenario D: Audit SHA-256 chain verification & tamper detection...")
        v1 = audit_service.verify_chain(db_path=db_path)
        assert v1["valid"] is True and v1["total_records"] >= 6
        # Tamper one record directly in SQLite and confirm detection
        c = sqlite3.connect(db_path)
        c.execute("UPDATE audit_logs SET actor = 'tampered_actor' WHERE id = 1")
        c.commit()
        c.close()
        v2 = audit_service.verify_chain(db_path=db_path)
        assert v2["valid"] is False and v2["broken_count"] >= 1
        print(f"  OK (clean chain: {v1['total_records']} valid; tamper caught: {v2['broken_count']} broken)")

        print("\nALL VERDANT SCENARIOS (A, B, C, D) PASSED!")
    finally:
        shutil.rmtree(tmp, ignore_errors=True)


if __name__ == "__main__":
    run_all()

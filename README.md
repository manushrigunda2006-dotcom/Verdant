# VERDANT — Privacy Governance Platform

**Tagline:** *Your Data. Your Choice. Your Control.*  
**Problem Statement:** *The Consent Paradox: When Every Click Says Yes.*

VERDANT is a drop-in, database-backed Privacy Governance Platform integrated directly into the supplied `ps6_seed_app` Python HTTP server. It uses **Python 3 standard library only** (no pip dependencies required) and preserves all existing seed tables, records, logs, and JSON data layers.

> **Important disclaimer:** All records in this project belong to the supplied synthetic dataset (`user_402` — *Ananya Kulkarni* and 499 other generated users). Generated certificates, reports, and regulatory drafts provide **operational guidance only** and are **not** legal compliance certifications.

---

## Key Capabilities

1. **Granular Consent Management**
   - Separate controls for **Marketing SMS**, **Marketing Email**, **Personalised Recommendations**, **Analytics & Behaviour Tracking**, and **Customer Support Data Processing** (never bundled into a single "I Agree").
   - Real backend enforcement: `POST /api/marketing/send/<id>` verifies active `marketing_sms` consent before sending and returns HTTP `403` with `"Marketing SMS was not sent because the user has withdrawn consent."` (or `"not given explicit permission"`) when restricted.
   - Tracks versioned `consent_records` and immutable `consent_history` linked to the SHA-256 audit trail.

2. **Personal-Data Discovery & Erasure**
   - Scans all **10 storage locations**:
     1. `shop.db` → `users` table
     2. `shop.db` → `orders` table
     3. `shop.db` → `tickets` table
     4. `shop.db` → `marketing_list` table
     5. `logs/app.log`
     6. `logs/access.log` *(retained with documented limitation — pseudonymous user ID only)*
     7. `data/analytics/*.json`
     8. `data/exports/*.json`
     9. `data/cache/*.json`
     10. `data/backups/*.json`
   - Normalises Indian & formatted phone numbers (`9999912402`, `+91 99999 12402`, `099999-12402`, `+91-9999912402`), emails, names, addresses, and word-bounded user IDs.
   - Preserves non-personal business records (order amounts, statuses, dates, ticket metadata, and foreign keys).
   - Verifies post-erasure state across all modifiable locations and emits a downloadable **Technical Erasure Record** certificate.
   - Includes a **Retention Schedule** view with live expiry counts, simulated advance notifications, and authorised cleanup actions.

3. **Privacy Breach Detection**
   - Analyses `logs/access.log` and live consent-enforcement events using configurable rules (`bulk_export`, `unauthorized_export_attempt`, `high_daily_access`, `rapid_burst_access`, `repeated_user_access`, `withdrawn_consent_access`).
   - Derives affected user IDs, staff accounts, exposed fields, and raw log evidence directly from real records.
   - Generates plain-language user notifications and downloadable **Regulatory Incident Report Drafts** (clearly marked as requiring human review).
   - Includes an explicitly labelled **`Simulate Suspicious Export (Demo)`** trigger for safe live demonstrations.

4. **Tamper-Evident Audit Trail**
   - Logs consent grants/withdrawals, blocked marketing actions, erasure requests/completions, profile views, exports, detected breaches, rule updates, and sign-ins.
   - Uses **SHA-256 hash chaining** (`prev_hash` → `record_hash`) with a one-click integrity verifier.

5. **Role-Based Authentication**
   - Salted PBKDF2-HMAC-SHA256 password hashing and hashed session tokens (`verdant_sessions`).
   - Protects administrative endpoints, exports, and personal user lookups from unauthenticated access (`401`/`403`).

---

## Folder Structure

```text
c:\Users\manus\p2\
├── backups/
│   └── seed_app_original/          # Untouched backup of original ps6_seed_app.zip
├── seed_app/
│   ├── app.py                      # Existing seed server hooked into VERDANT
│   ├── seed.py                     # Original synthetic data generator (untouched)
│   ├── shop.db                     # Original SQLite DB + VERDANT governance tables
│   ├── logs/
│   │   ├── app.log
│   │   └── access.log
│   ├── data/
│   │   ├── analytics/*.json
│   │   ├── exports/*.json
│   │   ├── cache/*.json
│   │   └── backups/*.json
│   ├── verdant/
│   │   ├── db.py                   # SQLite helpers, transactions, schema migrations
│   │   ├── auth.py                 # PBKDF2 hashing, sessions, RBAC
│   │   ├── normalizer.py           # Multi-format phone/email/name/address matching
│   │   ├── audit_service.py        # SHA-256 hash chain & verification
│   │   ├── consent_service.py      # Granular 5-purpose consent engine
│   │   ├── consent_middleware.py   # Backend guard for /api/marketing/send/<id>
│   │   ├── data_discovery_service.py # 10-layer personal data scanner
│   │   ├── erasure_service.py      # Preview, execute, verify, certificate & retention
│   │   ├── breach_detection_service.py # Rule engine, scanner, incidents & report drafts
│   │   ├── notification_service.py # Plain-language user alerts
│   │   ├── reporting_service.py    # Filterable reports & CSV/JSON exports
│   │   └── router.py               # REST API routes, RBAC checks & static serving
│   ├── static/
│   │   ├── index.html              # Responsive SPA shell
│   │   ├── styles.css              # Beige & grass-green design system
│   │   ├── app.js                  # All 8 functional pages & interactive workflows
│   │   └── logo.svg                # Leaf-shield logo mark
│   └── tests/
│       └── test_verdant.py         # Automated Scenario A–D verification suite
└── README.md
```

---

## How to Run

### Requirements
- Python 3.10+ (tested on Python 3.14.3)
- Standard library only — no `pip install` needed.

### Start the Server

```powershell
cd c:\Users\manus\p2\seed_app
python app.py
```

*(If `python` is mapped to the Windows Store alias on your machine, use `py app.py` or `C:\Users\manus\AppData\Local\Programs\Python\Python314\python.exe app.py`.)*

Open **http://localhost:8000** in your browser.

### Synthetic Demo Accounts (Local Evaluation)

| Role | Email | Password | Capabilities |
| :--- | :--- | :--- | :--- |
| Privacy Officer | `officer@verdant.local` | `VerdantOfficer!2026` | Full governance, consents, erasure, breaches, audit verification, reports |
| System Admin | `admin@verdant.local` | `VerdantAdmin!2026` | Full access including account overview & settings |
| Demo User (`user_402`) | `ananya.kulkarni402@example.com` | `User402!2026` | Self-service view of own profile, consents, erasure request & notifications |
| Support Staff | `staff_1@verdant.local` | `StaffSupport!2026` | Read-only customer lookup (logged to `access.log`) |

---

## Database Tables Added to `shop.db`

Existing tables (`users`, `orders`, `tickets`, `marketing_list`) are preserved with their original schema and records. VERDANT adds:

- `verdant_accounts`, `verdant_sessions`
- `consent_purposes`, `consent_records`, `consent_history`
- `erasure_requests`, `erasure_actions`
- `retention_policies`, `retention_actions`
- `detection_rules`, `privacy_incidents`, `incident_affected_users`
- `user_notifications`
- `audit_logs`
- `app_settings`

---

## Key API Endpoints

### Preserved & Protected Seed Endpoints
- `GET /api/users/<id>` *(Auth + RBAC required; logs access)*
- `GET /api/orders/<id>` *(Auth + RBAC required)*
- `GET /api/admin/export?table=users|orders|tickets` *(Privacy Officer / Admin only; blocked attempts logged & scanned)*
- `POST /api/marketing/send/<id>` *(Enforces active `marketing_sms` consent in backend; returns HTTP `403` when withdrawn or ungranted)*

### VERDANT Governance Endpoints
- **Auth:** `POST /api/verdant/auth/login`, `POST /api/verdant/auth/logout`, `GET /api/verdant/auth/me`
- **Dashboard & Users:** `GET /api/verdant/dashboard`, `GET /api/verdant/users`, `GET /api/verdant/users/<id>`
- **Consent:** `GET /api/verdant/consents/purposes`, `GET /api/verdant/consents/<user_id>`, `POST /api/verdant/consents/<user_id>/grant`, `POST /api/verdant/consents/<user_id>/withdraw`, `GET /api/verdant/consents/history`
- **Erasure & Retention:** `GET /api/verdant/erasure/discover/<user_id>`, `POST /api/verdant/erasure/preview`, `POST /api/verdant/erasure/execute`, `GET /api/verdant/erasure/requests`, `GET /api/verdant/erasure/certificate/<ref>?format=download`, `GET /api/verdant/retention`, `POST /api/verdant/retention/simulate-notice`, `POST /api/verdant/retention/execute`
- **Breaches:** `GET /api/verdant/breaches`, `GET /api/verdant/breaches/<incident_ref>`, `POST /api/verdant/breaches/scan`, `POST /api/verdant/breaches/simulate-export`, `POST /api/verdant/breaches/<incident_ref>/status`, `GET/PUT /api/verdant/breaches/rules[/<rule_key>]`
- **Audit & Notifications:** `GET /api/verdant/audit`, `GET /api/verdant/audit/verify`, `GET /api/verdant/notifications`, `POST /api/verdant/notifications/<ref>/read`
- **Reports & Settings:** `GET /api/verdant/reports/<type>?date_from=&date_to=&status=&format=json|csv|download`, `GET/PUT /api/verdant/settings`

---

## Automated Testing

Run the isolated Scenario A–D verification suite (executes destructive erasure and audit tamper tests on a temporary copy so your live demo `user_402` stays intact):

```powershell
cd c:\Users\manus\p2\seed_app
python tests\test_verdant.py
```

Verified scenarios:
- **Scenario A (Consent):** Blocked before opt-in → granted → SMS allowed (`200`) → withdrawn → SMS blocked (`403` `"Marketing SMS was not sent because the user has withdrawn consent."`).
- **Scenario B (Erasure):** Discovers `user_402` across 10 layers and 4 phone formats → executes anonymisation/redaction → preserves 5 orders & 2 tickets with zero foreign-key errors → scrubs `app.log`, cache, export, and backup JSONs → verifies 0 remaining modifiable PII → issues certificate.
- **Scenario C (Breach Detection):** Scans all 300 lines of supplied `logs/access.log` → detects real suspicious patterns → simulates labelled bulk export affecting all 500 users → generates plain-language notification & regulatory draft.
- **Scenario D (Audit Chain):** Verifies full SHA-256 hash chain → tampers a single DB row → confirms verifier detects the broken link immediately.

---

## Known Limitations

- Copies already shared with external third parties (delivery partners, SMS gateways, regulators) cannot be erased automatically.
- Files previously downloaded outside the application cannot be recalled.
- `logs/access.log` retains pseudonymous user IDs (`user_402`) without direct contact details so security audit trails and breach investigations remain intact.
- Hash chaining makes audit tampering detectable, but does not independently guarantee immutability against a privileged user who rewrites the entire chain.
- Rule-based breach detection flags configured suspicious patterns and cannot guarantee detection of every possible breach.
- The untouched pre-integration archive lives outside the active application folder at `backups/seed_app_original/` for recovery testing.
- All outputs (certificates, drafts, CSV/JSON reports) are **operational guidance only**, not legal compliance certification.

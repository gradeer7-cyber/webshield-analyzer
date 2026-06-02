# WebShield Analyzer - Project Explanation (English)

## 1) Project Idea
**WebShield Analyzer** is a web security analysis platform for students.

The goal is to make security scan output easier to understand.
Instead of showing only raw technical data, the system shows:
- clear severity counts (High, Medium, Low, Info)
- visual charts
- readable scan history
- issue-type details

The project integrates **OWASP ZAP API** so scans are real, not just static output.
The project separates roles:
- **Regular user**: runs scans and views own results
- **Admin**: monitors system-wide analytics, governance, and operations

---

## 2) Initial Setup (Windows)
Use these commands on Windows PowerShell:

```powershell
# 1) Go to project folder
cd "C:\path\to\webshield_analyzer"

# 2) Create virtual environment
python -m venv .venv

# 3) Activate virtual environment
.\.venv\Scripts\activate

# 4) Install requirements
pip install -r requirements.txt

# 5) Create environment file from template
copy .env.example .env

# 6) Run migrations
python manage.py migrate

# 7) Create bootstrap admin (one-time)
python manage.py bootstrap_admin

# 8) Run server
python manage.py runserver
```

Open in browser:
- `http://127.0.0.1:8000/`

---

## 3) How to Run After Initial Setup (Windows)
Each time the project is started:

```powershell
cd "C:\path\to\webshield_analyzer"
.\.venv\Scripts\activate
python manage.py runserver
```

If `.env` is changed, restart the server.

---

## 4) Implemented Features

## A) User Features
- Register, login, logout.
- Start new scan (`/scan/new/`) using OWASP ZAP API.
- Show scan result on same page after completion.
- User dashboard with:
  - KPI cards
  - weekly scan trend
  - severity distribution chart
  - top targets chart
  - recent scans (last 5)
- All scans page with full scan history.
- Expandable issue details per scan.
- Editable profile page.

## B) Admin Features
- Admin Analytics (`/admin-analytics/`): full system KPIs + charts.
- User Management (`/admin-users/`): activate/deactivate accounts.
- Governance (`/admin-governance/`):
  - monitor risky scans
  - block specific target domains
- System Ops (`/admin-system/`):
  - check ZAP API status
  - show integration/system metrics

---

## 5) Tech Stack

Backend:
- **Python**
- **Django** (web framework)
- **SQLite** (database)
- **Requests** (HTTP calls to ZAP API)

Frontend:
- **Django Templates**
- **Tailwind CSS** (CDN)
- **Alpine.js** (small interactions)
- **Chart.js** (charts)

Configuration:
- **python-dotenv** for loading `.env`

---

## 6) Folder Structure
```text
webshield_analyzer/
├── core/
│   ├── models.py
│   ├── views.py
│   ├── forms.py
│   ├── urls.py
│   ├── zap_client.py
│   ├── signals.py
│   ├── context_processors.py
│   └── management/commands/
│       ├── bootstrap_admin.py
│       └── seed_demo.py
├── templates/core/
├── static/
├── webshield/
│   ├── settings.py
│   └── urls.py
├── .env
├── .env.example
├── db.sqlite3
├── manage.py
└── requirements.txt
```

---

## 7) Database Explanation (Tables + Columns)
The project uses SQLite (`db.sqlite3`).

## 7.1 `auth_user` (Django built-in)
Purpose: user accounts.
Important columns:
- `id`
- `username`
- `email`
- `password` (hashed)
- `is_active`
- `is_staff`
- `is_superuser`
- `date_joined`
- `last_login`

## 7.2 `core_userprofile`
Purpose: extra user profile data.
Columns:
- `id`
- `user_id` (OneToOne -> `auth_user.id`)
- `bio`
- `organization`
- `created_at`

## 7.3 `core_scanrecord`
Purpose: scan summary by severity.
Columns:
- `id`
- `user_id` (FK -> `auth_user.id`)
- `target_url`
- `severity` (`HIGH`, `MEDIUM`, `LOW`, `INFO`)
- `issues_count`
- `scanned_at`

Note: one scan run can create multiple rows (one row per severity).

## 7.4 `core_scanissue`
Purpose: issue-type details for a scan run.
Columns:
- `id`
- `user_id` (FK -> `auth_user.id`)
- `target_url`
- `severity`
- `issue_name`
- `issue_count`
- `scanned_at`

This powers "View details" in scan history.

## 7.5 `core_blockedtarget`
Purpose: admin governance rules (blocked domains).
Columns:
- `id`
- `domain` (unique)
- `reason`
- `is_active`
- `created_by_id` (FK -> `auth_user.id`, nullable)
- `created_at`

When active, users cannot scan that domain.

---

## 8) Important Files and Code (Detailed)

## 8.1 `webshield/settings.py`
What it does:
- loads `.env`
- configures Django, DB, auth redirects
- stores ZAP configuration (`ZAP_BASE_URL`, `ZAP_API_KEY`, `ZAP_VERIFY_SSL`)
- stores default values used by `bootstrap_admin` command

Why important:
- all environment-specific behavior starts here.

## 8.2 `core/zap_client.py`
What it does:
- wraps OWASP ZAP endpoints
- start scan
- poll scan status
- fetch alerts
- summarize severities
- summarize issue types
- provide clear error messages

Why important:
- this is the integration layer between Django app and ZAP.

## 8.3 `core/views.py`
What it does:
- handles all page requests and business logic
- separates user pages and admin pages
- builds dashboard chart data
- saves scan results to DB
- blocks scan if target domain is blocked

Why important:
- this is the main logic engine for the system.

## 8.4 `core/models.py`
What it does:
- defines app tables (`UserProfile`, `ScanRecord`, `ScanIssue`, `BlockedTarget`)

Why important:
- controls data structure and relationships.

## 8.5 `core/forms.py`
What it does:
- validates register form
- validates scan URL input
- handles profile update form

Why important:
- prevents invalid input and improves data quality.

## 8.6 `core/management/commands/bootstrap_admin.py`
What it does:
- creates/updates admin account from `.env` values
- optional password reset

Why important:
- safe and explicit admin creation (better than hardcoding in runtime flow).

## 8.7 `core/urls.py` and `webshield/urls.py`
What they do:
- map URL paths to views
- connect app routes into project routes

Why important:
- route design controls user/admin navigation.

## 8.8 Templates (`templates/core/*.html`)
Examples:
- `dashboard.html`: user analytics view
- `scan_new.html`: start scan + result panel + loading skeleton
- `scans_history.html`: all user scan runs with detail expansion
- `admin_overview.html`: system-wide admin analytics
- `admin_users.html`: user management actions
- `admin_governance.html`: risk monitoring + domain block rules
- `admin_system.html`: health/ops status

Why important:
- these files define what users and admin see.

---

## 9) Detailed User Flows

## 9.1 Regular User Flow
1. User registers or logs in.
2. User lands on user area (dashboard/scan pages).
3. User opens **Start Scan** page.
4. User submits URL.
5. Backend checks if domain is blocked by admin.
6. If allowed, backend starts ZAP scan.
7. Backend polls until scan reaches 100%.
8. Backend fetches alerts from ZAP.
9. Backend summarizes and stores results:
   - `ScanRecord` (severity totals)
   - `ScanIssue` (issue-type details)
10. User sees full result immediately on same page.
11. Dashboard and All Scans pages read the same DB data and update charts/tables.

## 9.2 Admin Flow
1. Admin logs in.
2. Admin is redirected to **Admin Analytics**.
3. Admin checks overall platform KPIs and trends.
4. Admin opens **User Management** to activate/deactivate users if needed.
5. Admin opens **Governance** to:
   - review risky scans
   - block problematic domains
6. Admin opens **System Ops** to verify ZAP API connectivity and operational metrics.

## 9.3 Governance Enforcement Flow
1. Admin adds blocked domain (for example `example.com`).
2. User tries to scan URL under that domain.
3. Backend normalizes domain and checks `BlockedTarget` table.
4. If active block exists, scan is denied and message is shown.
5. No ZAP request is sent.

---

## 10) Suggested Presentation Order
Use this order:
1. Problem: security outputs are hard for students.
2. Solution: the app makes scan results visual and understandable.
3. Show user flow live: login -> scan -> result -> dashboard.
4. Show admin flow live: analytics -> governance -> block domain.
5. Explain role separation and database design.
6. Explain how ZAP API is integrated in backend (`zap_client.py`).

This order makes the project easy to understand for teachers and exam committee.

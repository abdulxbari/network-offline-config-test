# ABH2 Offline Network Test Tool: backend

Python 3.12 · FastAPI · PostgreSQL 16 · SQLAlchemy 2 · Alembic. Runs fully offline.

## System requirement

PDF reports use WeasyPrint, which needs the Pango text library:
- macOS: `brew install pango` (the app finds Homebrew's libraries itself)
- Debian/Ubuntu (and the Docker image in phase 7): `apt-get install libpango-1.0-0 libpangoft2-1.0-0`

Word, HTML, CSV and JSON reports need nothing extra.

## First run (development)

```bash
# from the project root
docker compose --env-file backend/.env up -d db     # Postgres on 127.0.0.1:55521
cd backend
uv sync
uv run abh2 seed-dev        # applies migrations, creates the dev admin and 4 demo assessments
uv run uvicorn app.main:app --host 127.0.0.1 --port 8021 --reload
```

`backend/.env` holds local secrets (database password, dev admin login) and is not committed.
Copy `.env.example` to `.env` on a new machine. The front end's dev server proxies `/api` to port 8021.
API docs: http://127.0.0.1:8021/api/docs

## Commands

| Command | What it does |
|---|---|
| `uv run abh2 migrate` | Apply database migrations |
| `uv run abh2 create-user --email … --name … --role admin\|auditor\|viewer` | Create a user (prompts for the password) |
| `uv run abh2 seed-dev` | Dev only: admin from `.env`, demo assessments, and the test configs loaded into them |
| `uv run pytest` | Tests (uses a separate `abh2_test` database, recreated each run) |
| `uv run ruff check app tests` | Lint |
| `uv run alembic revision --autogenerate -m "…"` | New migration after changing `app/models.py` |

## Layout

| Path | Contents |
|---|---|
| `app/models.py` | Full schema: users, sessions, audit log, assessments, config files, devices, checks, compliance, findings, exposure, reports, jobs |
| `app/security.py` | argon2 passwords, server-side sessions (hashed tokens), roles, lockout, audit log |
| `app/routers/` | `auth`, `users`, `assessments`, `configs` (import, files, devices, source), `findings` (findings, status history, re-analysis, scoring) |
| `app/checks/catalog.py` | **Check catalogue**: 23 checks with severity, CVSS, fix commands per platform and compliance mappings; frameworks and controls. Copied into the database at start-up |
| `app/checks/rules.py` | One rule function per check, reading parsed facts; shadowed/redundant rules use address and port containment |
| `app/checks/engine.py` | Runs rules on import and on re-analysis; keeps finding status across runs |
| `app/analysis/compliance.py` | Control results per framework (strict pass/fail/N/A) and the device-control score |
| `app/analysis/exposure.py` | Zones from interfaces and routes; zone-to-zone access from inbound ACLs (first match); NAT-aware |
| `app/advisories/` | **Known-vulnerability matching**: `data.json` (verified vendor advisories with sources), per-vendor version parsing, fix branches, vulnerable-feature detection |
| `app/cvss.py` | CVSS v3.1 base and environmental scores from vectors (FIRST formula) |
| `app/redact.py` | Masks passwords, hashes, keys and SNMP communities in config text (evidence, source view, reports) |
| `app/crypto.py` | AES-256-GCM encryption of stored configs (`ABH2_DATA_KEY`) |
| `app/mfa.py`, `app/directory.py` | Two-factor sign-in (TOTP, recovery codes); LDAP / Active Directory sign-in |
| `app/retention.py` | Scheduled removal of old reports, run logs and archived assessments |
| `app/worker.py` | `abh2 worker`: runs queued jobs (SKIP LOCKED claims, concurrency limit) |
| `app/parsing/contexts.py` | Splits multi-VDOM FortiGate and multi-vsys PAN-OS exports into one device each |
| `scripts/perf_run.py` | Performance check with N synthetic devices |
| `app/runs.py` | **Assessment runs**: one tracked job per run (prepare → device checks → exposure → compliance → reports). Every step writes a `job_events` row, which the wizard shows as the live log. Runs in a background thread with a 10 s heartbeat; a run with no heartbeat for 60 s is reported as interrupted |
| `app/routers/runs.py` | Start a run, list runs, follow a run (`GET /api/jobs/{id}?after=seq`), framework catalogue |
| `app/reports/` | Report builder (`data.py`) and templates: `technical`, `executive`, `compliance`, `remediation` (Jinja, sharing `base.html` and `macros.html`), Word/CSV/JSON renderers (`render.py`). Every template has a cover, document control (version history, distribution, approvals), contents with page numbers, and is built only from assessment data |
| `app/routers/reports.py` | Generate, preview (HTML, not stored), list, download (or view inline) and delete reports; files kept in `var/reports/` |
| `app/analysis/summary.py` | Exposure across devices, internet-reachable services, dashboard with previous-assessment comparison |
| `app/parsing/` | Vendor detection; parsers for Cisco IOS / IOS XE / NX-OS (`ios.py`), ASA (`asa.py`), FortiOS (`fortios.py`), Junos set and hierarchical (`junos.py`), PAN-OS XML (`panos.py`); facts model; screen view |
| `tests/fixtures/` | Test configs: IOS XE router, IOS switch, ASA, Catalyst 9800, NX-OS, FortiGate, SRX (set), MX (hierarchical, clean), PAN-OS, junk |
| `app/schemas.py` | Request/response models; camelCase JSON matching `frontend/src/api/types.ts` |
| `alembic/versions/` | Migrations |

## Compliance figures

- **Per control (audit view):** a control fails if any in-scope device has an open or risk-accepted finding for a mapped check; N/A if it needs documents or nothing is in scope.
- **Score:** share of (device, control) pairs that pass. Used on the Dashboard and in the assessment list, because one failing device in fifty would otherwise read as 0%.

## Platform notes

- **Zone firewalls** (FortiGate, SRX, PAN-OS): rules apply to zone pairs and anything not permitted is denied. An any/any rule is a finding only when it opens a path into a more-trusted zone, so normal LAN-to-internet rules are not flagged.
- **Virtual firewalls:** FortiGate VDOMs and PAN-OS virtual systems are split into one device each (`hostname/vdom`). Junos `apply-groups` are expanded (wildcard groups are reported, not applied).
- **Not yet:** Panorama templates; Junos global policies; FortiOS local-in policies.

## Exposure model limits

Inbound and outbound ACLs (first match; an outbound ACL on the destination interface must also permit), static routes and connected networks, static NAT on IOS. Not yet: NAT exemptions, inspection policies, VPN filters, routing between devices. These are listed on the Exposure screen.

## Adding a check

1. Add a `CheckDef` to `app/checks/catalog.py` (fix commands for every platform, compliance mappings).
2. Add a `@rule` function to `app/checks/rules.py` returning `Hit`s with the config lines as evidence.
3. Add the expected result to `EXPECTED` in `tests/test_checks.py`, then run `uv run pytest`.
4. Restart the API; existing assessments pick it up with **Re-run checks**.

## Security model

- **Sessions:** httpOnly, SameSite=Lax cookie; only a SHA-256 hash of the token is stored; 12-hour expiry.
- **CSRF:** every POST/PUT/PATCH/DELETE must send `X-Requested-With: abh2`.
- **Lockout:** 5 failed sign-ins lock the account for 15 minutes. Unknown emails get the same message and timing.
- **Roles:**
  - viewer: read only
  - auditor: create and edit assessments, imports and finding status
  - admin: everything, including users and deletion. The last active admin can't be removed.
- **Audit log:** sign-ins, failed sign-ins, user changes and assessment changes are recorded in `audit_log`.
- **PAN-OS XML:** parsed with entity expansion, DTD loading and network access disabled (no XXE or entity-expansion attacks).
- **Configs:** stored as uploaded (they hold secrets, so the database must be protected); parsed facts never keep passwords, keys or community strings; viewing a raw config is audit-logged; 20 MB per file.
- **Findings:** accepting a risk or marking a false positive needs a reason; every status change is kept with who and when. Severity overrides are admin-only.
- **Reports:** generated on the server with no network access (fonts and logo embedded); stored outside the web root and served only through an authenticated download; generation, download and deletion are audit-logged; CSV cells starting with `= + - @` are neutralised against spreadsheet formula injection.
- **Production (`ABH2_ENV=production`, set in the image):** API docs off, HSTS, secure cookies, HTTPS only; Content Security Policy allows nothing from other origins.
- **Sessions:** end after 60 minutes idle or 12 hours; changing a password signs out other browsers; deactivating a user or changing their role signs them out.
- **Throttling:** 5 failed sign-ins lock an account for 15 minutes; 20 failures from one address in 10 minutes block that address (per API process).
- **Passwords:** 12+ characters, not a common password, not containing the email name.
- **Container:** non-root user, read-only file system, no Linux capabilities, database on an internal network with no published port.
- **Dependencies:** `uvx pip-audit` and `npm audit` reported no known vulnerabilities at release (2026-12-19).

## Build phases

1. ✅ Foundations: schema, sign-in, users, assessments (live in the UI)
2. ✅ Import and parse: Cisco IOS / IOS XE / ASA, NX-OS partial (Import and Devices screens live)
3. ✅ Check engine, findings with status workflow and history, severity overrides (Findings, Device and Settings live)
4. ✅ Exposure and compliance analysis (Dashboard, Exposure and Compliance live; no mock data left except report export)
5. ✅ Reports: executive and technical, as PDF, Word, HTML, CSV (findings) and JSON; history and download
6. ✅ FortiOS, Junos (SRX and routers, set or hierarchical) and PAN-OS; checks and exposure are zone-aware
7. ✅ Offline install bundle (Docker, HTTPS), install / upgrade / backup / restore scripts, user management and audit log screens, hardening
8. ✅ Guided assessment wizard with tracked runs and a live activity log; four audit-grade report templates with document control and live preview
9. ✅ 1.1: run history and comparison, zip upload, bulk triage, search; six report templates with review/approval, branding, diagrams and trends; CVE matching, CVSS vectors, six new checks, VDOM/vsys/apply-groups, outbound ACLs; secret masking, encryption at rest, retention, two-factor and directory sign-in, API tokens; job worker

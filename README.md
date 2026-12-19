# ABH2 Offline Network Test Tool

An offline security auditor for network device configurations. Auditors upload (or collect) the **exported configuration files** of routers, switches, firewalls and wireless controllers; the tool checks them, models what traffic they allow, maps the results to compliance frameworks and produces audit-grade reports. It never logs in to devices, scans, or sends traffic, and it runs without internet access.

Version **1.1.0** (see [CHANGELOG.md](CHANGELOG.md), including the unreleased work on top of it).

## What it does

- **Platforms parsed:** Cisco IOS, IOS XE, NX-OS and ASA; Fortinet FortiOS (including VDOMs); Juniper Junos (including apply-groups); Palo Alto PAN-OS (including vsys).
- **Checks:** 30 built-in configuration checks with CVSS v3.1 vectors, plus 15 known-vulnerability checks from bundled, verified CISA KEV advisories (version and feature matching). Organisations add their own checks in the check builder and their own **hardening baselines** from a golden configuration.
- **Network model:** a network map of devices linked by shared subnets, allowed flows between networks, hop-by-hop **path trace** that names the rule allowing or blocking traffic, routing and BGP neighbour review, and zone-to-zone exposure.
- **Prioritisation and remediation:** findings ranked by severity, known exploitation, exposure and device criticality, with attack paths; owners, due-date rules, progress, and **proof of fix** when a re-run no longer finds an issue.
- **Change validation:** compare a proposed configuration with the current one before deployment (new/resolved findings, traffic opened/closed, masked diff) with a pass/fail result for CI pipelines.
- **Compliance:** CIS, PCI DSS 4.0.1, NIST SP 800-53 and ISO/IEC 27001:2022, plus custom frameworks built in the app or imported from CSV.
- **Reports:** technical audit, executive summary, compliance assessment, remediation plan, device hardening and changes reports in PDF, Word, HTML, CSV and JSON, with branding and a review/approval workflow.
- **Automation and integrations:** config collectors (a server folder or a backup tool's Git copy), scheduled runs, config-change tracking, alerts (email relay, Microsoft Teams, Slack, webhook), Jira and ServiceNow tickets with status sync, and SIEM forwarding over syslog (CEF or JSON).
- **Security:** argon2 password hashing, sessions with CSRF protection, two-factor sign-in (TOTP), LDAP / Active Directory sign-in, API tokens, role-based access (admin, auditor, viewer), audit log, configurations encrypted at rest (AES-256-GCM), secrets masked in findings and reports, data retention.

Some administration screens (clients/MSP mode, single sign-on, content update packs, licensing), the assistant and the platforms page are previews with sample data; they are marked as such in the app.

## Architecture

| Part | Technology |
|---|---|
| Web app | React 19, TypeScript, Vite, Tailwind CSS v4, React Router, lucide-react; self-hosted fonts (no CDNs) |
| API | Python 3.12, FastAPI, Pydantic v2, SQLAlchemy 2, Alembic migrations |
| Database | PostgreSQL 16 |
| Reports | Jinja2 templates, WeasyPrint (PDF), python-docx (Word) |
| Background work | A worker process (`abh2 worker`) claims queued jobs (assessment runs, report exports) with `SKIP LOCKED`; schedulers for retention, collectors, schedules, alerts, ticket sync and SIEM forwarding |
| Packaging | One Docker image (web app built into the API image); offline install bundle with Docker Compose |

In development, runs execute in threads inside the API process (`ABH2_RUN_MODE=thread`). In production the `worker` service runs them (`ABH2_RUN_MODE=worker`).

## Repository layout

| Path | Contents |
|---|---|
| `backend/app/parsing/` | Vendor detection and parsers into a vendor-neutral device model; VDOM/vsys splitting; BGP neighbour extraction |
| `backend/app/checks/` | Check catalogue, rules, check engine, custom checks |
| `backend/app/analysis/` | Exposure model, network topology and path trace, priorities, compliance, change validation, dashboard summary |
| `backend/app/advisories/` | Bundled known-vulnerability advisories and version matching |
| `backend/app/reports/` | Report data, templates, diagrams and renderers |
| `backend/app/routers/` | REST API (`/api/...`) |
| `backend/app/` (top level) | Settings, models, security, crypto, runs and worker, baselines, collectors, integrations, alerts, schedules, retention, CLI |
| `backend/alembic/` | Database migrations |
| `backend/tests/` | Pytest suite and sample configuration fixtures |
| `backend/scripts/perf_run.py` | Performance test with synthetic devices |
| `frontend/src/` | Web app: `api/` (types and API client), `pages/` (one file per screen), `pages/wizard/` (guided assessment), `components/`, `lib/` |
| `frontend/public/` | ABH2 logos, favicon and fonts |
| `deploy/` | Production Compose file, install / backup / restore scripts, container entrypoint, [install guide](deploy/README-INSTALL.md) |
| `scripts/build-bundle.sh` | Builds the offline install bundle |
| `docs/USER-GUIDE.md` | How to run an assessment, triage findings and issue reports |
| `compose.yaml` | Development database |
| `Dockerfile` | Production image |
| `PERFORMANCE.md` | Measured performance and sizing |

## Prerequisites (development)

- Python 3.12 and [uv](https://docs.astral.sh/uv/)
- Node.js and npm (for the web app)
- Docker (for the development PostgreSQL)
- For PDF reports outside Docker: the system libraries WeasyPrint needs (Pango)

## Local setup

```bash
cp backend/.env.example backend/.env       # then fill in the values (see below)
docker compose --env-file backend/.env up -d db
```

```bash
cd backend
uv sync
uv run abh2 migrate                        # apply migrations, sync the check catalogue
uv run abh2 seed-dev                       # development admin from .env, plus demo assessments
uv run uvicorn app.main:app --port 8021 --reload
```

```bash
cd frontend
npm install
npm run dev                                # http://localhost:5173 (API calls go to port 8021)
```

The API documentation is at `http://localhost:8021/api/docs` in development (it is off in production).

## Environment variables

Read from `backend/.env` (prefix `ABH2_`). Never commit `.env`; `backend/.env.example` lists the development set.

| Variable | Purpose | Default |
|---|---|---|
| `ABH2_DATABASE_URL` | PostgreSQL connection (required) | — |
| `ABH2_TEST_DATABASE_URL` | Database for the test suite (it is dropped and recreated) | — |
| `ABH2_DB_PASSWORD` | Password for the development database container | — |
| `ABH2_DATA_KEY` | AES-256 key for configurations and secrets at rest (base64 of 32 bytes: `openssl rand -base64 32`). Required in production; keep it safe, it is not in backups | empty (development stores as is) |
| `ABH2_ENV` | `production` turns off the API docs and expects HTTPS | `development` |
| `ABH2_COOKIE_SECURE` | Secure session cookies (set `false` for local http) | `true` |
| `ABH2_RUN_MODE` | `thread` (in-process) or `worker` (separate worker service) | `thread` |
| `ABH2_WORKER_CONCURRENCY` | Jobs each worker runs at once | `2` |
| `ABH2_DATA_DIR` | Where generated reports and local files are kept | `backend/var` |
| `ABH2_COLLECTOR_ROOT` | The only folder config collectors may read | `<data dir>/collect` |
| `ABH2_TIMEZONE` | Time zone for scheduled runs (IANA name) | `UTC` |
| `ABH2_SESSION_HOURS`, `ABH2_SESSION_IDLE_MINUTES` | Session lifetime | `12`, `60` |
| `ABH2_MAX_FAILED_LOGINS`, `ABH2_LOCKOUT_MINUTES` | Account lockout | `5`, `15` |
| `ABH2_DEV_ADMIN_EMAIL`, `ABH2_DEV_ADMIN_PASSWORD` | Development admin created by `abh2 seed-dev` | — |

The production Compose file also uses `ABH2_BIND`, `ABH2_PORT` (default `8443`) and `ABH2_COLLECT_DIR`; see the [install guide](deploy/README-INSTALL.md).

## Command-line tool

`uv run abh2 <command>` in development, `docker compose exec app abh2 <command>` in production:

| Command | What it does |
|---|---|
| `migrate` | Apply database migrations, sync the check catalogue, and encrypt any configurations stored before encryption was enabled |
| `create-user` | Create a user (password from `ABH2_NEW_PASSWORD` or a prompt) |
| `seed-dev` | Development only: migrate, then create the admin from `.env` and demo assessments |
| `encrypt-configs` | Encrypt configurations stored before encryption at rest was enabled |
| `worker` | Run queued jobs; production runs this as its own service |

## Tests and checks

```bash
cd backend && uv run pytest                # parsers, checks, analysis, runs, reports, security, integrations and APIs
cd backend && uv run ruff check app tests
cd frontend && npm test                    # Vitest
cd frontend && npm run lint && npm run build
```

The backend suite needs `ABH2_TEST_DATABASE_URL`; it drops and recreates that database, so never point it at real data, and run one test session at a time.

Performance: `cd backend && uv run python scripts/perf_run.py 60` (see [PERFORMANCE.md](PERFORMANCE.md)).

## Deployment (offline)

On a machine with internet access and Docker, build the bundle:

```bash
./scripts/build-bundle.sh                              # dist/abh2-offline-<version>.tar.gz, linux/amd64
ABH2_PLATFORM=linux/arm64 ./scripts/build-bundle.sh    # for ARM servers
```

Copy it to the air-gapped server, unpack it and run `./install.sh`. The stack has three services: `db` (PostgreSQL, internal network only), `app` (web app and API on HTTPS port 8443) and `worker`. Backups, restores, upgrades and the collector folder are covered in [deploy/README-INSTALL.md](deploy/README-INSTALL.md).

## Ownership

The ABH2 Offline Network Test Tool is a product of **ABH2 Technologies**, part of **ABH2 Group**. All rights reserved. The bundled Archivo and Azeret Mono fonts are under the SIL Open Font License (see `frontend/public/fonts`).

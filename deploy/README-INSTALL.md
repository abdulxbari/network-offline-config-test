# ABH2 Offline Network Test Tool: installation

This bundle runs without internet access. Everything it needs is inside it.

## Requirements

- A Linux server (x86_64) with **Docker Engine 24+** and the **compose plugin**
- 4 CPU cores, 8 GB RAM, 40 GB disk for teams assessing up to a few hundred devices (see `PERFORMANCE.md` in the source tree for measured timings); 2 cores and 4 GB are enough for small engagements
- Port **8443/tcp** reachable from the auditors' browsers

## Install

```bash
tar -xzf abh2-offline-<version>.tar.gz
cd abh2-offline-<version>
./install.sh
```

The script checks the bundle, loads the images, writes `.env` with a random database password and a random **data key**, starts the tool and asks for the first admin account. Then open `https://<host name>:8443`.

**Keep a copy of the data key.** Uploaded configurations are encrypted at rest with `ABH2_DATA_KEY` from `.env`. Store that line somewhere safe and *separate from your backups* (for example in your password manager). Backups don't contain it on purpose: a stolen backup alone doesn't reveal any configuration, but without the key you can't restore one either.

The stack has three services: `db` (PostgreSQL, internal network only), `app` (the web app and API) and `worker` (assessment runs and report exports, so heavy work never slows the app). For busy teams, run more workers: `docker compose up -d --scale worker=2`.

**Certificate:** without one, a self-signed certificate is created and browsers will warn once. To use your organisation's certificate, copy it to `certs/tls.crt` and the private key to `certs/tls.key`, then run `docker compose restart app`.

## Day to day

| Task | Command |
|---|---|
| Status | `docker compose ps` |
| Logs | `docker compose logs -f app` (web) · `docker compose logs -f worker` (runs and exports) |
| Stop / start | `docker compose stop` / `docker compose start` |
| Add a user from the shell | `docker compose exec app abh2 create-user --email … --name … --role admin\|auditor\|viewer` |
| Back up | `./backup.sh` (writes `backups/abh2-backup-<time>.tar.gz`) |
| Restore | `./restore.sh backups/<file>` (replaces all data; asks first) |

Users, password resets and the audit log are also managed in the app under **Users** and **Audit log** (admins only).

In **Settings**, admins also set:

- **Sign-in security:** require two-factor sign-in (authenticator app codes) for admins, and directory sign-in (LDAP / Active Directory over LDAPS or StartTLS; roles follow group membership).
- **Report branding:** your organisation's name and logo for report covers. Client logos are set per assessment on the Reports page.
- **Data retention:** how long to keep generated reports, run logs and archived assessments. Approved reports are never removed automatically.
- **Known-vulnerability advisories:** the release ships a verified set of vendor advisories; import a newer file offline when we publish one.

Every user can turn on two-factor sign-in and create **API tokens** (Settings) for scripts and CI pipelines: `Authorization: Bearer abh2_…`.

### Config collectors

Collectors (Automation → Collectors) import saved configuration files on a schedule. They read only the `collect` folder next to this file, which is mounted read-only into the app and worker. Point it at your backup tool's output, for example by setting `ABH2_COLLECT_DIR=/srv/oxidized/output` in `.env` and running `docker compose up -d`. Collectors never log in to devices or follow links outside that folder.

## Upgrade

Unpack the new bundle **into the same folder** (your `.env`, `certs/` and `backups/` are kept) and run `./install.sh` again. It offers a backup first, loads the new images and restarts. Database changes apply automatically.

**Upgrading from 1.0:** the installer adds a data key to `.env` and the app encrypts the configurations already stored the first time it starts. Copy the new `ABH2_DATA_KEY` line to a safe place straight after the upgrade. `restore.sh` refuses a backup made with a different key.

## Security notes

- The database is on an internal Docker network with no published port.
- The app container runs as a non-root user with a read-only file system and no extra Linux capabilities.
- Uploaded configurations contain secrets. They are encrypted at rest (AES-256-GCM, key in `.env`). Passwords, keys, hashes and SNMP communities are masked in findings, the source view and every report; admins can reveal a configuration in full, and each reveal is audited.
- Restrict who can sign in (two-factor and directory sign-in are in Settings), keep backups as safe as the server, and keep `.env` private.
- The worker container has no network access except to the database.
- Sessions end after 60 minutes idle or 12 hours. Five failed sign-ins lock an account for 15 minutes.
- Every sign-in, change, raw-config view and report download is in the audit log.

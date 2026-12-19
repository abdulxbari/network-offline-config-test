"""Admin commands: `uv run abh2 <command>`."""

import argparse
import getpass
import os
import sys
from datetime import UTC, datetime

from alembic.config import Config
from sqlalchemy import select

from alembic import command

from .config import BACKEND_DIR, get_settings
from .db import session_factory
from .models import Assessment, User
from .security import hash_password

# Same IDs as the front end's demo data, so screens still on mock data keep working (phases 2-5).
DEMO_ASSESSMENTS = [
    ("asm-acme-2026-06", "DC & branch network audit – Jun 2026", "Acme Bank", "complete", "2026-06-11", None),
    ("asm-acme-2026-12", "DC & branch network audit – Dec 2026", "Acme Bank", "in_progress", "2026-12-15", "asm-acme-2026-06"),
    ("asm-globex-pci", "PCI DSS scope firewall review", "Globex Retail", "complete", "2026-10-02", None),
    ("asm-initech-campus", "Campus network baseline", "Initech", "draft", "2026-12-17", None),
]


def migrate(url: str | None = None) -> None:
    cfg = Config(str(BACKEND_DIR / "alembic.ini"))
    if url:
        cfg.set_main_option("sqlalchemy.url", url)
    command.upgrade(cfg, "head")
    from .checks.engine import sync_catalog

    if url is None:
        with session_factory()() as db:
            sync_catalog(db)
        encrypt_configs()


def encrypt_configs() -> int:
    """Encrypt any configuration still stored as plain text (from before encryption at rest). Safe to run repeatedly."""
    from sqlalchemy import select

    from .config import get_settings
    from .crypto import is_sealed, seal
    from .models import ConfigFile

    if not get_settings().data_key:
        print("ABH2_DATA_KEY is not set: configurations are stored unencrypted (development only).")
        return 0
    done = 0
    with session_factory()() as db:
        for cf in db.scalars(select(ConfigFile).execution_options(yield_per=50)):
            if not is_sealed(cf.content):
                cf.content = seal(cf.content)
                done += 1
        db.commit()
    if done:
        print(f"Encrypted {done} stored configuration file(s).")
    return done


def create_user(email: str, name: str, role: str, password: str) -> bool:
    with session_factory()() as db:
        if db.scalar(select(User).where(User.email == email.lower())):
            return False
        db.add(User(email=email.lower(), name=name, role=role, password_hash=hash_password(password, email)))
        db.commit()
        return True


def seed_dev() -> None:
    s = get_settings()
    if not (s.dev_admin_email and s.dev_admin_password):
        sys.exit("Set ABH2_DEV_ADMIN_EMAIL and ABH2_DEV_ADMIN_PASSWORD in backend/.env first.")
    created = create_user(s.dev_admin_email, "ABH2 Admin", "admin", s.dev_admin_password)
    print("Admin account:", "created" if created else "already exists", f"({s.dev_admin_email}; password in backend/.env)")
    with session_factory()() as db:
        added = 0
        for aid, name, client, status, created_at, prev in DEMO_ASSESSMENTS:
            if not db.get(Assessment, aid):
                db.add(Assessment(id=aid, name=name, client=client, status=status, previous_assessment_id=prev,
                                  created_at=datetime.fromisoformat(created_at).replace(tzinfo=UTC)))
                db.flush()
                added += 1
        db.commit()
    print(f"Demo assessments added: {added}")
    seed_sample_configs()


# Sample configs (the test fixtures) loaded into the demo assessments, so every screen has data.
SAMPLES = {
    "asm-acme-2026-06": ["ios-xe-router.cfg", "ios-switch.cfg", "asa-firewall.cfg"],
    "asm-acme-2026-12": ["ios-xe-router.cfg", "ios-switch.cfg", "asa-firewall.cfg", "c9800-wlc.cfg", "nxos-switch.cfg", "fortigate.conf",
                         "junos-srx.set", "junos-mx.conf", "panos.xml", "notes.txt"],
    "asm-globex-pci": ["asa-firewall.cfg", "panos.xml"],
}


def seed_sample_configs() -> None:
    from .models import ConfigFile
    from .routers.configs import store_config_all

    fixtures = BACKEND_DIR / "tests" / "fixtures"
    with session_factory()() as db:
        for aid, files in SAMPLES.items():
            a = db.get(Assessment, aid)
            if a is None or db.scalar(select(ConfigFile.id).where(ConfigFile.assessment_id == aid).limit(1)):
                continue
            for name in files:
                store_config_all(db, a, name, (fixtures / name).read_bytes(), None)
            db.commit()
            print(f"Sample configs loaded into {aid}: {len(files)}")


def main() -> None:
    p = argparse.ArgumentParser(prog="abh2")
    sub = p.add_subparsers(dest="cmd", required=True)
    sub.add_parser("migrate", help="Apply database migrations")
    cu = sub.add_parser("create-user", help="Create a user (password from ABH2_NEW_PASSWORD or a prompt)")
    cu.add_argument("--email", required=True)
    cu.add_argument("--name", required=True)
    cu.add_argument("--role", choices=["admin", "auditor", "viewer"], default="auditor")
    sub.add_parser("seed-dev", help="Development only: admin from backend/.env plus demo assessments")
    sub.add_parser("encrypt-configs", help="Encrypt configurations stored before encryption at rest was enabled")
    sub.add_parser("worker", help="Run queued jobs (assessment runs, report exports); production runs this as its own service")
    a = p.parse_args()

    if a.cmd == "migrate":
        migrate()
    elif a.cmd == "create-user":
        pw = os.environ.get("ABH2_NEW_PASSWORD") or getpass.getpass("Password (12+ characters): ")
        if not os.environ.get("ABH2_NEW_PASSWORD") and getpass.getpass("Repeat the password: ") != pw:
            sys.exit("The passwords don't match. Nothing was created.")
        try:
            print("Created." if create_user(a.email, a.name, a.role, pw) else "A user with that email already exists.")
        except ValueError as e:
            sys.exit(f"{e} Nothing was created.")
    elif a.cmd == "worker":
        from .worker import main as worker_main

        worker_main()
    elif a.cmd == "encrypt-configs":
        encrypt_configs()
    elif a.cmd == "seed-dev":
        migrate()
        seed_dev()


if __name__ == "__main__":
    main()

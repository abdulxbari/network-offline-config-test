import pytest
from fastapi.testclient import TestClient
from sqlalchemy import create_engine, text
from sqlalchemy.engine import make_url

from app import db as appdb
from app.cli import create_user, migrate
from app.config import get_settings

PASSWORD = "correct-horse-battery-1"
CSRF = {"X-Requested-With": "abh2"}


@pytest.fixture(scope="session", autouse=True)
def database(tmp_path_factory):
    settings = get_settings()
    url = settings.test_database_url
    if not url:
        pytest.skip("ABH2_TEST_DATABASE_URL is not set")
    u = make_url(url)
    admin = create_engine(u.set(database="postgres"), isolation_level="AUTOCOMMIT")
    with admin.connect() as c:
        c.execute(text(f'DROP DATABASE IF EXISTS "{u.database}" WITH (FORCE)'))
        c.execute(text(f'CREATE DATABASE "{u.database}"'))
    admin.dispose()
    migrate(url)
    appdb.configure(url)
    settings.cookie_secure = False
    settings.data_dir = tmp_path_factory.mktemp("abh2-data")
    yield url


@pytest.fixture(autouse=True)
def clean(database):
    yield
    with appdb.engine().begin() as c:
        tables = c.execute(text("select tablename from pg_tables where schemaname='public' and tablename <> 'alembic_version'")).scalars().all()
        c.execute(text("TRUNCATE " + ", ".join(f'"{t}"' for t in tables) + " RESTART IDENTITY CASCADE"))


@pytest.fixture
def client():
    from app.main import create_app

    with TestClient(create_app()) as c:
        yield c


def make_user(role: str, email: str | None = None) -> str:
    email = email or f"{role}@abh2.test"
    create_user(email, role.title(), role, PASSWORD)
    return email


def login(client: TestClient, role: str) -> TestClient:
    email = make_user(role)
    r = client.post("/api/auth/login", json={"email": email, "password": PASSWORD}, headers=CSRF)
    assert r.status_code == 200, r.text
    return client

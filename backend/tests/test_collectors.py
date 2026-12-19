"""Config collectors: import saved configs from the collector folder only, safely; NetBox labels."""

from datetime import UTC, datetime, timedelta
from types import SimpleNamespace

import pytest

from app import collectors as col
from app.config import get_settings

from .conftest import login
from .test_network import CORE, EDGE

CSRF = {"X-Requested-With": "abh2"}


@pytest.fixture
def root(tmp_path, monkeypatch):
    base = tmp_path / "collect"
    repo = base / "oxidized"
    (repo / "configs").mkdir(parents=True)
    (repo / "configs" / "edge-rtr-01").write_bytes(EDGE)
    (repo / "configs" / "core-sw-01").write_bytes(CORE)
    (repo / "README.txt").write_text("not a config")
    (repo / ".git" / "refs" / "heads").mkdir(parents=True)
    (repo / ".git" / "HEAD").write_text("ref: refs/heads/main\n")
    (repo / ".git" / "refs" / "heads" / "main").write_text("0123456789abcdef0123456789abcdef01234567\n")
    (repo / ".git" / "config").write_text("[core]\n")  # never imported: .git is skipped
    secret = tmp_path / "outside.cfg"
    secret.write_bytes(EDGE)
    (repo / "configs" / "link-out").symlink_to(secret)  # links are never followed
    monkeypatch.setattr(get_settings(), "collector_root", base)
    return base


def _assessment(client) -> str:
    return client.post("/api/assessments", json={"name": "Collect", "client": "Acme"}, headers=CSRF).json()["id"]


def test_folder_must_be_inside_the_root(client, root):
    login(client, "admin")
    aid = _assessment(client)
    for bad in ("../", "../../etc", "nope"):
        r = client.post("/api/collectors", json={"name": "Bad", "path": bad, "assessmentId": aid}, headers=CSRF)
        assert r.status_code == 422, bad
    r = client.post("/api/collectors", json={"name": "Too often", "path": "oxidized", "assessmentId": aid, "intervalMinutes": 5}, headers=CSRF)
    assert r.status_code == 422
    login(client, "auditor")
    assert client.post("/api/collectors", json={"name": "X", "path": "oxidized", "assessmentId": aid}, headers=CSRF).status_code == 403


def test_pull_imports_new_and_changed_files_only(client, root):
    login(client, "admin")
    aid = _assessment(client)
    c = client.post("/api/collectors", json={"name": "Oxidized", "kind": "git", "path": "oxidized/", "pattern": "configs/*",
                                             "assessmentId": aid, "runAfter": False}, headers=CSRF)
    assert c.status_code == 201, c.text
    cid = c.json()["id"]
    listing = client.get("/api/collectors").json()
    assert "oxidized" in listing["folders"] and listing["rootExists"]
    p = client.post(f"/api/collectors/{cid}/pull", headers=CSRF).json()
    assert (p["found"], p["changed"], p["imported"]) == (2, 2, 2) and not p["errors"]
    assert p["commit"] == "0123456789abcdef0123456789abcdef01234567"
    devs = {d["hostname"]: d["id"] for d in client.get(f"/api/assessments/{aid}/devices").json()}
    assert set(devs) == {"edge-rtr-01", "core-sw-01"}
    # Nothing changed: nothing imported.
    assert client.post(f"/api/collectors/{cid}/pull", headers=CSRF).json()["changed"] == 0
    # A newer export of one device replaces it (same device, so statuses carry over).
    (root / "oxidized" / "configs" / "edge-rtr-01").write_bytes(EDGE.replace(b"end\n", b"service password-encryption\nend\n"))
    p = client.post(f"/api/collectors/{cid}/pull", headers=CSRF).json()
    assert (p["changed"], p["imported"]) == (1, 1)
    assert {d["hostname"]: d["id"] for d in client.get(f"/api/assessments/{aid}/devices").json()} == devs
    history = client.get(f"/api/collectors/{cid}/pulls").json()
    assert len(history) == 3 and history[0]["changed"] == 1
    login(client, "auditor")
    assert client.post(f"/api/collectors/{cid}/pull", headers=CSRF).status_code == 200  # auditors may pull
    assert client.delete(f"/api/collectors/{cid}", headers=CSRF).status_code == 403


def test_due_and_files_in(root):
    now = datetime.now(UTC)
    assert col.due(SimpleNamespace(enabled=True, interval_minutes=60, last_pull_at=None), now)
    assert not col.due(SimpleNamespace(enabled=True, interval_minutes=60, last_pull_at=now - timedelta(minutes=30)), now)
    assert not col.due(SimpleNamespace(enabled=True, interval_minutes=0, last_pull_at=None), now)
    names = sorted(p.name for p in col.files_in(root / "oxidized", "*"))
    assert names == ["README.txt", "core-sw-01", "edge-rtr-01"]  # no .git files, no symlink


def test_netbox_labels_sites_and_criticality(client, root):
    login(client, "auditor")
    aid = _assessment(client)
    for name, txt in (("edge.cfg", EDGE), ("core.cfg", CORE)):
        client.post(f"/api/assessments/{aid}/configs", files={"file": (name, txt)}, headers=CSRF)
    netbox = b"Name,Status,Site,Role,Tags\nedge-rtr-01.corp.example,Active,Riyadh DC,Router,criticality-high\ncore-sw-01,Active,Riyadh DC,Core,\nghost-01,Active,Jeddah,Router,\n"
    r = client.post(f"/api/assessments/{aid}/netbox", files={"file": ("devices.csv", netbox)}, headers=CSRF).json()
    assert (r["matched"], r["updated"], r["unmatched"]) == (2, 2, ["ghost-01"])
    devs = {d["hostname"]: d for d in client.get(f"/api/assessments/{aid}/devices").json()}
    assert devs["edge-rtr-01"]["site"] == "Riyadh DC" and devs["edge-rtr-01"]["criticality"] == "high"
    bad = client.post(f"/api/assessments/{aid}/netbox", files={"file": ("x.csv", b"foo,bar\n1,2\n")}, headers=CSRF)
    assert bad.status_code == 422

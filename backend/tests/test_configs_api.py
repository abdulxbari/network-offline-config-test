from pathlib import Path

from app import db as appdb
from app.models import AuditLog

from .conftest import CSRF, login

FIX = Path(__file__).parent / "fixtures"


def new_assessment(client) -> str:
    return client.post("/api/assessments", json={"name": "Import test", "client": "Acme"}, headers=CSRF).json()["id"]


def upload(client, aid: str, name: str, data: bytes | None = None):
    content = data if data is not None else (FIX / name).read_bytes()
    return client.post(f"/api/assessments/{aid}/configs", files={"file": (name, content, "text/plain")}, headers=CSRF)


def test_import_creates_device_and_moves_assessment_on(client):
    login(client, "auditor")
    aid = new_assessment(client)
    r = upload(client, aid, "ios-xe-router.cfg")
    assert r.status_code == 201, r.text
    body = r.json()
    assert (body["status"], body["vendor"], body["os"], body["hostname"]) == ("parsed", "cisco", "IOS XE", "rtr-wan-core-01")
    assert body["deviceId"]
    assert client.get(f"/api/assessments/{aid}").json()["status"] == "in_progress"
    assert body["findings"] > 0
    devices = client.get(f"/api/assessments/{aid}/devices").json()
    assert [(d["hostname"], d["role"], d["site"]) for d in devices] == [("rtr-wan-core-01", "router", "Riyadh DC row 4")]
    assert devices[0]["analysedAt"] is not None
    assert devices[0]["findings"]["critical"] >= 1 and devices[0]["riskScore"] == 100


def test_duplicate_upload_is_rejected(client):
    login(client, "auditor")
    aid = new_assessment(client)
    upload(client, aid, "ios-switch.cfg")
    r = upload(client, aid, "copy-of-switch.cfg", (FIX / "ios-switch.cfg").read_bytes())
    assert r.status_code == 409 and "sw-access-hq-fl2-01" in r.json()["detail"]


def test_unsupported_and_unknown_files_are_kept_without_a_device(client):
    login(client, "auditor")
    aid = new_assessment(client)
    junk = upload(client, aid, "notes.txt").json()
    empty = upload(client, aid, "empty.cfg", b"\n").json()
    assert (junk["status"], junk["vendor"], junk["deviceId"]) == ("failed", None, None)
    assert "recognise the vendor" in junk["message"] and empty["message"] == "The file is empty."
    files = client.get(f"/api/assessments/{aid}/configs").json()
    assert {f["fileName"]: f["parseStatus"] for f in files} == {"empty.cfg": "failed", "notes.txt": "failed"}
    assert client.get(f"/api/assessments/{aid}/devices").json() == []


def test_every_vendor_imports(client):
    login(client, "auditor")
    aid = new_assessment(client)
    for n, vendor in (("fortigate.conf", "fortinet"), ("junos-srx.set", "juniper"), ("junos-mx.conf", "juniper"), ("panos.xml", "paloalto")):
        r = upload(client, aid, n).json()
        assert (r["status"], r["vendor"]) == ("parsed", vendor) and r["deviceId"], n
    assert len(client.get(f"/api/assessments/{aid}/devices").json()) == 4


def test_device_detail_and_source(client):
    login(client, "auditor")
    aid = new_assessment(client)
    did = upload(client, aid, "asa-firewall.cfg").json()["deviceId"]
    detail = client.get(f"/api/assessments/{aid}/devices/{did}").json()
    assert detail["device"]["hostname"] == "asa-legacy-dmz-01" and len(detail["findings"]) > 0
    flagged = {r["line"]: r["flags"] for r in detail["model"]["rules"] if r["flags"]}
    assert "any-any" in flagged[67] and "redundant" in flagged[68] and "shadowed" in flagged[69] and "disabled" in flagged[72]
    assert detail["model"]["zones"][0]["name"] == "outside"
    src = client.get(f"/api/assessments/{aid}/devices/{did}/source")
    assert src.status_code == 200 and src.text.startswith(": Saved")
    with appdb.session_factory()() as db:
        assert db.query(AuditLog).filter(AuditLog.action == "config_viewed").count() == 1


def test_device_must_belong_to_the_assessment(client):
    login(client, "auditor")
    a1, a2 = new_assessment(client), new_assessment(client)
    did = upload(client, a1, "ios-switch.cfg").json()["deviceId"]
    assert client.get(f"/api/assessments/{a2}/devices/{did}").status_code == 404


def test_delete_file_removes_device(client):
    login(client, "auditor")
    aid = new_assessment(client)
    cid = upload(client, aid, "ios-switch.cfg").json()["configId"]
    assert client.delete(f"/api/configs/{cid}", headers=CSRF).status_code == 204
    assert client.get(f"/api/assessments/{aid}/devices").json() == []
    assert upload(client, aid, "ios-switch.cfg").status_code == 201  # can be re-imported after deletion


def test_viewer_cannot_import(client):
    login(client, "admin")
    aid = new_assessment(client)
    client.post("/api/auth/logout", headers=CSRF)
    login(client, "viewer")
    assert upload(client, aid, "ios-switch.cfg").status_code == 403
    assert client.get(f"/api/assessments/{aid}/devices").status_code == 200


def test_size_limit(client, monkeypatch):
    from app.routers import configs

    monkeypatch.setattr(configs, "MAX_BYTES", 100)
    login(client, "auditor")
    aid = new_assessment(client)
    assert upload(client, aid, "big.cfg", b"x" * 101).status_code == 413


def test_hostile_file_name_is_sanitised(client):
    login(client, "auditor")
    aid = new_assessment(client)
    r = upload(client, aid, "../../etc/passwd", (FIX / "ios-switch.cfg").read_bytes())
    assert r.json()["fileName"] == "passwd"


def test_device_counts_show_on_assessment(client):
    login(client, "auditor")
    aid = new_assessment(client)
    for n in ("ios-switch.cfg", "asa-firewall.cfg", "notes.txt"):
        upload(client, aid, n)
    assert client.get(f"/api/assessments/{aid}").json()["deviceCount"] == 2

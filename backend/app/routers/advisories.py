"""Known-vulnerability advisory data: what's in use, and offline updates by an admin."""

import json
from datetime import UTC, datetime

from fastapi import APIRouter, Depends, HTTPException, Request, UploadFile, status
from sqlalchemy.orm import Session

from ..advisories import active, bundled, override_path, validate
from ..checks.catalog import refresh_advisory_checks
from ..checks.engine import sync_catalog
from ..db import get_db
from ..models import User
from ..security import audit, client_ip, current_user, require_role

router = APIRouter(tags=["advisories"])
MAX = 5 * 1024 * 1024


def _summary() -> dict:
    p = override_path()
    items = active()
    return {
        "source": "imported" if p.is_file() else "bundled",
        "importedAt": datetime.fromtimestamp(p.stat().st_mtime, UTC).isoformat() if p.is_file() else None,
        "count": len(items), "bundledCount": len(bundled()),
        "advisories": [{"cve": a["cve"], "os": a["os"], "title": a["title"], "cvss": a["cvss_score"], "kev": bool(a.get("kev")),
                        "source": a["sources"][0]} for a in items],
    }


@router.get("/api/settings/advisories")
def read_advisories(_: User = Depends(current_user)) -> dict:
    return _summary()


@router.post("/api/settings/advisories")
async def import_advisories(file: UploadFile, request: Request, user: User = Depends(require_role("admin")),
                            db: Session = Depends(get_db)) -> dict:
    """Replace the advisory set with a newer file (same format as the bundled one). Checked before it is used."""
    raw = await file.read(MAX + 1)
    if len(raw) > MAX:
        raise HTTPException(status.HTTP_413_CONTENT_TOO_LARGE, "The advisory file is larger than 5 MB.")
    try:
        entries = validate(json.loads(raw))
    except (ValueError, json.JSONDecodeError) as e:
        raise HTTPException(status.HTTP_422_UNPROCESSABLE_CONTENT, f"The advisory file is not valid: {e}") from None
    p = override_path()
    p.parent.mkdir(parents=True, exist_ok=True)
    tmp = p.with_suffix(".tmp")
    tmp.write_text(json.dumps(entries, indent=2))
    tmp.replace(p)
    refresh_advisory_checks()
    sync_catalog(db)
    audit(db, "advisories_imported", user, detail={"count": len(entries)}, ip=client_ip(request))
    db.commit()
    return _summary()


@router.delete("/api/settings/advisories")
def revert_advisories(request: Request, user: User = Depends(require_role("admin")), db: Session = Depends(get_db)) -> dict:
    override_path().unlink(missing_ok=True)
    refresh_advisory_checks()
    sync_catalog(db)
    audit(db, "advisories_reverted", user, ip=client_ip(request))
    db.commit()
    return _summary()

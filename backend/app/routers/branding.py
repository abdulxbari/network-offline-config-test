"""Report branding: the assessing organisation's name and logo, and a client logo per assessment.

Logos are only ever shown as images (img tags and data URIs in reports), never inlined as markup. Even so, uploads are
checked: PNG and JPEG by signature; SVG must parse as XML and contain no scripts, event handlers, foreign objects or
external references.
"""

import base64
import re

from fastapi import APIRouter, Depends, HTTPException, Request, UploadFile, status
from fastapi.responses import Response
from lxml import etree
from sqlalchemy.orm import Session

from ..db import get_db
from ..models import Assessment, Branding, User
from ..schemas import ApiModel
from ..security import audit, client_ip, current_user, require_role

router = APIRouter(tags=["branding"])
MAX_LOGO = 512 * 1024
DEFAULT_ORG = "ABH2 Technologies"


class BrandingOut(ApiModel):
    organisation: str
    has_logo: bool


class BrandingIn(ApiModel):
    organisation: str


def validate_logo(data: bytes) -> str:
    """Return the logo's MIME type, or raise if it isn't an acceptable PNG, JPEG or safe SVG."""
    if len(data) > MAX_LOGO:
        raise HTTPException(status.HTTP_413_CONTENT_TOO_LARGE, "Logos must be 512 KB or smaller.")
    if data.startswith(b"\x89PNG\r\n\x1a\n"):
        return "image/png"
    if data.startswith(b"\xff\xd8\xff"):
        return "image/jpeg"
    head = data[:2048].lstrip().lower()
    if head.startswith((b"<?xml", b"<svg", b"<!--")):
        try:
            root = etree.fromstring(data, etree.XMLParser(resolve_entities=False, no_network=True, dtd_validation=False, load_dtd=False))
        except etree.XMLSyntaxError:
            raise HTTPException(status.HTTP_422_UNPROCESSABLE_CONTENT, "This SVG could not be read.") from None
        if etree.QName(root).localname != "svg":
            raise HTTPException(status.HTTP_422_UNPROCESSABLE_CONTENT, "This is not an SVG image.")
        text = data.decode("utf-8", "replace").lower()
        unsafe = ("<script" in text or "foreignobject" in text or "<!doctype" in text or "<!entity" in text
                  or re.search(r"\son\w+\s*=", text) or re.search(r"(href|src)\s*=\s*[\"'](?!#|data:image/)", text)
                  or "javascript:" in text)
        if unsafe:
            raise HTTPException(status.HTTP_422_UNPROCESSABLE_CONTENT,
                                "This SVG contains scripts, event handlers or external references. Export a plain SVG, PNG or JPEG.")
        return "image/svg+xml"
    raise HTTPException(status.HTTP_422_UNPROCESSABLE_CONTENT, "Upload a PNG, JPEG or SVG logo.")


def get_branding(db: Session) -> Branding:
    b = db.get(Branding, 1)
    if b is None:
        b = Branding(id=1, organisation=DEFAULT_ORG)
        db.add(b)
        db.flush()
    return b


def data_uri(data: bytes | None, mime: str | None) -> str | None:
    return f"data:{mime};base64,{base64.b64encode(data).decode()}" if data and mime else None


async def _read(file: UploadFile) -> bytes:
    data = await file.read(MAX_LOGO + 1)
    return data


@router.get("/api/settings/branding", response_model=BrandingOut)
def read_branding(_: User = Depends(current_user), db: Session = Depends(get_db)) -> BrandingOut:
    b = get_branding(db)
    db.commit()
    return BrandingOut(organisation=b.organisation, has_logo=b.logo_mime is not None)


@router.put("/api/settings/branding", response_model=BrandingOut)
def save_branding(body: BrandingIn, request: Request, user: User = Depends(require_role("admin")), db: Session = Depends(get_db)) -> BrandingOut:
    name = body.organisation.strip()[:200]
    if not name:
        raise HTTPException(status.HTTP_422_UNPROCESSABLE_CONTENT, "Enter the organisation name.")
    b = get_branding(db)
    b.organisation = name
    audit(db, "branding_changed", user, detail={"organisation": name}, ip=client_ip(request))
    db.commit()
    return BrandingOut(organisation=b.organisation, has_logo=b.logo_mime is not None)


@router.post("/api/settings/branding/logo", response_model=BrandingOut)
async def upload_logo(file: UploadFile, request: Request, user: User = Depends(require_role("admin")), db: Session = Depends(get_db)) -> BrandingOut:
    data = await _read(file)
    mime = validate_logo(data)
    b = get_branding(db)
    b.logo, b.logo_mime = data, mime
    audit(db, "branding_logo_changed", user, detail={"mime": mime, "size": len(data)}, ip=client_ip(request))
    db.commit()
    return BrandingOut(organisation=b.organisation, has_logo=True)


@router.delete("/api/settings/branding/logo", response_model=BrandingOut)
def remove_logo(request: Request, user: User = Depends(require_role("admin")), db: Session = Depends(get_db)) -> BrandingOut:
    b = get_branding(db)
    b.logo = b.logo_mime = None
    audit(db, "branding_logo_removed", user, ip=client_ip(request))
    db.commit()
    return BrandingOut(organisation=b.organisation, has_logo=False)


def _image(data: bytes | None, mime: str | None) -> Response:
    if not data or not mime:
        raise HTTPException(status.HTTP_404_NOT_FOUND, "No logo.")
    # Served as an image with a CSP that forbids everything, so even an SVG can't act as a page.
    return Response(data, media_type=mime, headers={"Content-Security-Policy": "default-src 'none'; style-src 'unsafe-inline'; sandbox",
                                                    "Cache-Control": "no-store"})


@router.get("/api/settings/branding/logo")
def read_logo(_: User = Depends(current_user), db: Session = Depends(get_db)) -> Response:
    b = get_branding(db)
    return _image(b.logo, b.logo_mime)


def _assessment(db: Session, assessment_id: str) -> Assessment:
    a = db.get(Assessment, assessment_id)
    if not a:
        raise HTTPException(status.HTTP_404_NOT_FOUND, "Assessment not found.")
    return a


@router.post("/api/assessments/{assessment_id}/logo", status_code=status.HTTP_204_NO_CONTENT)
async def upload_client_logo(assessment_id: str, file: UploadFile, request: Request, user: User = Depends(require_role("auditor")),
                             db: Session = Depends(get_db)) -> None:
    a = _assessment(db, assessment_id)
    data = await _read(file)
    a.client_logo_mime = validate_logo(data)
    a.client_logo = data
    audit(db, "client_logo_changed", user, target_type="assessment", target_id=a.id, ip=client_ip(request))
    db.commit()


@router.delete("/api/assessments/{assessment_id}/logo", status_code=status.HTTP_204_NO_CONTENT)
def remove_client_logo(assessment_id: str, request: Request, user: User = Depends(require_role("auditor")), db: Session = Depends(get_db)) -> None:
    a = _assessment(db, assessment_id)
    a.client_logo = a.client_logo_mime = None
    audit(db, "client_logo_removed", user, target_type="assessment", target_id=a.id, ip=client_ip(request))
    db.commit()


@router.get("/api/assessments/{assessment_id}/logo")
def read_client_logo(assessment_id: str, _: User = Depends(current_user), db: Session = Depends(get_db)) -> Response:
    a = _assessment(db, assessment_id)
    return _image(a.client_logo, a.client_logo_mime)

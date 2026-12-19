from collections.abc import AsyncIterator
from contextlib import asynccontextmanager

from fastapi import FastAPI, Request
from fastapi.responses import FileResponse, JSONResponse
from fastapi.staticfiles import StaticFiles
from sqlalchemy import text

from . import __version__
from .checks.engine import sync_catalog
from .config import get_settings
from .db import session_factory
from .routers import (
    advisories,
    analysis,
    assessments,
    audit,
    auth,
    automation,
    baselines,
    branding,
    checks,
    collectors,
    configs,
    findings,
    frameworks,
    integrations,
    network,
    remediation,
    reports,
    retention,
    runs,
    security_settings,
    tokens,
    users,
    validation,
)
from .security import CSRF_HEADER, CSRF_VALUE, UNSAFE_METHODS

CSP = ("default-src 'self'; script-src 'self'; style-src 'self' 'unsafe-inline'; img-src 'self' data: blob:; font-src 'self' data:; "
       "connect-src 'self'; object-src 'none'; base-uri 'none'; form-action 'self'; frame-ancestors 'none'")


@asynccontextmanager
async def lifespan(_: FastAPI) -> AsyncIterator[None]:
    if get_settings().sync_catalog_on_start:
        with session_factory()() as db:
            sync_catalog(db)  # the check catalogue in code is the source of truth
    stop = None
    if get_settings().run_mode == "thread":  # with a separate worker, the worker runs the schedule
        from .collectors import start_scheduler as start_collectors
        from .retention import start_scheduler

        stop = [start_scheduler(), start_collectors()]
    yield
    for s in stop or []:
        s.set()


def create_app() -> FastAPI:
    s = get_settings()
    app = FastAPI(title="ABH2 Offline Network Test Tool API", version=__version__, lifespan=lifespan, redoc_url=None,
                  docs_url=None if s.production else "/api/docs", openapi_url=None if s.production else "/api/openapi.json")

    @app.middleware("http")
    async def csrf_and_headers(request: Request, call_next):
        # Cookie sessions + a custom header the browser can't send cross-site without CORS approval.
        # Token requests carry no cookie, so they can't be forged cross-site; they don't need the custom header.
        bearer = request.headers.get("authorization", "").lower().startswith("bearer ") and s.session_cookie not in request.cookies
        if (request.url.path.startswith("/api/") and request.method in UNSAFE_METHODS and not bearer
                and request.headers.get(CSRF_HEADER) != CSRF_VALUE):
            return JSONResponse({"detail": "Missing request header."}, status_code=403)
        response = await call_next(request)
        response.headers.setdefault("X-Content-Type-Options", "nosniff")
        response.headers.setdefault("Referrer-Policy", "no-referrer")
        response.headers.setdefault("X-Frame-Options", "DENY")
        response.headers.setdefault("Permissions-Policy", "camera=(), microphone=(), geolocation=(), payment=()")
        response.headers.setdefault("Cross-Origin-Opener-Policy", "same-origin")
        if request.url.path.startswith("/api/"):
            response.headers.setdefault("Cache-Control", "no-store")
        elif not request.url.path.startswith("/api/docs"):
            # The app needs nothing from other origins: it runs fully offline.
            response.headers.setdefault("Content-Security-Policy", CSP)
        if s.production:
            response.headers.setdefault("Strict-Transport-Security", "max-age=31536000")
        return response

    @app.get("/api/health", tags=["health"])
    def health() -> dict[str, str]:
        with session_factory()() as db:
            db.execute(text("select 1"))
        return {"status": "ok"}

    app.include_router(auth.router)
    app.include_router(users.router)
    app.include_router(assessments.router)
    app.include_router(configs.router)
    app.include_router(findings.router)
    app.include_router(analysis.router)
    app.include_router(network.router)
    app.include_router(validation.router)
    app.include_router(remediation.router)
    app.include_router(baselines.router)
    app.include_router(checks.router)
    app.include_router(frameworks.router)
    app.include_router(collectors.router)
    app.include_router(integrations.router)
    app.include_router(automation.router)
    app.include_router(reports.router)
    app.include_router(audit.router)
    app.include_router(runs.router)
    app.include_router(branding.router)
    app.include_router(retention.router)
    app.include_router(advisories.router)
    app.include_router(tokens.router)
    app.include_router(security_settings.router)

    # Production: serve the built front end from the same origin.
    dist = get_settings().frontend_dist
    if (dist / "index.html").exists():
        app.mount("/assets", StaticFiles(directory=dist / "assets"), name="assets")

        @app.get("/{path:path}", include_in_schema=False)
        def spa(path: str):
            candidate = (dist / path).resolve()
            if path and candidate.is_file() and dist.resolve() in candidate.parents:
                return FileResponse(candidate)
            if path.startswith("api/"):
                return JSONResponse({"detail": "Not found."}, status_code=404)
            return FileResponse(dist / "index.html")

    return app


app = create_app()

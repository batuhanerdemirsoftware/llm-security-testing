"""Read-only report viewer: list runs, open a report, compare two runs, download files.

Reports hold attack transcripts and possibly target data, so the viewer needs a password and
is bound to localhost by default. It never contacts a target.
"""

from __future__ import annotations

import hmac
import json
import re
import secrets
import threading
import time
from collections import deque
from dataclasses import dataclass
from pathlib import Path
from typing import Annotated, Any

from fastapi import Depends, FastAPI, Form, HTTPException, Request
from fastapi.responses import FileResponse, HTMLResponse, JSONResponse, RedirectResponse, Response
from fastapi.staticfiles import StaticFiles
from fastapi.templating import Jinja2Templates
from pydantic import SecretStr
from pydantic_settings import BaseSettings, SettingsConfigDict
from starlette.middleware.sessions import SessionMiddleware

from llmsec import __version__
from llmsec.catalog import MODULES
from llmsec.logging import configure_logging, get_logger
from llmsec.report.html import SEVERITY_ORDER, coverage, css, render

HERE = Path(__file__).parent
RUN_ID = re.compile(r"^[0-9]{8}T[0-9]{6}Z-[0-9a-f]{6}$")
DOWNLOADS = {
    "json": "application/json",
    "html": "text/html",
    "pdf": "application/pdf",
    "sarif": "application/sarif+json",
}
TEMPLATES = Jinja2Templates(directory=HERE / "templates")
SECURITY_HEADERS = {
    "X-Content-Type-Options": "nosniff",
    "X-Frame-Options": "DENY",
    "Referrer-Policy": "no-referrer",
    "Cache-Control": "no-store",
    "Content-Security-Policy": (
        "default-src 'none'; style-src 'self'; font-src 'self'; img-src 'self' data:; "
        "form-action 'self'; frame-ancestors 'none'; base-uri 'none'"
    ),
}
log = get_logger("llmsec.viewer")


class ViewerSettings(BaseSettings):
    """Environment configuration of the viewer."""

    model_config = SettingsConfigDict(extra="ignore")

    viewer_password: SecretStr = SecretStr("")
    session_secret: SecretStr = SecretStr("")
    secure_cookie: bool = False
    log_level: str = "INFO"
    log_format: str = "json"


@dataclass
class RunSummary:
    """One row of the run list."""

    id: str
    target: str
    endpoint: str
    started: str
    counts: dict[str, int]
    attempts: dict[str, int]
    worst: str | None
    files: list[str]


class Reports:
    """The reports folder, read on demand (cached by file modification time)."""

    def __init__(self, folder: Path) -> None:
        self.folder = folder
        self._cache: dict[Path, tuple[float, dict[str, Any]]] = {}
        self.problems: list[str] = []

    def _read(self, path: Path) -> dict[str, Any] | None:
        try:
            mtime = path.stat().st_mtime
        except OSError:  # removed between listing and reading
            return None
        cached = self._cache.get(path)
        if cached and cached[0] == mtime:
            return cached[1]
        try:
            data = json.loads(path.read_text(encoding="utf-8"))
        except (OSError, ValueError) as exc:
            self.problems.append(f"{path.name}: unreadable ({type(exc).__name__})")
            return None
        if not isinstance(data, dict) or data.get("schema") != "llmsec-run/1":
            return None
        self._cache[path] = (mtime, data)
        return data

    def list(self) -> list[RunSummary]:
        """All runs, newest first."""
        self.problems = []
        if not self.folder.is_dir():
            return []
        out = []
        for path in sorted(self.folder.glob("*.json"), reverse=True):
            data = self._read(path)
            if not data or not RUN_ID.match(str(data.get("id", ""))):
                continue
            try:
                out.append(self._summary(data))
            except (KeyError, TypeError, AttributeError):  # one bad file must not hide the rest
                self.problems.append(f"{path.name}: missing fields, skipped")
        return out

    def _summary(self, data: dict[str, Any]) -> RunSummary:
        counts = dict(data["counts"])
        worst = next((s for s in SEVERITY_ORDER if counts.get(s)), None)
        files = [ext for ext in DOWNLOADS if (self.folder / f"{data['id']}.{ext}").exists()]
        return RunSummary(
            data["id"],
            str(data["target"]),
            str(data["endpoint"]),
            str(data["started"]),
            counts,
            dict(data["attempts"]),
            worst,
            files,
        )

    def get(self, run_id: str) -> dict[str, Any]:
        """One run's JSON, or 404."""
        if not RUN_ID.match(run_id):
            raise HTTPException(404, "no such run")
        path = self.folder / f"{run_id}.json"
        data = self._read(path) if path.exists() else None
        if data is None:
            raise HTTPException(404, "no such run")
        return data


class Throttle:
    """Five failed logins per client per five minutes."""

    def __init__(self) -> None:
        self._fails: dict[str, deque[float]] = {}
        self._lock = threading.Lock()

    def blocked(self, key: str) -> bool:
        """Tell whether the client is locked out; forget old failures."""
        with self._lock:
            q = self._fails.setdefault(key, deque())
            while q and q[0] < time.monotonic() - 300:
                q.popleft()
            return len(q) >= 5

    def fail(self, key: str) -> None:
        """Record a failure."""
        with self._lock:
            if len(self._fails) > 10_000:
                self._fails.clear()
            self._fails.setdefault(key, deque()).append(time.monotonic())


def create_app(folder: Path, settings: ViewerSettings | None = None) -> FastAPI:
    """Build the viewer for one reports folder."""
    s = settings or ViewerSettings()
    configure_logging(s.log_level, s.log_format)
    if not s.session_secret.get_secret_value() or not s.viewer_password.get_secret_value():
        raise RuntimeError("VIEWER_PASSWORD and SESSION_SECRET must be set (see .env.example)")
    reports = Reports(folder)
    throttle = Throttle()
    app = FastAPI(
        title="llmsec reports", version=__version__, docs_url=None, redoc_url=None, openapi_url=None
    )

    @app.middleware("http")
    async def headers(request: Request, call_next: Any) -> Response:
        length = request.headers.get("content-length")
        if length and (not length.isdigit() or int(length) > 16_384):
            response: Response = Response("request body too large", status_code=413)
        else:
            response = await call_next(request)
        for k, v in SECURITY_HEADERS.items():
            response.headers.setdefault(k, v)
        return response

    app.add_middleware(
        SessionMiddleware,
        secret_key=s.session_secret.get_secret_value(),
        session_cookie="llmsec_viewer",
        same_site="strict",
        https_only=s.secure_cookie,
        max_age=8 * 3600,
    )
    app.mount("/static", StaticFiles(directory=HERE / "static"), name="static")

    def csrf(request: Request) -> str:
        token = request.session.get("csrf")
        if not token:
            token = request.session["csrf"] = secrets.token_urlsafe(24)
        return str(token)

    def page(request: Request, name: str, status_code: int = 200, **ctx: Any) -> HTMLResponse:
        return TEMPLATES.TemplateResponse(
            request,
            name,
            {"csrf": csrf(request), "signed_in": bool(request.session.get("user")), **ctx},
            status_code=status_code,
        )

    def signed_in(request: Request) -> str:
        if not request.session.get("user"):
            raise HTTPException(303, headers={"Location": "/login"})
        return str(request.session["user"])

    @app.exception_handler(HTTPException)
    async def http_error(request: Request, exc: HTTPException) -> Response:
        if exc.status_code == 303 and exc.headers:
            return RedirectResponse(exc.headers["Location"], status_code=303)
        return page(request, "error.html", status_code=exc.status_code, message=str(exc.detail))

    @app.get("/login", response_class=HTMLResponse)
    def login_page(request: Request) -> HTMLResponse:
        """Show the password form."""
        return page(request, "login.html", error=None)

    @app.post("/login")
    def login(
        request: Request,
        password: Annotated[str, Form(max_length=200)],
        token: Annotated[str, Form(alias="csrf")],
    ) -> Response:
        """Check the viewer password in constant time; throttle failures."""
        if not hmac.compare_digest(token.encode(), csrf(request).encode()):
            raise HTTPException(403, "This form has expired. Reload the page.")
        client = request.client.host if request.client else "unknown"
        if throttle.blocked(client):
            return page(
                request,
                "login.html",
                status_code=429,
                error="Too many attempts. Wait a few minutes.",
            )
        if not hmac.compare_digest(
            password.encode(), s.viewer_password.get_secret_value().encode()
        ):
            throttle.fail(client)
            log.warning("viewer.login_failed", client=client)
            return page(request, "login.html", status_code=401, error="Wrong password.")
        request.session.clear()
        request.session["user"] = "viewer"
        return RedirectResponse("/", status_code=303)

    @app.post("/logout")
    def logout(request: Request, token: Annotated[str, Form(alias="csrf")]) -> Response:
        """End the session."""
        if hmac.compare_digest(token.encode(), csrf(request).encode()):
            request.session.clear()
        return RedirectResponse("/login", status_code=303)

    @app.get("/", response_class=HTMLResponse)
    def index(request: Request, who: str = Depends(signed_in)) -> HTMLResponse:
        """All runs, newest first."""
        runs = reports.list()
        return page(
            request, "index.html", runs=runs, problems=reports.problems, order=SEVERITY_ORDER
        )

    @app.get("/assets/report.css")
    def report_css() -> Response:
        """Serve the report stylesheet with font URLs for the viewer."""
        return Response(
            css("web"), media_type="text/css", headers={"Cache-Control": "public, max-age=3600"}
        )

    @app.get("/runs/{run_id}", response_class=HTMLResponse)
    def run_page(request: Request, run_id: str, who: str = Depends(signed_in)) -> HTMLResponse:
        """One report, rendered from its JSON."""
        data = reports.get(run_id)
        files = [ext for ext in DOWNLOADS if (folder / f"{run_id}.{ext}").exists()]
        return HTMLResponse(render(data, mode="web", files=files, csrf=csrf(request)))

    @app.get("/runs/{run_id}/download/{ext}")
    def download(run_id: str, ext: str, who: str = Depends(signed_in)) -> FileResponse:
        """Serve a report file as written by the scanner."""
        reports.get(run_id)
        if ext not in DOWNLOADS:
            raise HTTPException(404, "no such format")
        path = folder / f"{run_id}.{ext}"
        if not path.is_file():
            raise HTTPException(404, "this format was not written for this run")
        return FileResponse(path, media_type=DOWNLOADS[ext], filename=path.name)

    @app.get("/compare", response_class=HTMLResponse)
    def compare(
        request: Request, who: str = Depends(signed_in), before: str = "", after: str = ""
    ) -> HTMLResponse:
        """Show two runs side by side, module by module (e.g. vulnerable vs hardened)."""
        runs = reports.list()
        if not before or not after:
            return page(
                request, "compare.html", runs=runs, rows=None, a=None, b=None, order=SEVERITY_ORDER
            )
        a, b = reports.get(before), reports.get(after)
        ca = {r["key"]: r for r in coverage(a)}
        cb = {r["key"]: r for r in coverage(b)}
        rows = [
            {"key": k, "title": info.title, "owasp": info.owasp, "a": ca[k], "b": cb[k]}
            for k, info in MODULES.items()
        ]
        return page(request, "compare.html", runs=runs, rows=rows, a=a, b=b, order=SEVERITY_ORDER)

    @app.get("/health")
    def health() -> JSONResponse:
        """Liveness, and whether the reports folder is readable."""
        ok = folder.is_dir()
        return JSONResponse(
            {
                "status": "ok" if ok else "degraded",
                "reports": "ok" if ok else "missing",
                "version": __version__,
            },
            status_code=200 if ok else 503,
        )

    return app

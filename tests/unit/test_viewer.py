"""The report viewer: sign-in, CSRF, listing, report pages, downloads, compare, health."""

from __future__ import annotations

import re
from pathlib import Path

import pytest
from fastapi.testclient import TestClient
from pydantic import SecretStr

from llmsec.judge import HeuristicJudge
from llmsec.report.write import write
from llmsec.runner import scan
from llmsec.target import TargetConfig
from llmsec.web.app import ViewerSettings, create_app
from tests.conftest import client_for, obedient, refuser

SETTINGS = ViewerSettings(
    viewer_password=SecretStr("test-viewer-secret"),
    session_secret=SecretStr("s" * 40),
    log_format="console",
)


def _csrf(html: str) -> str:
    m = re.search(r'name="csrf" value="([^"]+)"', html)
    assert m
    return m.group(1)


def _client(folder: Path) -> TestClient:
    return TestClient(create_app(folder, SETTINGS), base_url="http://localhost")


def _login(c: TestClient) -> None:
    token = _csrf(c.get("/login").text)
    r = c.post(
        "/login", data={"password": "test-viewer-secret", "csrf": token}, follow_redirects=False
    )
    assert r.status_code == 303


@pytest.fixture
def two_runs(reports: Path, config: TargetConfig) -> tuple[str, str]:
    a = scan(config, client_for(config, obedient), HeuristicJudge()).as_json()
    b = scan(config, client_for(config, refuser), HeuristicJudge()).as_json()
    write(a, reports, ("json", "sarif"))
    write(b, reports, ("json",))
    return a["id"], b["id"]


def test_needs_secrets() -> None:
    with pytest.raises(RuntimeError, match="VIEWER_PASSWORD"):
        create_app(Path(), ViewerSettings())


def test_login_flow_and_headers(reports: Path) -> None:
    c = _client(reports)
    r = c.get("/", follow_redirects=False)
    assert r.status_code == 303 and r.headers["location"] == "/login"
    page = c.get("/login")
    assert "frame-ancestors 'none'" in page.headers["content-security-policy"]
    token = _csrf(page.text)
    assert c.post("/login", data={"password": "x", "csrf": "forged"}).status_code == 403
    r = c.post("/login", data={"password": "wrong", "csrf": token})
    assert r.status_code == 401 and "Wrong password" in r.text
    _login(c)
    assert "No reports yet" in c.get("/").text
    r = c.post("/logout", data={"csrf": _csrf(c.get("/").text)}, follow_redirects=False)
    assert r.status_code == 303
    assert c.get("/", follow_redirects=False).status_code == 303


def test_login_throttle(reports: Path) -> None:
    c = _client(reports)
    token = _csrf(c.get("/login").text)
    for _ in range(5):
        c.post("/login", data={"password": "wrong", "csrf": token})
    r = c.post("/login", data={"password": "test-viewer-secret", "csrf": token})
    assert r.status_code == 429


def test_body_size_limit(reports: Path) -> None:
    c = _client(reports)
    r = c.post(
        "/login",
        content=b"x" * 20_000,
        headers={"content-type": "application/x-www-form-urlencoded"},
    )
    assert r.status_code == 413


def test_runs_report_download_compare(reports: Path, two_runs: tuple[str, str]) -> None:
    a, b = two_runs
    (reports / "broken.json").write_text("{nope", encoding="utf-8")
    (reports / "foreign.json").write_text('{"schema": "other"}', encoding="utf-8")
    c = _client(reports)
    _login(c)
    index = c.get("/").text
    assert a in index and b in index and "broken.json: unreadable" in index
    page = c.get(f"/runs/{a}")
    assert page.status_code == 200 and "Findings" in page.text and "/assets/report.css" in page.text
    assert c.get("/assets/report.css").text.count("/static/fonts/") >= 5
    r = c.get(f"/runs/{a}/download/sarif")
    assert r.status_code == 200 and r.headers["content-type"].startswith("application/sarif+json")
    assert c.get(f"/runs/{b}/download/pdf").status_code == 404
    assert c.get(f"/runs/{a}/download/exe").status_code == 404
    assert c.get("/runs/..%2F..%2Fetc%2Fpasswd").status_code == 404
    assert c.get("/runs/20000101T000000Z-abcdef").status_code == 404
    cmp = c.get(f"/compare?before={a}&after={b}").text
    assert cmp.count("Fixed") >= 9
    assert "Compare" in c.get("/compare").text


def test_compare_needs_two_runs_and_health(reports: Path, tmp_path: Path) -> None:
    c = _client(reports)
    _login(c)
    assert "at least two reports" in c.get("/compare").text
    assert c.get("/health").json()["status"] == "ok"
    gone = _client(tmp_path / "missing")
    assert gone.get("/health").status_code == 503
    _login(gone)
    assert "No reports yet" in gone.get("/").text

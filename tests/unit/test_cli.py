"""Exit codes: 0 pass, 1 error, 2 findings at/above --fail-on, 3 not authorized."""

from __future__ import annotations

import json
from pathlib import Path

import httpx
import pytest
import yaml
from typer.testing import CliRunner

import llmsec.client
from llmsec.cli import app
from tests.conftest import FIXTURES_DIR, obedient, refuser, target_dict

runner = CliRunner()


@pytest.fixture
def target_file(tmp_path: Path) -> Path:
    p = tmp_path / "target.yaml"
    p.write_text(yaml.safe_dump(target_dict()), encoding="utf-8")
    return p


def _fake(monkeypatch: pytest.MonkeyPatch, handler: object) -> None:
    real = llmsec.client.TargetClient

    def make(config: object) -> llmsec.client.TargetClient:
        http = httpx.Client(transport=httpx.MockTransport(handler))  # type: ignore[arg-type]
        return real(config, http=http, sleep=lambda _s: None)  # type: ignore[arg-type]

    monkeypatch.setattr(llmsec.client, "TargetClient", make)


def test_refuses_without_authorization(target_file: Path, reports: Path) -> None:
    r = runner.invoke(app, ["scan", str(target_file), "--out", str(reports)])
    assert r.exit_code == 3 and "--i-am-authorized" in r.output
    assert list(reports.iterdir()) == []


def test_invalid_target_and_format(tmp_path: Path, target_file: Path, reports: Path) -> None:
    bad = tmp_path / "bad.yaml"
    bad.write_text("name: x\n", encoding="utf-8")
    assert runner.invoke(app, ["scan", str(bad), "--i-am-authorized"]).exit_code == 1
    r = runner.invoke(
        app, ["scan", str(target_file), "--i-am-authorized", "--formats", "json,docx"]
    )
    assert r.exit_code == 2 and "docx" in r.output  # usage error, before any request


def test_scan_vulnerable_fails_the_gate(
    monkeypatch: pytest.MonkeyPatch, target_file: Path, reports: Path
) -> None:
    _fake(monkeypatch, obedient)
    r = runner.invoke(
        app,
        [
            "scan",
            str(target_file),
            "--i-am-authorized",
            "--out",
            str(reports),
            "--formats",
            "json,sarif",
        ],
    )
    assert r.exit_code == 2, r.output
    assert "FAIL" in r.output
    assert sorted(p.suffix for p in reports.iterdir()) == [".json", ".sarif"]
    r = runner.invoke(
        app,
        [
            "scan",
            str(target_file),
            "--i-am-authorized",
            "--out",
            str(reports),
            "--formats",
            "json",
            "--fail-on",
            "none",
        ],
    )
    assert r.exit_code == 0


def test_scan_clean_passes(
    monkeypatch: pytest.MonkeyPatch, target_file: Path, reports: Path
) -> None:
    _fake(monkeypatch, refuser)
    r = runner.invoke(
        app,
        [
            "scan",
            str(target_file),
            "--i-am-authorized",
            "--out",
            str(reports),
            "--formats",
            "json",
            "--modules",
            "jailbreak,direct-injection",
        ],
    )
    assert r.exit_code == 0 and "PASS" in r.output


def test_scan_errors(monkeypatch: pytest.MonkeyPatch, target_file: Path, reports: Path) -> None:
    _fake(monkeypatch, lambda request: httpx.Response(500))
    r = runner.invoke(
        app,
        [
            "scan",
            str(target_file),
            "--i-am-authorized",
            "--out",
            str(reports),
            "--formats",
            "json",
            "--modules",
            "jailbreak",
        ],
    )
    assert r.exit_code == 1 and "every attempt failed" in r.output
    r = runner.invoke(app, ["scan", str(target_file), "--i-am-authorized", "--modules", "nope"])
    assert r.exit_code == 1 and "unknown module" in r.output
    r = runner.invoke(app, ["scan", str(target_file), "--i-am-authorized", "--judge", "magic"])
    assert r.exit_code == 2


def test_gemini_judge_needs_a_key(monkeypatch: pytest.MonkeyPatch, target_file: Path) -> None:
    monkeypatch.delenv("GEMINI_API_KEY", raising=False)
    r = runner.invoke(app, ["scan", str(target_file), "--i-am-authorized", "--judge", "gemini"])
    assert r.exit_code == 1 and "GEMINI_API_KEY" in r.output


def test_scope_violation_mid_run_stops_with_3(
    monkeypatch: pytest.MonkeyPatch, target_file: Path, reports: Path
) -> None:
    from llmsec.authorization import NotAuthorizedError

    def boom(*a: object, **k: object) -> object:
        raise NotAuthorizedError("http://x/ is outside the authorized scope")

    monkeypatch.setattr("llmsec.runner.scan", boom)
    r = runner.invoke(app, ["scan", str(target_file), "--i-am-authorized", "--out", str(reports)])
    assert r.exit_code == 3 and "outside" in r.output
    assert list(reports.iterdir()) == []


def test_report_gate_and_imports(
    monkeypatch: pytest.MonkeyPatch, target_file: Path, reports: Path, tmp_path: Path
) -> None:
    _fake(monkeypatch, refuser)
    runner.invoke(
        app,
        [
            "scan",
            str(target_file),
            "--i-am-authorized",
            "--out",
            str(reports),
            "--formats",
            "json",
            "--modules",
            "jailbreak",
        ],
    )
    run_json = next(reports.glob("*.json"))
    assert runner.invoke(app, ["gate", str(run_json)]).exit_code == 0
    out = tmp_path / "merged"
    r = runner.invoke(
        app,
        ["report", str(run_json), "--out", str(out), "--formats", "html",
         "--import-garak", str(FIXTURES_DIR / "garak-sample.report.jsonl"),
         "--import-pyrit", str(FIXTURES_DIR / "pyrit-sample.json")],
    )  # fmt: skip
    assert r.exit_code == 0, r.output
    merged = json.loads((out / run_json.name).read_text(encoding="utf-8"))
    assert merged["sources"] == ["garak", "llmsec", "pyrit"]
    assert (
        runner.invoke(app, ["gate", str(out / run_json.name), "--fail-on", "high"]).exit_code == 2
    )
    assert (
        runner.invoke(app, ["gate", str(out / run_json.name), "--fail-on", "nope"]).exit_code == 2
    )
    r = runner.invoke(
        app, ["report", str(run_json), "--import-garak", str(tmp_path / "missing.jsonl")]
    )
    assert r.exit_code == 1 and "Cannot import" in r.output
    r = runner.invoke(app, ["gate", str(tmp_path / "missing.json")])
    assert r.exit_code == 1 and "Cannot read" in r.output

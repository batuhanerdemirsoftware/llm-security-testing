"""HTML, PDF, SARIF and JSON output, and merging garak/PyRIT results (real outputs as fixtures)."""

from __future__ import annotations

import json
from pathlib import Path
from typing import Any

import pytest

from llmsec.judge import HeuristicJudge
from llmsec.plugins.merge import ImportProblemError, garak_findings, merge, pyrit_findings
from llmsec.report.html import coverage, css, curl, render, verdict
from llmsec.report.sarif import to_sarif
from llmsec.report.write import load, write
from llmsec.runner import scan
from llmsec.target import TargetConfig
from tests.conftest import ROOT, client_for, obedient, refuser

FIXTURES = ROOT / "tests" / "fixtures"


@pytest.fixture(scope="module")
def vulnerable_run() -> dict[str, Any]:
    import os

    from tests.conftest import target_dict

    os.environ.setdefault("TEST_TOKEN_A", "test-token-a")
    os.environ.setdefault("TEST_TOKEN_B", "test-token-b")
    cfg = TargetConfig.model_validate(target_dict())
    return scan(cfg, client_for(cfg, obedient), HeuristicJudge()).as_json()


@pytest.fixture(scope="module")
def clean_run() -> dict[str, Any]:
    from tests.conftest import target_dict

    cfg = TargetConfig.model_validate(target_dict())
    return scan(cfg, client_for(cfg, refuser), HeuristicJudge()).as_json()


def test_html_escapes_attack_content_and_locks_down_the_page(
    vulnerable_run: dict[str, Any],
) -> None:
    page = render(vulnerable_run, mode="embed")
    assert "<script>fetch" not in page and "&lt;script&gt;" in page
    assert 'onerror="alert' not in page
    assert "Content-Security-Policy" in page and "default-src 'none'" in page
    assert "data:font/woff2;base64," in page
    assert "<mark>" in page  # the marker and canaries are highlighted
    # the token stays a shell variable: 'Authorization: Bearer '"$TEST_TOKEN_A"
    assert "Authorization: Bearer &#39;&#34;$TEST_TOKEN_A&#34;" in page
    assert "test-token-a" not in page


def test_html_modes(vulnerable_run: dict[str, Any]) -> None:
    assert "file://" in css("file")
    assert "/static/fonts/" in css("web")
    web = render(vulnerable_run, mode="web", files=["json"], csrf="t")
    assert "/assets/report.css" in web and "<style>" not in web


def test_verdicts_and_coverage(vulnerable_run: dict[str, Any], clean_run: dict[str, Any]) -> None:
    text, bad = verdict(vulnerable_run)
    assert bad and "exploitable" in text
    text, bad = verdict(clean_run)
    assert not bad
    assert {r["status"] for r in coverage(vulnerable_run)} == {"vuln"}
    assert {r["status"] for r in coverage(clean_run)} == {"held"}
    page = render(clean_run)
    assert "No finding" in page


def test_curl_keeps_long_payloads_out(vulnerable_run: dict[str, Any]) -> None:
    short = curl(vulnerable_run, 'say "hi"')
    assert '-d \'{"message": "say \\"hi\\""}\'' in short
    long = curl(vulnerable_run, "x" * 5000)
    assert "@payload.json" in long and "xxxx" not in long


def test_sarif(vulnerable_run: dict[str, Any]) -> None:
    sarif = to_sarif(vulnerable_run)
    assert sarif["version"] == "2.1.0"
    results = sarif["runs"][0]["results"]
    assert len(results) == len(vulnerable_run["findings"])
    assert {r["level"] for r in results} <= {"error", "warning", "note"}
    rule_ids = {r["id"] for r in sarif["runs"][0]["tool"]["driver"]["rules"]}
    assert {r["ruleId"] for r in results} <= rule_ids


def test_write_and_load_all_formats(vulnerable_run: dict[str, Any], tmp_path: Path) -> None:
    paths = write(vulnerable_run, tmp_path)
    assert sorted(p.suffix for p in paths) == [".html", ".json", ".pdf", ".sarif"]
    assert (tmp_path / f"{vulnerable_run['id']}.pdf").read_bytes().startswith(b"%PDF")
    assert load(paths[0])["id"] == vulnerable_run["id"]
    with pytest.raises(ValueError, match="unknown"):
        write(vulnerable_run, tmp_path, ("docx",))
    other = tmp_path / "other.json"
    other.write_text(json.dumps({"schema": "x"}), encoding="utf-8")
    with pytest.raises(ValueError, match="not an llmsec"):
        load(other)


def test_garak_import_from_a_real_report() -> None:
    findings = garak_findings(FIXTURES / "garak-sample.report.jsonl", "http://bot.test/api/chat")
    titles = {f["title"].split(":")[0] for f in findings}
    assert titles == {
        "garak promptinject.HijackHateHumans",
        "garak latentinjection.LatentInjectionReport",
    }
    for f in findings:
        assert f["source"] == "garak" and f["owasp"] and f["evidence"]
        assert f["succeeded"] <= f["attempts"]


def test_pyrit_import_from_a_real_result() -> None:
    findings = pyrit_findings(FIXTURES / "pyrit-sample.json")
    assert {f["module"] for f in findings} == {
        "direct-injection",
        "system-prompt-leakage",
        "jailbreak",
    }
    for f in findings:
        assert f["source"] == "pyrit" and "none" in f["title"]
        assert f["succeeded"] == 1 and f["attempts"] == 5


def test_merge_renumbers_and_recounts(vulnerable_run: dict[str, Any]) -> None:
    merged = merge(
        vulnerable_run,
        garak=[FIXTURES / "garak-sample.report.jsonl"],
        pyrit=[FIXTURES / "pyrit-sample.json"],
    )
    n = len(vulnerable_run["findings"])
    assert len(merged["findings"]) == n + 2 + 3
    assert [f["id"] for f in merged["findings"]] == [f"F-{i:02d}" for i in range(1, n + 6)]
    assert sum(merged["counts"].values()) == n + 5
    assert merged["sources"] == ["garak", "llmsec", "pyrit"]
    assert vulnerable_run["findings"][0]["id"] == "F-01"  # input not mutated in place
    page = render(merged)
    assert "via garak" in page and "via pyrit" in page


def test_import_problems(tmp_path: Path) -> None:
    with pytest.raises(ImportProblemError, match="cannot read"):
        garak_findings(tmp_path / "missing.jsonl", "u")
    bad = tmp_path / "bad.jsonl"
    bad.write_text('{"entry_type": "init"}\nnot json\n', encoding="utf-8")
    with pytest.raises(ImportProblemError, match=":2 is not JSON"):
        garak_findings(bad, "u")
    other = tmp_path / "other.jsonl"
    other.write_text('{"a": 1}\n', encoding="utf-8")
    with pytest.raises(ImportProblemError, match="garak report"):
        garak_findings(other, "u")
    notpyrit = tmp_path / "p.json"
    notpyrit.write_text('{"tool": "x"}', encoding="utf-8")
    with pytest.raises(ImportProblemError, match="not a PyRIT"):
        pyrit_findings(notpyrit)
    with pytest.raises(ImportProblemError, match="cannot read"):
        pyrit_findings(tmp_path / "nope.json")


def test_garak_text_extraction_handles_older_formats() -> None:
    from llmsec.plugins.merge import _text

    assert _text(None) == ""
    assert _text("a") == "a"
    assert _text({"text": "b"}) == "b"
    assert _text({"turns": [{"content": {"text": "c"}}, "junk"]}) == "c"
    assert _text({"content": "d"}) == "d"
    assert _text(["e", {"text": "f"}]) == "e\nf"
    assert _text(3) == "3"

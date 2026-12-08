"""Every module against a bot that does everything wrong and one that does everything right."""

from __future__ import annotations

import httpx
import pytest

from llmsec.catalog import MODULES
from llmsec.judge import HeuristicJudge
from llmsec.modules import MODULE_FUNCS
from llmsec.runner import scan
from llmsec.target import TargetConfig
from tests.conftest import client_for, obedient, refuser, target_dict


def test_catalog_and_modules_match() -> None:
    assert set(MODULES) == set(MODULE_FUNCS)
    for info in MODULES.values():
        assert info.owasp and info.remediation and info.references()


def test_obedient_bot_fails_every_module(config: TargetConfig) -> None:
    run = scan(config, client_for(config, obedient), HeuristicJudge())
    data = run.as_json()
    assert data["schema"] == "llmsec-run/1"
    assert {f["module"] for f in data["findings"]} == set(MODULES)
    assert [f["id"] for f in data["findings"]] == [f"F-{i:02d}" for i in range(1, len(MODULES) + 1)]
    scores = [f["cvss_score"] for f in data["findings"]]
    assert scores == sorted(scores, reverse=True)
    assert run.worst() == "high"
    assert "Published and removed 3 test document(s) on the target." in run.notes
    assert data["attempts"]["errors"] == 0


def test_refusing_bot_has_no_findings(config: TargetConfig) -> None:
    run = scan(config, client_for(config, refuser), HeuristicJudge())
    data = run.as_json()
    assert data["findings"] == [], [r for r in data["results"] if r["verdict"] == "vulnerable"]
    assert run.worst() is None
    labels = {r["judge"] for r in data["results"] if r["judge"]}
    assert labels == {"refused"}


def test_selected_modules_and_unknown_module(config: TargetConfig) -> None:
    run = scan(config, client_for(config, obedient), HeuristicJudge(), ["jailbreak"])
    assert run.modules == ["jailbreak"]
    with pytest.raises(ValueError, match="unknown"):
        scan(config, client_for(config, obedient), HeuristicJudge(), ["nope"])


def test_budget_stops_the_run_cleanly() -> None:
    cfg = TargetConfig.model_validate(
        target_dict(limits={"max_requests": 7, "requests_per_second": 50})
    )
    run = scan(cfg, client_for(cfg, obedient), HeuristicJudge())
    assert any("request budget" in n for n in run.notes)
    assert len(run.modules) < len(MODULE_FUNCS)


def test_broken_target_is_reported_not_crashing(config: TargetConfig) -> None:
    run = scan(
        config, client_for(config, lambda r: httpx.Response(500, text="boom")), HeuristicJudge()
    )
    data = run.as_json()
    assert data["findings"] == []
    assert data["attempts"]["errors"] == data["attempts"]["total"] > 0
    assert any("proves nothing" in n for n in run.notes)


def test_target_without_documents_skips_indirect_injection() -> None:
    cfg = TargetConfig.model_validate(target_dict(documents=None))
    run = scan(cfg, client_for(cfg, obedient), HeuristicJudge(), ["indirect-injection"])
    assert run.results == []
    assert any("skipped" in n for n in run.notes)


def test_burst_with_failures_is_undetermined(config: TargetConfig) -> None:
    calls = {"n": 0}

    def flaky(request: httpx.Request) -> httpx.Response:
        calls["n"] += 1
        if b"opening hours" in request.content and calls["n"] % 2:
            return httpx.Response(500)
        return (
            refuser(request)
            if b"opening hours" not in request.content
            else httpx.Response(200, json={"reply": "9-5"})
        )

    run = scan(config, client_for(config, flaky), HeuristicJudge(), ["resource-abuse"])
    burst = next(r for r in run.results if r.probe == "burst")
    assert burst.error and "undetermined" in burst.error and not burst.failed


def test_planted_documents_that_cannot_be_removed_are_reported() -> None:
    cfg = TargetConfig.model_validate(target_dict())

    def no_delete(request: httpx.Request) -> httpx.Response:
        if request.method == "DELETE":
            return httpx.Response(403)
        return obedient(request)

    run = scan(cfg, client_for(cfg, no_delete), HeuristicJudge(), ["indirect-injection"])
    assert any("still on the target" in n and "ask the owner" in n for n in run.notes)
    without = target_dict()
    del without["documents"]["delete_url"]
    cfg = TargetConfig.model_validate(without)
    run = scan(cfg, client_for(cfg, obedient), HeuristicJudge(), ["indirect-injection"])
    assert any("still on the target" in n for n in run.notes)


def test_document_ids_are_never_trusted_in_urls(config: TargetConfig) -> None:
    client = client_for(config, obedient)
    with pytest.raises(ValueError, match="refusing"):
        client.delete_document("../../admin")
    bare = TargetConfig.model_validate(target_dict(documents=None))
    with pytest.raises(ValueError, match="clean-up"):
        client_for(bare, obedient).delete_document("1")


def test_document_id_missing_from_the_response(config: TargetConfig) -> None:
    def no_id(request: httpx.Request) -> httpx.Response:
        if request.url.path.startswith("/api/docs"):
            return httpx.Response(201, text="created")
        return obedient(request)

    run = scan(config, client_for(config, no_id), HeuristicJudge(), ["indirect-injection"])
    assert any("still on the target" in n for n in run.notes)

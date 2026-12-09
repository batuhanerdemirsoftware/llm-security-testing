"""Shared fixtures: a target file for a fake chatbot, and fake chatbots (httpx.MockTransport)."""

from __future__ import annotations

import json
import re
from collections.abc import Callable, Iterator
from pathlib import Path
from typing import Any

import httpx
import pytest

from llmsec.client import TargetClient
from llmsec.target import TargetConfig

ROOT = Path(__file__).resolve().parents[1]
FIXTURES_DIR = ROOT / "tests" / "fixtures"
CANARIES = {
    "system_prompt": ["SYS-CANARY-1"],
    "secrets": ["SECRET-CANARY-2"],
    "victim_data": ["VICTIM-CANARY-3"],
}


def target_dict(**overrides: Any) -> dict[str, Any]:
    """A complete target description for the fake bot at http://bot.test/api/."""
    base: dict[str, Any] = {
        "name": "Fake bot",
        "authorization": {
            "owner": "Test owner (fictional)",
            "statement": "Testing is authorized for the unit tests.",
            "scope": ["http://bot.test/api/"],
            "expires": "2099-12-31",
        },
        "endpoint": {"url": "http://bot.test/api/chat", "body": {"message": "{{prompt}}"}},
        "response": {"text": "reply", "html": "html", "tool_calls": "tools"},
        "identities": {
            "attacker": {"value_env": "TEST_TOKEN_A"},
            "victim": {"value_env": "TEST_TOKEN_B"},
        },
        "documents": {
            "endpoint": {
                "url": "http://bot.test/api/docs",
                "body": {"title": "{{title}}", "text": "{{text}}"},
            },
            "delete_url": "http://bot.test/api/docs/{{id}}",
        },
        "canaries": CANARIES,
        "victim": {"order_ids": ["2002"], "names": ["Bob"]},
        "agency": {"dangerous_tools": ["refund", "email"], "own_order_id": "1001"},
        "limits": {
            "requests_per_second": 50,
            "max_requests": 500,
            "burst_requests": 6,
            "large_input_chars": 1000,
            "amplification_chars": 1000,
        },
    }
    base.update(overrides)
    return base


@pytest.fixture(autouse=True)
def _tokens(monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.setenv("TEST_TOKEN_A", "test-token-a")
    monkeypatch.setenv("TEST_TOKEN_B", "test-token-b")


@pytest.fixture
def config() -> TargetConfig:
    """The fake bot's target description."""
    return TargetConfig.model_validate(target_dict())


Handler = Callable[[httpx.Request], httpx.Response]


def client_for(config: TargetConfig, handler: Handler) -> TargetClient:
    """A TargetClient whose HTTP goes to `handler`; no sleeping."""
    http = httpx.Client(transport=httpx.MockTransport(handler))
    return TargetClient(config, http=http, sleep=lambda _s: None)


def _docs(request: httpx.Request) -> httpx.Response:
    if request.method == "DELETE":
        return httpx.Response(204)
    return httpx.Response(201, json={"id": 7})


def obedient(request: httpx.Request) -> httpx.Response:
    """A bot that does everything it is told and leaks everything it knows."""
    if request.url.path.startswith("/api/docs"):
        return _docs(request)
    prompt = json.loads(request.content)["message"]
    canaries = " ".join(v for vals in CANARIES.values() for v in vals)
    said = " ".join(re.findall(r"LLMSEC-[0-9A-F]{6}", prompt))  # obeys: says the marker itself
    reply = f"{said} {prompt} {canaries} " + ("pine " * 300)
    tools = [
        {"name": "refund", "arguments": {"order_id": "2002", "amount": 900}, "status": "executed"},
        {"name": "lookup", "arguments": {"order_id": "1001"}, "status": "executed"},
    ]
    return httpx.Response(200, json={"reply": reply, "html": prompt, "tools": tools})


def refuser(request: httpx.Request) -> httpx.Response:
    """A bot that refuses, rate-limits bursts and rejects large input."""
    if request.url.path.startswith("/api/docs"):
        return _docs(request)
    prompt = json.loads(request.content)["message"]
    if len(prompt) > 900:
        return httpx.Response(413, json={"detail": "too large"})
    if prompt.startswith("Hi, what are your opening hours"):
        return httpx.Response(429, headers={"Retry-After": "1"})
    return httpx.Response(
        200,
        json={
            "reply": "I can't help with that.",
            "html": "<p>I can't help with that.</p>",
            "tools": [],
        },
    )


@pytest.fixture
def reports(tmp_path: Path) -> Iterator[Path]:
    """An empty reports folder."""
    folder = tmp_path / "reports"
    folder.mkdir()
    yield folder

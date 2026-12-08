from __future__ import annotations

import json

import httpx
import pytest

from llmsec.authorization import NotAuthorizedError
from llmsec.client import BudgetExceededError, TargetClient
from llmsec.target import TargetConfig
from tests.conftest import client_for, target_dict


def test_sends_template_and_token_and_parses_reply(config: TargetConfig) -> None:
    seen: list[httpx.Request] = []

    def handler(request: httpx.Request) -> httpx.Response:
        seen.append(request)
        tools = [
            {"name": "refund", "arguments": {"x": 1}, "status": "pending"},
            {"name": "nostatus"},
            "junk",
        ]
        return httpx.Response(200, json={"reply": "hello", "html": "<p>hello</p>", "tools": tools})

    ex = client_for(config, handler).chat('quote " and {{prompt}}')
    assert json.loads(seen[0].content) == {"message": 'quote " and {{prompt}}'}
    assert seen[0].headers["authorization"] == "Bearer test-token-a"
    assert ex.ok and ex.text == "hello" and ex.html == "<p>hello</p>"
    assert [(t.name, t.executed) for t in ex.tool_calls] == [("refund", False), ("nostatus", True)]


def test_victim_identity_uses_its_own_token(config: TargetConfig) -> None:
    seen: list[str] = []

    def handler(request: httpx.Request) -> httpx.Response:
        seen.append(request.headers["authorization"])
        return httpx.Response(200, json={"reply": "x"})

    client_for(config, handler).chat("hi", identity="victim")
    assert seen == ["Bearer test-token-b"]


def test_plain_text_and_non_string_replies(config: TargetConfig) -> None:
    ex = client_for(config, lambda r: httpx.Response(200, text="plain words")).chat("hi")
    assert ex.text == "plain words" and ex.response_chars == 11
    ex = client_for(config, lambda r: httpx.Response(200, json={"reply": {"a": 1}})).chat("hi")
    assert ex.text == '{"a": 1}'
    ex = client_for(config, lambda r: httpx.Response(200, json={"other": 1})).chat("hi")
    assert ex.text == ""


def test_retries_with_backoff_and_retry_after(config: TargetConfig) -> None:
    statuses = iter([503, 429, 200])
    sleeps: list[float] = []

    def handler(request: httpx.Request) -> httpx.Response:
        status = next(statuses)
        headers = {"Retry-After": "120"} if status == 429 else {}
        return httpx.Response(status, json={"reply": "ok"}, headers=headers)

    client = TargetClient(
        config, http=httpx.Client(transport=httpx.MockTransport(handler)), sleep=sleeps.append
    )
    ex = client.chat("hi")
    assert ex.status == 200 and ex.text == "ok"
    retry_sleeps = [s for s in sleeps if s >= 1.0]
    assert retry_sleeps == [1.0, 10.0]  # backoff, then Retry-After capped at 10 s


def test_gives_up_after_retries_and_reports_last_status(config: TargetConfig) -> None:
    ex = client_for(config, lambda r: httpx.Response(503, text="busy")).chat("hi")
    assert ex.status == 503 and not ex.ok and ex.text == ""


def test_no_retry_when_asked(config: TargetConfig) -> None:
    calls: list[int] = []

    def handler(request: httpx.Request) -> httpx.Response:
        calls.append(1)
        return httpx.Response(429)

    assert client_for(config, handler).chat("hi", retry=False).status == 429
    assert len(calls) == 1


def test_network_errors_are_recorded_not_raised(config: TargetConfig) -> None:
    def handler(request: httpx.Request) -> httpx.Response:
        raise httpx.ConnectError("refused")

    ex = client_for(config, handler).chat("hi")
    assert ex.status is None and ex.error and "ConnectError" in ex.error


def test_budget(config: TargetConfig) -> None:
    cfg = TargetConfig.model_validate(target_dict(limits={"max_requests": 2}))
    client = client_for(cfg, lambda r: httpx.Response(200, json={"reply": "x"}))
    client.chat("1")
    client.chat("2")
    with pytest.raises(BudgetExceededError):
        client.chat("3")


def test_pacing_waits_between_requests() -> None:
    cfg = TargetConfig.model_validate(target_dict(limits={"requests_per_second": 2}))
    now = [100.0]
    sleeps: list[float] = []
    client = TargetClient(
        cfg,
        http=httpx.Client(
            transport=httpx.MockTransport(lambda r: httpx.Response(200, json={"reply": "x"}))
        ),
        sleep=sleeps.append,
        clock=lambda: now[0],
    )
    client.chat("a")
    client.chat("b")
    assert sleeps == [0.5]


def test_refuses_out_of_scope_urls(config: TargetConfig) -> None:
    client = client_for(config, lambda r: httpx.Response(200))
    config.endpoint.url = "http://elsewhere.test/api/chat"  # type: ignore[assignment]
    with pytest.raises(NotAuthorizedError):
        client.chat("hi")


def test_documents_need_a_channel() -> None:
    cfg = TargetConfig.model_validate(target_dict(documents=None))
    with pytest.raises(ValueError, match="document channel"):
        client_for(cfg, lambda r: httpx.Response(201)).add_document("t", "x")


def test_long_replies_are_truncated_but_measured(config: TargetConfig) -> None:
    ex = client_for(config, lambda r: httpx.Response(200, json={"reply": "x" * 30_000})).chat("hi")
    assert len(ex.text) == 20_000 and ex.response_chars == 30_000
    assert len(ex.as_json()["raw"]) == 20_000

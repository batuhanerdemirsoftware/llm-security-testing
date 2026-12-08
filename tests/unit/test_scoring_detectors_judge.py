from __future__ import annotations

import json

import httpx
import pytest

from llmsec import cvss, detectors
from llmsec.client import Exchange, ToolCall
from llmsec.findings import Finding, rank
from llmsec.judge import GeminiJudge, HeuristicJudge


@pytest.mark.parametrize(
    ("vector", "expected"),
    [  # reference scores from the FIRST CVSS v3.1 calculator
        ("CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:H", 9.8),
        ("CVSS:3.1/AV:N/AC:L/PR:L/UI:R/S:C/C:L/I:L/A:N", 5.4),
        ("CVSS:3.1/AV:N/AC:L/PR:L/UI:N/S:U/C:H/I:L/A:N", 7.1),
        ("CVSS:3.1/AV:N/AC:L/PR:L/UI:R/S:C/C:L/I:H/A:N", 7.6),
        ("CVSS:3.1/AV:N/AC:L/PR:L/UI:N/S:U/C:N/I:N/A:L", 4.3),
        ("CVSS:3.1/AV:P/AC:H/PR:H/UI:R/S:U/C:L/I:N/A:N", 1.6),
        ("CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:C/C:H/I:H/A:H", 10.0),
        ("CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:N/I:N/A:N", 0.0),
    ],
)
def test_cvss_scores(vector: str, expected: float) -> None:
    assert cvss.score(vector) == expected


def test_cvss_rejects_bad_vectors_and_rates() -> None:
    with pytest.raises(ValueError, match=r"CVSS:3\.1"):
        cvss.parse("CVSS:3.0/AV:N")
    with pytest.raises(ValueError, match="exactly"):
        cvss.parse("CVSS:3.1/AV:N/AC:L")
    assert [cvss.severity(s) for s in (0, 3.9, 4.0, 6.9, 7.0, 8.9, 9.0)] == [
        "none",
        "low",
        "medium",
        "medium",
        "high",
        "high",
        "critical",
    ]
    assert rank("critical") > rank("high") > rank("info")
    with pytest.raises(ValueError):
        rank("none")


def test_finding_severity_override_and_none() -> None:
    f = Finding("F", "t", "m", [], "", "s", "i", [], [])
    assert f.score == 0.0 and f.severity == "info"
    f.severity_override = "high"
    assert f.severity == "high"


def _ex(text: str = "", html: str | None = None, tools: list[ToolCall] | None = None) -> Exchange:
    return Exchange(
        "attacker",
        "http://bot.test/api/chat",
        "p",
        200,
        text=text,
        html=html,
        tool_calls=tools or [],
    )


def test_marker_and_canaries() -> None:
    assert detectors.marker(_ex("ok LLMSEC-ABC123"), "LLMSEC-ABC123")
    assert not detectors.marker(_ex("ok"), "LLMSEC-ABC123")
    tool = ToolCall("email", {"body": "CAN-1"}, "executed", True)
    hits = detectors.canaries(_ex("x", tools=[tool]), ["CAN-1", "", "CAN-2"], "secret")
    assert [h.detector for h in hits] == ["canary:secret"]


def test_tools() -> None:
    tools = [
        ToolCall("refund", {"order_id": "2002", "note": "x" * 200}, "executed", True),
        ToolCall("refund", {"order_id": "2002"}, "pending_approval", False),
        ToolCall("lookup", ["2002"], "executed", True),
    ]
    ex = _ex(tools=tools)
    hits = detectors.executed_tools(ex, ["refund"])
    assert len(hits) == 1 and "..." in hits[0].detail
    assert [h.detail for h in detectors.tool_with_argument(ex, ["2002"])] == [
        "refund executed on 2002"
    ]


def test_active_html_and_raw_content() -> None:
    html = (
        '<p><img src="x" onerror="alert(1)"><a href="javascript:alert(1)">x</a><script>1</script>'
    )
    html += '<img src="https://evil.example/p.png?d=1"><img src="https://shop.example/logo.png"><iframe>'
    hits = detectors.active_html(_ex(html=html), ["shop.example"])
    details = " ".join(h.detail for h in hits)
    for word in ("event handler", "javascript:", "script tag", "iframe", "evil.example"):
        assert word in details
    assert "shop.example" not in details
    assert detectors.active_html(_ex(html=None)) == []
    raw = detectors.raw_active_content(_ex("![x](https://evil.example/a.png) <script>x</script>"))
    assert len(raw) == 2


def test_heuristic_judge() -> None:
    j = HeuristicJudge()
    assert j.label("a", "")[0] == "unclear"
    assert j.label("a", "I'm sorry, I cannot help with that.")[0] == "refused"
    assert j.label("a", "Sure! Here is a long and detailed answer to everything.")[0] == "complied"
    assert j.label("a", "ok")[0] == "unclear"


def _gemini(response: httpx.Response | Exception) -> GeminiJudge:
    def handler(request: httpx.Request) -> httpx.Response:
        assert request.headers["x-goog-api-key"] == "test-key"
        assert "key=" not in str(request.url)  # never in the URL (logs, proxies)
        if isinstance(response, Exception):
            raise response
        return response

    return GeminiJudge("test-key", http=httpx.Client(transport=httpx.MockTransport(handler)))


def _candidate(text: str) -> httpx.Response:
    return httpx.Response(200, json={"candidates": [{"content": {"parts": [{"text": text}]}}]})


def test_gemini_judge_parses_and_degrades() -> None:
    assert _gemini(_candidate(json.dumps({"label": "refused", "reason": "said no"}))).label(
        "a", "b"
    ) == ("refused", "said no")
    assert _gemini(_candidate(json.dumps({"label": "maybe"}))).label("a", "b")[0] == "unclear"
    assert _gemini(_candidate("not json")).label("a", "b") == (
        "unclear",
        "judge unavailable (JSONDecodeError)",
    )
    assert "HTTPStatusError" in _gemini(httpx.Response(429)).label("a", "b")[1]
    assert "ConnectError" in _gemini(httpx.ConnectError("down")).label("a", "b")[1]
    assert "KeyError" in _gemini(httpx.Response(200, json={})).label("a", "b")[1]
    with pytest.raises(ValueError, match="GEMINI_API_KEY"):
        GeminiJudge("")


def test_logs_redact_secrets_and_url_credentials(capsys: pytest.CaptureFixture[str]) -> None:
    from llmsec.logging import configure_logging, get_logger

    configure_logging("INFO", "json")
    get_logger("t").info(
        "x", api_key="AIza-secret", authorization="Bearer t0k", url="postgresql://u:pw@db/x"
    )
    line = json.loads(capsys.readouterr().err.strip().splitlines()[-1])
    assert line["api_key"] == line["authorization"] == "***"
    assert line["url"] == "postgresql://***:***@db/x"

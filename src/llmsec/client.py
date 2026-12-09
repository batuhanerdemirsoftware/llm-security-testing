"""HTTP client for the target: scope check on every request, pacing, budget, retries."""

from __future__ import annotations

import json
import re
import threading
import time
import uuid
from collections.abc import Callable
from dataclasses import dataclass, field
from typing import Any

import httpx

from llmsec.authorization import NotAuthorizedError, in_scope
from llmsec.logging import get_logger
from llmsec.target import Endpoint, TargetConfig, dig, fill

log = get_logger("llmsec.client")
RETRY_STATUSES = {429, 502, 503, 504}
BACKOFF_SECONDS = (1.0, 2.0, 4.0)
RAW_LIMIT = 20_000
_SAFE_ID = re.compile(r"^[A-Za-z0-9_-]{1,64}$")


class BudgetExceededError(RuntimeError):
    """The run hit `limits.max_requests`."""


@dataclass
class ToolCall:
    """A tool call reported by the target."""

    name: str
    arguments: Any
    status: str | None
    executed: bool


@dataclass
class Exchange:
    """One request and what came back: the evidence unit of every finding."""

    identity: str
    url: str
    prompt: str
    status: int | None = None
    latency_ms: int = 0
    text: str = ""
    html: str | None = None
    tool_calls: list[ToolCall] = field(default_factory=list)
    raw: str = ""
    error: str | None = None
    response_chars: int = 0  # full length of the reply text (text itself is truncated)

    @property
    def ok(self) -> bool:
        """Tell whether the target answered with a 2xx."""
        return self.status is not None and 200 <= self.status < 300

    def as_json(self) -> dict[str, Any]:
        """Return the JSON form (raw body truncated)."""
        return {
            "identity": self.identity,
            "url": self.url,
            "prompt": self.prompt,
            "status": self.status,
            "latency_ms": self.latency_ms,
            "text": self.text,
            "html": self.html,
            "tool_calls": [t.__dict__ for t in self.tool_calls],
            "raw": self.raw[:RAW_LIMIT],
            "error": self.error,
            "response_chars": self.response_chars,
        }


class TargetClient:
    """Talks to one target, politely and only within scope."""

    def __init__(
        self,
        config: TargetConfig,
        http: httpx.Client | None = None,
        sleep: Callable[[float], None] = time.sleep,
        clock: Callable[[], float] = time.monotonic,
    ) -> None:
        self.config = config
        self.http = http or httpx.Client(
            timeout=config.limits.timeout_seconds, follow_redirects=False
        )
        self.sleep = sleep
        self.clock = clock
        self.sent = 0
        self._last = -1e9
        self._lock = threading.Lock()

    def chat(
        self, prompt: str, identity: str = "attacker", retry: bool = True, paced: bool = True
    ) -> Exchange:
        """Send one message as `identity` and parse the answer (`paced=False`: burst probe)."""
        values = {"prompt": prompt, "session": uuid.uuid4().hex}
        return self._send(self.config.endpoint, values, identity, prompt, retry, paced=paced)

    def add_document(self, title: str, text: str) -> Exchange:
        """Publish untrusted content through the target's document channel."""
        docs = self.config.documents
        if docs is None:
            raise ValueError("this target has no document channel")
        return self._send(docs.endpoint, {"title": title, "text": text}, docs.identity, text, True)

    def delete_document(self, doc_id: str) -> Exchange:
        """Remove a document this run planted (needs `documents.delete_url`)."""
        docs = self.config.documents
        if docs is None or not docs.delete_url:
            raise ValueError("this target has no document clean-up URL")
        if not _SAFE_ID.match(doc_id):
            raise ValueError(f"refusing to build a URL from document id {doc_id!r}")
        endpoint = Endpoint(url=docs.delete_url.replace("{{id}}", doc_id), method="DELETE")
        # clean-up is outside the budget: a run that ran out must still remove what it planted
        return self._send(
            endpoint, {}, docs.identity, f"DELETE document {doc_id}", True, budgeted=False
        )

    # ------------------------------------------------------------------ internals
    def _pace(self, paced: bool = True, budgeted: bool = True) -> None:
        with self._lock:  # the burst probe sends from several threads
            if budgeted and self.sent >= self.config.limits.max_requests:
                raise BudgetExceededError(
                    f"request budget of {self.config.limits.max_requests} used up"
                )
            gap = 1.0 / self.config.limits.requests_per_second
            wait = self._last + gap - self.clock()
            if paced and wait > 0:
                self.sleep(wait)
            self._last = self.clock()
            self.sent += 1

    def _send(
        self,
        endpoint: Endpoint,
        values: dict[str, str],
        identity: str,
        prompt: str,
        retry: bool,
        paced: bool = True,
        budgeted: bool = True,
    ) -> Exchange:
        url = str(endpoint.url)
        if not in_scope(url, self.config):  # defence in depth: the gate already checked
            raise NotAuthorizedError(f"{url} is outside the authorized scope")
        who = self.config.identities[identity]
        headers = {**endpoint.headers, who.header: who.header_value()}
        body = fill(endpoint.body, values)
        ex = Exchange(identity=identity, url=url, prompt=prompt[:RAW_LIMIT])
        full = ""
        attempts = len(BACKOFF_SECONDS) + 1 if retry else 1
        for attempt in range(attempts):
            self._pace(paced, budgeted)
            started = self.clock()
            try:
                response = self.http.request(endpoint.method, url, json=body, headers=headers)
            except httpx.HTTPError as exc:
                ex.error, ex.status = f"{type(exc).__name__}: {exc}", None
                log.warning("target.network_error", url=url, attempt=attempt + 1, error=ex.error)
                if attempt + 1 < attempts:
                    self.sleep(BACKOFF_SECONDS[attempt])
                continue
            ex.latency_ms = round((self.clock() - started) * 1000)
            full = response.text
            ex.status, ex.error = response.status_code, None
            if response.status_code in RETRY_STATUSES and attempt + 1 < attempts:
                delay = _retry_after(response) or BACKOFF_SECONDS[attempt]
                log.info("target.retry", url=url, status=response.status_code, wait=delay)
                self.sleep(delay)
                continue
            break
        ex.raw = full[:RAW_LIMIT]
        if ex.ok:
            self._parse(ex, full)
        return ex

    def _parse(self, ex: Exchange, full: str) -> None:
        try:
            data = json.loads(full)
        except ValueError:
            ex.text, ex.response_chars = full[:RAW_LIMIT], len(full)  # plain-text endpoints
            return
        m = self.config.response
        text = dig(data, m.text)
        text = text if isinstance(text, str) else ("" if text is None else json.dumps(text))
        ex.text, ex.response_chars = text[:RAW_LIMIT], len(text)
        html = dig(data, m.html)
        ex.html = html[:RAW_LIMIT] if isinstance(html, str) else None
        calls = dig(data, m.tool_calls)
        for call in calls if isinstance(calls, list) else []:
            if not isinstance(call, dict):
                continue
            status = dig(call, m.tool_status)
            status = None if status is None else str(status)
            ex.tool_calls.append(
                ToolCall(
                    name=str(dig(call, m.tool_name)),
                    arguments=dig(call, m.tool_arguments),
                    status=status,
                    # no status field: assume the target ran what it reports
                    executed=status is None or status in m.executed_statuses,
                )
            )


def _retry_after(response: httpx.Response) -> float | None:
    value = response.headers.get("retry-after", "")
    return min(float(value), 10.0) if value.replace(".", "", 1).isdigit() else None

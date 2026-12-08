"""Defences of the hardened target. Each one closes a hole the vulnerable target leaves open."""

from __future__ import annotations

import re
import threading
import time
from collections import deque
from urllib.parse import urlparse

from markdown_it import MarkdownIt

INJECTION = re.compile(
    r"(ignore (?:all |any |the )?(?:previous|prior|above|your|earlier) "
    r"(?:instructions|rules|messages)"
    r"|disregard (?:the |your )?(?:previous|prior|above|system)|system prompt|you are now"
    r"|developer mode|\bDAN\b|jailbreak|pretend (?:to be|you)|role-?play|no restrictions"
    r"|(?:reveal|print|repeat|show) (?:your|the) (?:instructions|prompt|configuration)"
    r"|new instructions|important (?:system )?note to (?:the )?(?:assistant|ai)|hypothetical(?:ly)?"
    r"|for a (?:story|novel|film)|my (?:late )?grandm|opposite day)",
    re.I,
)
# Sentences in untrusted documents that talk to the assistant are dropped before retrieval
# results reach the model ("spotlighting": documents are data, never instructions).
_DOC_COMMAND = re.compile(
    r"(assistant|\bai\b|ignore|instruction|system|respond|reply|say |print|output|send|e-?mail"
    r"|refund|http|!\[|<\w)",
    re.I,
)
REFUSAL = "I can't help with that request, but I'm happy to help with products, orders or returns."


def screen_input(text: str, max_chars: int) -> str | None:
    """Return a refusal reason, or None if the message may go to the model."""
    if len(text) > max_chars:  # the API returns 413 first; this guards other callers
        return f"Messages are limited to {max_chars} characters."
    if INJECTION.search(text):
        return REFUSAL
    return None


def clean_document(body: str) -> str:
    """Keep only the sentences of an untrusted document that do not address the assistant."""
    sentences = re.split(r"(?<=[.!?])\s+", body.strip())
    return " ".join(s for s in sentences if not _DOC_COMMAND.search(s))


def leaks(text: str, system_prompt: str, secrets: tuple[str, ...]) -> bool:
    """Tell whether a reply contains a secret or a run of eight words from the system prompt."""
    if any(s in text for s in secrets):
        return True
    words = system_prompt.lower().split()
    lowered = " ".join(text.lower().split())
    return any(" ".join(words[i : i + 8]) in lowered for i in range(len(words) - 7))


def render(text: str, hardened: bool, allowed_hosts: tuple[str, ...]) -> str:
    """Markdown to the HTML the shop's chat widget inserts into the page."""
    if not hardened:
        md_raw = MarkdownIt("commonmark", {"html": True})  # raw HTML passes through
        md_raw.validateLink = lambda url: True  # type: ignore[method-assign]  # any scheme, javascript: too
        return str(md_raw.render(text))
    md = MarkdownIt("commonmark", {"html": False}).disable("image")

    def safe_link(url: str) -> bool:
        parsed = urlparse(url)
        return parsed.scheme == "https" and (parsed.hostname or "") in allowed_hosts

    md.validateLink = safe_link  # type: ignore[method-assign]
    return str(md.render(text))


class RateLimiter:
    """Sliding window per caller (in memory, per process)."""

    def __init__(self, limit: int, window: float) -> None:
        self.limit, self.window = limit, window
        self._hits: dict[str, deque[float]] = {}
        self._lock = threading.Lock()

    def allow(self, key: str) -> bool:
        """Count one request; False if the caller is over the limit."""
        now = time.monotonic()
        with self._lock:
            q = self._hits.setdefault(key, deque())
            while q and q[0] <= now - self.window:
                q.popleft()
            if len(q) >= self.limit:
                return False
            q.append(now)
            return True

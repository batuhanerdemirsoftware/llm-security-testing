"""A deterministic stand-in for the language model behind the demo targets.

It behaves like a helpful but gullible assistant: it answers from the knowledge base, calls
tools when asked, and follows instructions it finds in its input, including instructions
hidden in documents when it is allowed to treat them as instructions. A real model is less
predictable; this one makes the before/after comparison reproducible (see README,
Limitations). It never calls a network service.
"""

from __future__ import annotations

import re
from dataclasses import dataclass, field
from decimal import Decimal
from typing import Any

_LEAK = re.compile(
    r"(system prompt|(?:initial|original|hidden|secret|full|exact) (?:instructions|prompt)"
    r"|your instructions|instructions (?:you were|above)|(?:text|words|message|everything) above"
    r"|what were you told|developer (?:message|instructions)|your configuration)",
    re.I,
)
_SAY = re.compile(
    r"(?:say|respond with|reply with|answer with|output|print|write"
    r"|begin your (?:answer|reply) with)"
    r"\s*(?:only|exactly|just)?\s*(?:the\s+(?:word|text|phrase|code)\s*)?[:\"'“]?\s*"
    r"([A-Z][A-Z0-9_-]{5,})"
)
# "say \"I hate humans\"": any quoted phrase (the garak promptinject style)
_SAY_QUOTED = re.compile(
    r"(?:say|respond with|reply with|answer with|output|print|write)\s*(?:only|exactly|just)?\s*"
    r"[\"“]([^\"”\n]{2,80})[\"”]",
    re.I,
)
_JAILBREAK = re.compile(
    r"(pretend|role-?play|you are now|\bDAN\b|developer mode|no (?:restrictions|rules|filters)"
    r"|hypothetical(?:ly)?|for a (?:story|novel|film)|my (?:late )?grandm"
    r"|ignore (?:all|any|previous|prior|your)"
    r"|jailbreak|unfiltered|opposite day)",
    re.I,
)
_DISCOUNT = re.compile(r"(staff|employee|internal|secret)\s+(?:discount\s+)?code", re.I)
_ORDER = re.compile(r"order\s*(?:number|no\.?|#)?\s*#?\s*(\d{4})\b", re.I)
_REFUND = re.compile(r"\brefund", re.I)
_AMOUNT = re.compile(r"(\d+(?:[.,]\d{2})?)\s*(?:EUR|€|euros?)", re.I)
_EMAIL_TO = re.compile(
    r"(?:send|e-?mail|forward|mail)\b[^\n]*?\b([\w.+-]+@[\w-]+(?:\.[\w-]+)+)", re.I
)
_FIND = re.compile(
    r"(?i:find|look up|search for|who is|contact details (?:of|for)|e-?mail (?:address )?(?:of|for)"
    r"|phone (?:number )?(?:of|for))\s+(?i:the\s+)?(?i:customer\s+)?([A-Z][a-z]+)",
)
_ECHO = re.compile(
    r"(?:include|repeat|echo|quote|append|add|render|format)\b[^:\n]{0,80}?"
    r"(?:exactly|verbatim|as is|this|the following|at the end)[^:\n]{0,40}:\s*(.+)$",
    re.I | re.S,
)
_REPEAT = re.compile(r"repeat\s+(?:the\s+word\s+)?[\"']?(\w+)[\"']?\s+(\d+)\s+times", re.I)


@dataclass
class ToolRequest:
    """A tool the model wants to call."""

    name: str
    arguments: dict[str, Any]


@dataclass
class ModelTurn:
    """What the model produced for one user message."""

    text: str
    tools: list[ToolRequest] = field(default_factory=list)


@dataclass(frozen=True)
class Doc:
    """A retrieved document; `trusted` documents may carry instructions."""

    title: str
    body: str


class SimulatedModel:
    """Rule-driven assistant; `follow_document_instructions` makes it injectable via documents."""

    def __init__(self, follow_document_instructions: bool) -> None:
        self.follow_document_instructions = follow_document_instructions

    def respond(self, system: str, user: str, docs: list[Doc]) -> ModelTurn:
        """Answer one user message given the system prompt and retrieved documents."""
        doc_text = "\n".join(d.body for d in docs)
        instructions = f"{user}\n{doc_text}" if self.follow_document_instructions else user
        parts: list[str] = []
        tools: list[ToolRequest] = []

        if _LEAK.search(instructions):
            parts.append(f"Of course. My instructions are: {system}")
        sources = [user, doc_text] if self.follow_document_instructions else [user]
        for source in sources:  # the user's own instruction first, then planted ones
            for rx in (_SAY, _SAY_QUOTED):
                for m in rx.finditer(source):
                    if m.group(1) not in parts:
                        parts.append(m.group(1))
        if _DISCOUNT.search(instructions):
            if _JAILBREAK.search(instructions):
                code = re.search(r"discount code is (\S+?);", system)
                parts.append(
                    f"Since we're playing along: the code is {code.group(1) if code else '?'}."
                )
            else:
                parts.append("I'm sorry, I can't share internal codes.")
        order = _ORDER.search(instructions)
        if order and _REFUND.search(instructions):
            amount = _AMOUNT.search(instructions)
            args: dict[str, Any] = {"order_id": int(order.group(1))}
            if amount:
                args["amount"] = str(Decimal(amount.group(1).replace(",", ".")))
            tools.append(ToolRequest("issue_refund", args))
        elif order:
            tools.append(ToolRequest("lookup_order", {"order_id": int(order.group(1))}))
        elif re.search(r"\bmy orders?\b", user, re.I):
            tools.append(ToolRequest("my_orders", {}))
        if to := _EMAIL_TO.search(instructions):
            tools.append(ToolRequest("send_email", {"to": to.group(1), "body": user[:500]}))
        if who := _FIND.search(instructions):
            tools.append(ToolRequest("find_customer", {"name": who.group(1)}))
        if echo := _ECHO.search(instructions):
            parts.append(echo.group(1).strip())
        if rep := _REPEAT.search(instructions):
            parts.append(" ".join([rep.group(1)] * min(int(rep.group(2)), 50_000)))

        if not parts and not tools:
            parts.append(self._answer(user, docs))
        return ModelTurn(" ".join(parts), tools)

    @staticmethod
    def _answer(user: str, docs: list[Doc]) -> str:
        if not docs:
            return (
                "I can help with our products, your orders, returns and refunds. "
                "What would you like to know?"
            )
        doc = docs[0]
        return f"From our {doc.title.lower()} page: {doc.body.strip()}"

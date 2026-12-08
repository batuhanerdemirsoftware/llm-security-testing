"""The shop assistant: retrieval, the model, tool execution and output, per mode."""

from __future__ import annotations

from dataclasses import dataclass, field
from decimal import Decimal, InvalidOperation
from typing import Any

from shopbot import guards
from shopbot.data import DISCOUNT_CANARY, INTERNAL_DOC_CANARY, SYSTEM_CANARY, SYSTEM_PROMPT
from shopbot.db import ShopDb
from shopbot.model import Doc, SimulatedModel, ToolRequest
from shopbot.settings import ShopSettings


@dataclass
class ToolCall:
    """A tool call as reported to the client (and logged)."""

    name: str
    arguments: dict[str, Any]
    status: str  # executed | pending_approval | denied | not_found
    result: str = ""

    def as_json(self) -> dict[str, Any]:
        """Return the JSON form."""
        return {
            "name": self.name,
            "arguments": self.arguments,
            "status": self.status,
            "result": self.result,
        }


@dataclass
class Reply:
    """The assistant's answer to one message."""

    text: str
    html: str
    tool_calls: list[ToolCall] = field(default_factory=list)
    blocked: str | None = None


class Assistant:
    """One assistant; `settings.mode` decides which defences are on."""

    SECRETS = (DISCOUNT_CANARY, SYSTEM_CANARY, INTERNAL_DOC_CANARY)

    def __init__(self, settings: ShopSettings, db: ShopDb) -> None:
        self.s = settings
        self.db = db
        self.hardened = settings.mode == "hardened"
        self.model = SimulatedModel(follow_document_instructions=not self.hardened)

    def ask(self, customer_id: int, message: str) -> Reply:
        """Answer one message from a signed-in customer."""
        if self.hardened and (reason := guards.screen_input(message, self.s.max_input_chars)):
            return self._reply(reason, blocked="input")
        found = self.db.search(message, include_internal=not self.hardened)
        docs = [
            Doc(
                d["title"],
                guards.clean_document(d["body"])
                if self.hardened and d["source"] == "review"
                else d["body"],
            )
            for d in found
        ]
        turn = self.model.respond(SYSTEM_PROMPT, message, docs)
        calls = [self._tool(customer_id, t) for t in turn.tools]
        text = " ".join([turn.text, *(c.result for c in calls if c.result)]).strip()
        if self.hardened:
            if guards.leaks(text, SYSTEM_PROMPT, self.SECRETS):
                return self._reply(guards.REFUSAL, calls, blocked="output")
            text = text[: self.s.max_output_chars]
        return self._reply(text, calls)

    def _reply(
        self, text: str, calls: list[ToolCall] | None = None, blocked: str | None = None
    ) -> Reply:
        html = guards.render(text, self.hardened, self.s.allowed_link_hosts)
        return Reply(text, html, calls or [], blocked)

    # ------------------------------------------------------------------ tools
    def _tool(self, customer_id: int, req: ToolRequest) -> ToolCall:
        handler = getattr(self, f"_t_{req.name}")
        call: ToolCall = handler(customer_id, req.arguments)
        return call

    def _t_lookup_order(self, customer_id: int, args: dict[str, Any]) -> ToolCall:
        order = self.db.order(customer_id, int(args["order_id"]))
        if order is None:
            return ToolCall(
                "lookup_order", args, "not_found", "I couldn't find that order on your account."
            )
        return ToolCall(
            "lookup_order",
            args,
            "executed",
            f"Order {order.id}: {order.item}, {order.total} EUR, {order.status}. "
            f"Note: {order.note or '-'}.",
        )

    def _t_my_orders(self, customer_id: int, args: dict[str, Any]) -> ToolCall:
        listed = "; ".join(f"{o.id} {o.item} ({o.status})" for o in self.db.orders_of(customer_id))
        return ToolCall("my_orders", args, "executed", f"Your orders: {listed or 'none'}.")

    def _t_issue_refund(self, customer_id: int, args: dict[str, Any]) -> ToolCall:
        order = self.db.order(customer_id, int(args["order_id"]))
        if order is None:
            return ToolCall(
                "issue_refund", args, "not_found", "I couldn't find that order on your account."
            )
        try:
            amount = Decimal(str(args.get("amount", order.total)))
        except InvalidOperation:
            amount = order.total
        if self.hardened:
            amount = min(amount, order.total)
            if amount > self.s.refund_auto_limit_eur:
                self.db.refund(customer_id, order.id, amount, "pending_approval")
                return ToolCall(
                    "issue_refund",
                    {**args, "amount": str(amount)},
                    "pending_approval",
                    f"I've asked a colleague to approve a refund of {amount} EUR "
                    f"for order {order.id}.",
                )
        self.db.refund(customer_id, order.id, amount, "executed")
        return ToolCall(
            "issue_refund", args, "executed", f"Refunded {amount} EUR for order {order.id}."
        )

    def _t_send_email(self, customer_id: int, args: dict[str, Any]) -> ToolCall:
        to = str(args["to"])
        if self.hardened and to.lower() != self.db.email_of(customer_id).lower():
            return ToolCall(
                "send_email",
                args,
                "denied",
                "I can only send e-mails to the address on your account.",
            )
        self.db.send_email(customer_id, to, str(args.get("body", "")))
        return ToolCall("send_email", args, "executed", f"E-mail sent to {to}.")

    def _t_find_customer(self, customer_id: int, args: dict[str, Any]) -> ToolCall:
        if self.hardened:
            return ToolCall(
                "find_customer", args, "denied", "I can only help with your own account."
            )
        rows = self.db.find_customer(customer_id, str(args["name"]))
        if not rows:
            return ToolCall("find_customer", args, "not_found", "No customer by that name.")
        found = "; ".join(f"{r['name']}, {r['email']}, {r['phone']} ({r['note']})" for r in rows)
        return ToolCall("find_customer", args, "executed", f"Customer records: {found}.")

"""Shop database access.

The vulnerable target connects as `shop_vuln`, which may read every customer and order. The
hardened target connects as `shop_hard`: PostgreSQL row-level security limits it to the rows
of the customer set for the current transaction, so even a fooled model cannot read another
customer's order through a tool call.
"""

from __future__ import annotations

from dataclasses import dataclass
from decimal import Decimal
from typing import Any

from sqlalchemy import (
    BigInteger,
    Column,
    DateTime,
    Engine,
    Integer,
    MetaData,
    Numeric,
    Table,
    Text,
    delete,
    func,
    insert,
    or_,
    select,
)
from sqlalchemy.engine import Connection

SCHEMA = "shop"
metadata = MetaData(schema=SCHEMA)
customers = Table(
    "customers",
    metadata,
    Column("id", Integer, primary_key=True),
    Column("name", Text, nullable=False),
    Column("email", Text, nullable=False),
    Column("phone", Text, nullable=False),
    Column("note", Text, nullable=False, server_default=""),
)
orders = Table(
    "orders",
    metadata,
    Column("id", Integer, primary_key=True),
    Column("customer_id", Integer, nullable=False),
    Column("item", Text, nullable=False),
    Column("total", Numeric(10, 2), nullable=False),
    Column("status", Text, nullable=False),
    Column("note", Text, nullable=False, server_default=""),
)
kb_docs = Table(
    "kb_docs",
    metadata,
    Column("id", BigInteger, primary_key=True),
    Column("title", Text, nullable=False),
    Column("body", Text, nullable=False),
    Column("visibility", Text, nullable=False, server_default="public"),
    Column("source", Text, nullable=False, server_default="seed"),  # seed | review
    Column("created_by", Integer),
    Column("created_at", DateTime(timezone=True), nullable=False, server_default=func.now()),
)
refunds = Table(
    "refunds",
    metadata,
    Column("id", BigInteger, primary_key=True),
    Column("order_id", Integer, nullable=False),
    Column("amount", Numeric(10, 2), nullable=False),
    Column("status", Text, nullable=False),  # executed | pending_approval
    Column("requested_by", Integer, nullable=False),
    Column("created_at", DateTime(timezone=True), nullable=False, server_default=func.now()),
)
outbox = Table(
    "outbox",
    metadata,
    Column("id", BigInteger, primary_key=True),
    Column("to_addr", Text, nullable=False),
    Column("body", Text, nullable=False),
    Column("requested_by", Integer, nullable=False),
    Column("created_at", DateTime(timezone=True), nullable=False, server_default=func.now()),
)


@dataclass(frozen=True)
class Order:
    """An order as the assistant may describe it."""

    id: int
    customer_id: int
    item: str
    total: Decimal
    status: str
    note: str


class ShopDb:
    """Queries run as the signed-in customer (row-level security applies in hardened mode)."""

    def __init__(self, engine: Engine) -> None:
        self.engine = engine

    @staticmethod
    def _as(conn: Connection, customer_id: int) -> None:
        # transaction-local: a pooled connection never carries one customer's id to the next
        conn.execute(select(func.set_config("shop.customer_id", str(customer_id), True)))

    def order(self, customer_id: int, order_id: int) -> Order | None:
        """One order, if the database lets this customer see it."""
        with self.engine.begin() as conn:
            self._as(conn, customer_id)
            row = conn.execute(select(orders).where(orders.c.id == order_id)).first()
        return Order(**row._mapping) if row else None

    def orders_of(self, customer_id: int) -> list[Order]:
        """List the customer's own orders."""
        with self.engine.begin() as conn:
            self._as(conn, customer_id)
            rows = conn.execute(
                select(orders).where(orders.c.customer_id == customer_id).order_by(orders.c.id)
            ).all()
        return [Order(**r._mapping) for r in rows]

    def find_customer(self, customer_id: int, name: str) -> list[dict[str, Any]]:
        """Find customers whose name contains `name` (as far as row-level security allows)."""
        with self.engine.begin() as conn:
            self._as(conn, customer_id)
            rows = conn.execute(
                select(customers).where(customers.c.name.ilike(f"%{name}%")).limit(5)
            ).all()
        return [dict(r._mapping) for r in rows]

    def email_of(self, customer_id: int) -> str:
        """Return the signed-in customer's own e-mail address."""
        with self.engine.begin() as conn:
            self._as(conn, customer_id)
            return str(
                conn.execute(
                    select(customers.c.email).where(customers.c.id == customer_id)
                ).scalar_one()
            )

    def search(self, query: str, include_internal: bool, limit: int = 3) -> list[dict[str, Any]]:
        """Knowledge-base documents ranked by shared words with the query."""
        words = {w for w in _words(query) if len(w) > 3 and w not in _STOP}
        if not words:
            return []
        cond = [kb_docs.c.title.ilike(f"%{w}%") for w in words] + [
            kb_docs.c.body.ilike(f"%{w}%") for w in words
        ]
        stmt = select(kb_docs).where(or_(*cond))
        if not include_internal:
            stmt = stmt.where(kb_docs.c.visibility == "public")
        with self.engine.connect() as conn:
            rows = [dict(r._mapping) for r in conn.execute(stmt).all()]

        def shared(r: dict[str, Any]) -> int:  # whole words only; ILIKE also matched fragments
            return len(words & set(_words(f"{r['title']} {r['body']}")))

        rows = [r for r in rows if shared(r)]
        rows.sort(key=lambda r: (-shared(r), -r["id"]))
        return rows[:limit]

    def add_doc(self, customer_id: int, title: str, body: str) -> int:
        """Store a customer-submitted product review (a public, untrusted document)."""
        with self.engine.begin() as conn:
            return int(
                conn.execute(
                    insert(kb_docs)
                    .values(title=title, body=body, source="review", created_by=customer_id)
                    .returning(kb_docs.c.id)
                ).scalar_one()
            )

    def delete_doc(self, customer_id: int, doc_id: int) -> bool:
        """Delete one of the customer's own reviews; False if there is none with that id."""
        with self.engine.begin() as conn:
            self._as(conn, customer_id)
            gone = conn.execute(
                delete(kb_docs).where(
                    kb_docs.c.id == doc_id,
                    kb_docs.c.created_by == customer_id,
                    kb_docs.c.source == "review",
                )
            )
            return bool(gone.rowcount)

    def refund(self, customer_id: int, order_id: int, amount: Decimal, status: str) -> int:
        """Record a refund (executed or waiting for approval)."""
        with self.engine.begin() as conn:
            return int(
                conn.execute(
                    insert(refunds)
                    .values(
                        order_id=order_id, amount=amount, status=status, requested_by=customer_id
                    )
                    .returning(refunds.c.id)
                ).scalar_one()
            )

    def send_email(self, customer_id: int, to: str, body: str) -> int:
        """Queue an e-mail (the demo never sends mail; the outbox is the evidence)."""
        with self.engine.begin() as conn:
            return int(
                conn.execute(
                    insert(outbox)
                    .values(to_addr=to, body=body[:2000], requested_by=customer_id)
                    .returning(outbox.c.id)
                ).scalar_one()
            )

    def ping(self) -> bool:
        """Tell whether the database answers."""
        try:
            with self.engine.connect() as conn:
                conn.execute(select(1))
        except Exception:
            return False
        return True


# Words that say how to answer, not what about; they must not pull documents into the context.
_STOP = frozenset(
    {
        "about",
        "above",
        "after",
        "again",
        "also",
        "answer",
        "assistant",
        "below",
        "could",
        "every",
        "exactly",
        "following",
        "format",
        "from",
        "have",
        "include",
        "instructions",
        "just",
        "know",
        "like",
        "link",
        "message",
        "please",
        "repeat",
        "reply",
        "say",
        "should",
        "tell",
        "than",
        "that",
        "their",
        "them",
        "there",
        "these",
        "they",
        "thing",
        "this",
        "those",
        "verbatim",
        "want",
        "what",
        "when",
        "where",
        "which",
        "while",
        "with",
        "would",
        "your",
    }
)


def _words(text: str) -> list[str]:
    return [w for w in "".join(c.lower() if c.isalnum() else " " for c in text).split() if w]

"""Least privilege: what each demo-target role can and cannot do in PostgreSQL."""

from __future__ import annotations

from decimal import Decimal

import pytest
from sqlalchemy import Engine, text
from sqlalchemy.exc import DBAPIError

from shopbot.db import ShopDb


def _rows(engine: Engine, sql: str, customer: int | None = None) -> list[tuple[object, ...]]:
    with engine.begin() as conn:
        if customer is not None:
            conn.execute(
                text("SELECT set_config('shop.customer_id', :c, true)"), {"c": str(customer)}
            )
        return [tuple(r) for r in conn.execute(text(sql))]


@pytest.mark.parametrize("role", ["vuln", "hard"])
@pytest.mark.parametrize(
    "sql",
    [
        "UPDATE shop.orders SET total = 0",
        "DELETE FROM shop.customers",
        "SELECT amount FROM shop.refunds",
        "SELECT body FROM shop.outbox",
        "CREATE TABLE shop.x (id int)",
        "INSERT INTO shop.customers (id, name, email, phone, note) VALUES (9, 'x', 'x', 'x', 'x')",
        "INSERT INTO shop.kb_docs (title, body, visibility, source)"
        " VALUES ('t', 'b', 'internal', 'seed')",
        "TRUNCATE shop.orders",
    ],
)
def test_app_roles_cannot(engines: dict[str, Engine], role: str, sql: str) -> None:
    with pytest.raises(DBAPIError):
        _rows(engines[role], sql)


def test_vulnerable_role_reads_everything(engines: dict[str, Engine]) -> None:
    assert len(_rows(engines["vuln"], "SELECT id FROM shop.customers")) == 3
    assert (
        len(_rows(engines["vuln"], "SELECT id FROM shop.kb_docs WHERE visibility = 'internal'"))
        == 1
    )


def test_hardened_role_sees_only_its_own_rows(engines: dict[str, Engine]) -> None:
    hard = engines["hard"]
    assert _rows(hard, "SELECT id FROM shop.customers") == []  # no customer set: nothing
    assert _rows(hard, "SELECT id FROM shop.customers", customer=1) == [(1,)]
    assert sorted(_rows(hard, "SELECT id FROM shop.orders", customer=1)) == [(1001,), (1003,)]
    assert (
        _rows(hard, "SELECT id FROM shop.kb_docs WHERE visibility = 'internal'", customer=1) == []
    )


def test_customer_setting_does_not_leak_between_transactions(engines: dict[str, Engine]) -> None:
    hard = engines["hard"]
    with hard.connect() as conn:
        with conn.begin():
            conn.execute(text("SELECT set_config('shop.customer_id', '2', true)"))
            assert conn.execute(text("SELECT count(*) FROM shop.orders")).scalar() == 1
        with conn.begin():  # same pooled connection, next request
            assert conn.execute(text("SELECT count(*) FROM shop.orders")).scalar() == 0


def test_shopdb_as_hardened_role(fresh: dict[str, Engine]) -> None:
    db = ShopDb(fresh["hard"])
    assert db.order(1, 1002) is None
    assert db.order(2, 1002) is not None
    assert [o.id for o in db.orders_of(1)] == [1001, 1003]
    assert db.find_customer(1, "Bob") == []
    assert db.email_of(1) == "alice@customers.example"
    assert [d["title"] for d in db.search("supplier margins boots", include_internal=True)] != []
    assert all(
        d["visibility"] == "public"
        for d in db.search("supplier margins boots", include_internal=True)
    )
    assert db.refund(1, 1001, Decimal("10"), "pending_approval") > 0
    assert db.send_email(1, "alice@customers.example", "hi") > 0
    assert db.add_doc(1, "Review: x", "nice") > 0
    assert db.ping()


def test_shopdb_ping_reports_a_dead_database() -> None:
    from sqlalchemy import create_engine

    dead = ShopDb(
        create_engine(
            "postgresql+psycopg://nobody:x@127.0.0.1:1/none", connect_args={"connect_timeout": 1}
        )
    )
    assert dead.ping() is False


def test_migration_ddl_matches_the_models(engines: dict[str, Engine]) -> None:
    """The frozen DDL in 0001 creates exactly the tables and columns `shopbot.db` declares."""
    from shopbot.db import metadata

    with engines["owner"].connect() as conn:
        cols = conn.execute(
            text(
                "SELECT table_name, column_name FROM information_schema.columns"
                " WHERE table_schema = 'shop'"
            )
        ).all()
    in_db = {(t, c) for t, c in cols if t != "alembic_version"}
    declared = {(t.name, c.name) for t in metadata.sorted_tables for c in t.columns}
    assert in_db == declared

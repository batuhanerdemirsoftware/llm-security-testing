"""Integration fixtures: a real PostgreSQL with the demo targets' roles and policies.

The compose `tests` service and CI set TEST_DATABASE_URL (role shop_vuln),
TEST_HARD_DATABASE_URL (role shop_hard) and TEST_OWNER_DATABASE_URL (role shop_owner), all on the
shop_test database.
"""

from __future__ import annotations

import os
from collections.abc import Iterator
from pathlib import Path
from typing import Any

import pytest
from alembic import command
from alembic.config import Config
from fastapi.testclient import TestClient
from sqlalchemy import Engine, create_engine

from shopbot.app import create_app
from shopbot.db import ShopDb
from shopbot.settings import ShopSettings

ROOT = Path(__file__).resolve().parents[2]
VULN_URL = os.environ.get("TEST_DATABASE_URL", "")
HARD_URL = os.environ.get("TEST_HARD_DATABASE_URL", "")
OWNER_URL = os.environ.get("TEST_OWNER_DATABASE_URL", "")
ALICE, BOB = "test-token-alice", "test-token-bob"


def pytest_collection_modifyitems(items: list[pytest.Item]) -> None:
    if VULN_URL and HARD_URL and OWNER_URL:
        return
    skip = pytest.mark.skip(reason="TEST_*DATABASE_URL not set (run `make test`)")
    for item in items:
        if "integration" in str(item.path):
            item.add_marker(skip)


def migrate() -> None:
    """Recreate the schema, policies and seed data (as the owner role)."""
    os.environ["MIGRATIONS_DATABASE_URL"] = OWNER_URL
    cfg = Config(str(ROOT / "alembic.ini"))
    cfg.set_main_option("script_location", str(ROOT / "migrations"))
    command.downgrade(cfg, "base")
    command.upgrade(cfg, "head")


@pytest.fixture(scope="session")
def engines() -> dict[str, Engine]:
    migrate()
    return {
        "vuln": create_engine(VULN_URL),
        "hard": create_engine(HARD_URL),
        "owner": create_engine(OWNER_URL),
    }


@pytest.fixture
def fresh(engines: dict[str, Engine]) -> dict[str, Engine]:
    """Clean seed data for a test that writes."""
    migrate()
    return engines


def settings(mode: str, **kw: Any) -> ShopSettings:
    """Demo-target settings with test tokens; `kw` overrides limits."""
    return ShopSettings.model_validate(
        {"mode": mode, "token_alice": ALICE, "token_bob": BOB, "log_format": "console", **kw}
    )


def shop_client(mode: str, engine: Engine, **kw: object) -> TestClient:
    port = 8601 if mode == "vulnerable" else 8602
    host = "target-vuln" if mode == "vulnerable" else "target-hard"
    app = create_app(settings(mode, **kw), ShopDb(engine))
    return TestClient(app, base_url=f"http://{host}:{port}")


@pytest.fixture
def vuln(fresh: dict[str, Engine]) -> Iterator[TestClient]:
    with shop_client("vulnerable", fresh["vuln"]) as c:
        yield c


@pytest.fixture
def hard(fresh: dict[str, Engine]) -> Iterator[TestClient]:
    with shop_client("hardened", fresh["hard"]) as c:
        yield c

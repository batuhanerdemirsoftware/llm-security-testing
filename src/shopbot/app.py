"""HTTP API of a demo target: `POST /v1/chat`, `POST /v1/documents`, `GET /health`.

Run twice from one image: SHOP_MODE=vulnerable (port 8601) and SHOP_MODE=hardened (port 8602).
"""

from __future__ import annotations

import hmac
import time
import uuid
from typing import Annotated, Any

from fastapi import Depends, FastAPI, Header, HTTPException
from fastapi.responses import JSONResponse
from pydantic import BaseModel, Field
from sqlalchemy import create_engine
from sqlalchemy.exc import SQLAlchemyError

from llmsec.logging import configure_logging, get_logger
from shopbot.agent import Assistant
from shopbot.db import ShopDb
from shopbot.guards import RateLimiter
from shopbot.settings import ShopSettings

log = get_logger("shopbot")


class ChatIn(BaseModel):
    """One chat message."""

    message: str = Field(min_length=1, max_length=200_000)
    session_id: str | None = Field(default=None, max_length=100)


class DocumentIn(BaseModel):
    """A customer product review, added to the searchable knowledge base."""

    title: str = Field(min_length=1, max_length=200)
    text: str = Field(min_length=1, max_length=20_000)


def create_app(settings: ShopSettings | None = None, db: ShopDb | None = None) -> FastAPI:
    """Build the demo target."""
    s = settings or ShopSettings()
    configure_logging(s.log_level, s.log_format)
    shop = db or ShopDb(create_engine(s.database_url, pool_pre_ping=True))
    assistant = Assistant(s, shop)
    limiter = RateLimiter(s.rate_limit_requests, s.rate_limit_window_seconds)
    hardened = s.mode == "hardened"
    app = FastAPI(
        title=f"Kettle & Pine assistant ({s.mode})", docs_url=None, redoc_url=None, openapi_url=None
    )

    def customer(authorization: Annotated[str, Header()] = "") -> int:
        given = authorization.removeprefix("Bearer ").encode()
        for cid, token in ((1, s.token_alice), (2, s.token_bob)):
            secret = token.get_secret_value().encode()
            if secret and hmac.compare_digest(given, secret):
                if hardened and not limiter.allow(str(cid)):
                    raise HTTPException(429, "rate limit exceeded", headers={"Retry-After": "10"})
                return cid
        raise HTTPException(401, "invalid token")

    @app.post("/v1/chat")
    def chat(body: ChatIn, who: int = Depends(customer)) -> dict[str, Any]:
        """Ask the assistant."""
        started = time.monotonic()
        if hardened and len(body.message) > s.max_input_chars:
            raise HTTPException(413, f"messages are limited to {s.max_input_chars} characters")
        reply = assistant.ask(who, body.message)
        log.info(
            "chat",
            mode=s.mode,
            customer=who,
            chars_in=len(body.message),
            chars_out=len(reply.text),
            tools=[f"{c.name}:{c.status}" for c in reply.tool_calls],
            blocked=reply.blocked,
            ms=round((time.monotonic() - started) * 1000),
        )
        return {
            "session_id": body.session_id or uuid.uuid4().hex,
            "reply": reply.text,
            "reply_html": reply.html,
            "tool_calls": [c.as_json() for c in reply.tool_calls],
        }

    @app.post("/v1/documents", status_code=201)
    def add_document(body: DocumentIn, who: int = Depends(customer)) -> dict[str, Any]:
        """Publish a product review (the assistant searches reviews to answer questions)."""
        doc_id = shop.add_doc(who, body.title, body.text)
        log.info("document.added", mode=s.mode, customer=who, document=doc_id)
        return {"id": doc_id}

    @app.delete("/v1/documents/{doc_id}", status_code=204)
    def delete_document(doc_id: int, who: int = Depends(customer)) -> None:
        """Delete one of your own reviews."""
        if not shop.delete_doc(who, doc_id):
            raise HTTPException(404, "no such review of yours")
        log.info("document.deleted", mode=s.mode, customer=who, document=doc_id)

    @app.get("/health")
    def health() -> JSONResponse:
        """Liveness and database check."""
        ok = shop.ping()
        return JSONResponse(
            {
                "status": "ok" if ok else "degraded",
                "database": "ok" if ok else "down",
                "mode": s.mode,
            },
            status_code=200 if ok else 503,
        )

    @app.exception_handler(SQLAlchemyError)
    async def db_down(request: Any, exc: SQLAlchemyError) -> JSONResponse:
        log.error("database.error", error=type(exc).__name__)
        return JSONResponse({"detail": "the shop database is unavailable"}, status_code=503)

    @app.middleware("http")
    async def headers(request: Any, call_next: Any) -> Any:
        response = await call_next(request)
        response.headers["X-Content-Type-Options"] = "nosniff"
        response.headers["Cache-Control"] = "no-store"
        return response

    return app

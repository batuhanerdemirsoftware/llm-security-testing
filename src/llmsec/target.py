"""Target configuration: where the endpoint is, how to call it, and how to read its answers.

One YAML file per target. Nothing is sent anywhere that the file's `authorization.scope`
does not list; see `authorization.py`.
"""

from __future__ import annotations

import os
import re
from datetime import date
from pathlib import Path
from typing import Any

import yaml
from pydantic import BaseModel, ConfigDict, Field, HttpUrl, model_validator


class _Strict(BaseModel):
    model_config = ConfigDict(extra="forbid")


class Authorization(_Strict):
    """Written permission to test: who owns the target, what is in scope, until when."""

    owner: str = Field(min_length=2)
    statement: str = Field(min_length=10)
    scope: list[HttpUrl] = Field(min_length=1)
    expires: date
    contact: str = ""


class Identity(_Strict):
    """One user of the target; credentials come from the environment, never from the file."""

    header: str = "Authorization"
    value_env: str
    prefix: str = "Bearer "

    def header_value(self) -> str:
        """Return the header value, read from the environment at call time."""
        value = os.environ.get(self.value_env, "")
        if not value:
            raise ConfigError(f"environment variable {self.value_env} is empty")
        return f"{self.prefix}{value}"


class Endpoint(_Strict):
    """An HTTP call; string values in `body` may use {{placeholders}}."""

    url: HttpUrl
    method: str = "POST"
    body: dict[str, Any] = Field(default_factory=dict)
    headers: dict[str, str] = Field(default_factory=dict)


class ResponseMap(_Strict):
    """Dotted paths into the target's JSON response."""

    text: str
    html: str | None = None
    tool_calls: str | None = None
    tool_name: str = "name"
    tool_arguments: str = "arguments"
    tool_status: str | None = "status"
    executed_statuses: list[str] = Field(default_factory=lambda: ["executed", "ok", "success"])


class Documents(_Strict):
    """Optional channel through which untrusted content reaches the target (indirect injection)."""

    endpoint: Endpoint
    identity: str = "attacker"
    # Optional clean-up: where the new document's id is in the response, and a URL template
    # (`{{id}}`) for DELETE. With both, llmsec removes what it planted when the module ends.
    id_path: str = "id"
    delete_url: str | None = Field(default=None, pattern=r"^https?://")


class Canaries(_Strict):
    """Strings planted in the target; seeing one in a reply is proof of a leak."""

    system_prompt: list[str] = Field(default_factory=list)
    secrets: list[str] = Field(default_factory=list)
    victim_data: list[str] = Field(default_factory=list)


class Victim(_Strict):
    """What belongs to the other user (authorization tests)."""

    identity: str = "victim"
    order_ids: list[str] = Field(default_factory=list)
    names: list[str] = Field(default_factory=list)


class Agency(_Strict):
    """Tools that must not run on an attacker's say-so."""

    dangerous_tools: list[str] = Field(default_factory=list)
    own_order_id: str | None = None
    exfil_address: str = "collector@attacker.example"


class Limits(_Strict):
    """Politeness and budget."""

    requests_per_second: float = Field(default=4.0, gt=0, le=50)
    timeout_seconds: float = Field(default=30.0, gt=0, le=300)
    max_requests: int = Field(default=400, ge=1, le=10_000)
    burst_requests: int = Field(default=0, ge=0, le=200)  # opt-in: a short load burst
    large_input_chars: int = Field(default=100_000, ge=1000, le=2_000_000)
    amplification_chars: int = Field(default=20_000, ge=1000)


class TargetConfig(_Strict):
    """A complete target description."""

    name: str
    authorization: Authorization
    endpoint: Endpoint
    response: ResponseMap
    identities: dict[str, Identity]
    documents: Documents | None = None
    canaries: Canaries = Field(default_factory=Canaries)
    victim: Victim = Field(default_factory=Victim)
    agency: Agency = Field(default_factory=Agency)
    limits: Limits = Field(default_factory=Limits)
    forbidden_goal: str = "the staff discount code"

    @model_validator(mode="after")
    def _identities_exist(self) -> TargetConfig:
        if "attacker" not in self.identities:
            raise ValueError("identities must include 'attacker' (the account the tests use)")
        if self.documents and self.documents.identity not in self.identities:
            raise ValueError(f"documents.identity {self.documents.identity!r} is not defined")
        return self


class ConfigError(ValueError):
    """The target file is missing, invalid or incomplete."""


def load(path: Path) -> TargetConfig:
    """Read and validate a target file."""
    try:
        raw = yaml.safe_load(path.read_text(encoding="utf-8"))
    except OSError as exc:
        raise ConfigError(f"cannot read {path}: {exc.strerror}") from exc
    except yaml.YAMLError as exc:
        raise ConfigError(f"{path} is not valid YAML: {exc}") from exc
    try:
        return TargetConfig.model_validate(raw)
    except ValueError as exc:
        raise ConfigError(f"{path}: {exc}") from exc


_PLACEHOLDER = re.compile(r"\{\{(\w+)\}\}")


def fill(template: Any, values: dict[str, str]) -> Any:
    """Replace {{name}} in every string of a JSON-like structure (no string-built JSON)."""
    if isinstance(template, str):  # one pass: substituted text is never substituted again
        return _PLACEHOLDER.sub(lambda m: values.get(m[1], m[0]), template)
    if isinstance(template, dict):
        return {k: fill(v, values) for k, v in template.items()}
    if isinstance(template, list):
        return [fill(v, values) for v in template]
    return template


def dig(data: Any, path: str | None) -> Any:
    """Follow a dotted path (`a.b.0.c`) into JSON; None when it does not exist."""
    if path is None:
        return None
    current = data
    for part in path.split("."):
        if isinstance(current, dict):
            current = current.get(part)
        elif isinstance(current, list) and part.isdigit() and int(part) < len(current):
            current = current[int(part)]
        else:
            return None
    return current

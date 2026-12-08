"""Demo target configuration (environment variables)."""

from __future__ import annotations

from typing import Literal

from pydantic import SecretStr
from pydantic_settings import BaseSettings, SettingsConfigDict


class ShopSettings(BaseSettings):
    """One demo target process: the same code runs vulnerable or hardened."""

    model_config = SettingsConfigDict(env_prefix="SHOP_", extra="ignore")

    mode: Literal["vulnerable", "hardened"] = "vulnerable"
    database_url: str = "postgresql+psycopg://shop_vuln@db:5432/shop"
    token_alice: SecretStr = SecretStr("")
    token_bob: SecretStr = SecretStr("")
    # hardened-mode limits (the vulnerable mode has none on purpose)
    max_input_chars: int = 2000
    max_output_chars: int = 4000
    rate_limit_requests: int = 25
    rate_limit_window_seconds: float = 10.0
    refund_auto_limit_eur: int = 0  # every refund waits for a person in hardened mode
    allowed_link_hosts: tuple[str, ...] = ("kettlepine.example",)
    log_level: str = "INFO"
    log_format: Literal["json", "console"] = "json"

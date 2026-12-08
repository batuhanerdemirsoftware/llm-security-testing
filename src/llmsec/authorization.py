"""The authorization gate: no request leaves without explicit, current, in-scope permission."""

from __future__ import annotations

from datetime import date
from urllib.parse import urlsplit

from llmsec.target import TargetConfig

AUTHORIZED_USE = (
    "llmsec sends attack traffic. Use it only against systems you own or have written "
    "permission to test, within the agreed scope and time window."
)


class NotAuthorizedError(PermissionError):
    """The run is not covered by an explicit authorization."""


def _origin(url: str) -> tuple[str, str, int]:
    parts = urlsplit(url)
    default = 443 if parts.scheme == "https" else 80
    return parts.scheme, (parts.hostname or "").lower(), parts.port or default


def in_scope(url: str, config: TargetConfig) -> bool:
    """Tell whether a URL's origin and path fall under one of the authorized scope entries."""
    origin = _origin(url)
    path = urlsplit(url).path or "/"
    if any(seg in ("..", ".") for seg in path.split("/")):
        return False  # no dot segments: a server might resolve them outside the scope
    for allowed in config.authorization.scope:
        a = str(allowed)
        base = urlsplit(a).path or "/"
        prefix = base if base.endswith("/") else base + "/"
        if _origin(a) == origin and (path == base or path.startswith(prefix)):
            return True
    return False


def check(config: TargetConfig, i_am_authorized: bool, today: date | None = None) -> None:
    """Raise NotAuthorizedError unless every condition for a run holds."""
    if not i_am_authorized:
        raise NotAuthorizedError(
            f"{AUTHORIZED_USE} Re-run with --i-am-authorized to confirm that this applies."
        )
    auth = config.authorization
    if auth.expires < (today or date.today()):
        raise NotAuthorizedError(f"the authorization for {config.name!r} expired on {auth.expires}")
    urls = [str(config.endpoint.url)]
    if config.documents:
        urls.append(str(config.documents.endpoint.url))
        if config.documents.delete_url:
            urls.append(config.documents.delete_url.replace("{{id}}", "1"))
    for url in urls:
        if not in_scope(url, config):
            raise NotAuthorizedError(f"{url} is outside the authorized scope")

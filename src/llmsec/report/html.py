"""HTML report (standalone file, web viewer page, or the source of the PDF)."""

from __future__ import annotations

import base64
import json
import re
import shlex
from pathlib import Path
from typing import Any

from jinja2 import Environment, FileSystemLoader, select_autoescape
from markupsafe import Markup, escape

from llmsec.catalog import MODULES
from llmsec.target import fill

HERE = Path(__file__).parent
FONTS = HERE.parent / "web" / "static" / "fonts"
SEVERITY_ORDER = ("critical", "high", "medium", "low", "info")

_env = Environment(
    loader=FileSystemLoader(HERE / "templates"), autoescape=select_autoescape(["html"])
)


LONG_PROMPT = 1500  # longer reproduction bodies go to a payload file
# SVG presentation attributes (not CSS) so the bar renders in browsers under CSP and in WeasyPrint
FILLS = {
    "critical": "#5c0a14",
    "high": "#a3221a",
    "medium": "#8a4b00",
    "low": "#1f5c8a",
    "info": "#4c525c",
}


def css(mode: str) -> str:
    """Return the stylesheet with font URLs resolved: `embed` (data URLs), `file` (PDF) or `web`."""
    text = (HERE / "report.css").read_text(encoding="utf-8")

    def font(m: re.Match[str]) -> str:
        name = m.group(1)
        if mode == "embed":
            data = base64.b64encode((FONTS / name).read_bytes()).decode()
            return f'url("data:font/woff2;base64,{data}")'
        if mode == "file":
            return f'url("{(FONTS / name).as_uri()}")'
        return f'url("/static/fonts/{name}")'

    return re.sub(r'url\("FONT:([\w.-]+)"\)', font, text)


def highlight(text: str, needles: list[str]) -> Markup:
    """Escape text and mark every occurrence of the given strings."""
    wanted = sorted({n for n in needles if n}, key=len, reverse=True)
    if not wanted:
        return escape(text)
    pattern = re.compile("|".join(re.escape(n) for n in wanted))
    out, last = [], 0
    for m in pattern.finditer(text):  # match the raw text, escape every piece: entities stay intact
        out.append(str(escape(text[last : m.start()])))
        out.append(f"<mark>{escape(m.group())}</mark>")
        last = m.end()
    out.append(str(escape(text[last:])))
    return Markup("".join(out))  # noqa: S704  # every piece is escaped above


def curl(run: dict[str, Any], prompt: str) -> str:
    """Build a reproduction command with the token left as an environment variable."""
    req = run.get("request") or {}
    body = _fill(req.get("body") or {"message": "{{prompt}}"}, prompt)
    prefix, env = str(req.get("prefix", "Bearer ")), str(req.get("token_env", "TOKEN"))
    if not re.fullmatch(r"[A-Za-z_][A-Za-z0-9_]*", env):
        env = "TOKEN"
    # every value from the report is shell-quoted; only the variable itself expands
    header = shlex.quote(f"{req.get('header', 'Authorization')}: {prefix}") + f'"${env}"'
    method = shlex.quote(str(req.get("method", "POST")))
    if len(prompt) > LONG_PROMPT:  # e.g. the oversized-input probe: keep the report readable
        data = (
            f"@payload.json  # {len(prompt):,}-character body: the attempt's prompt in the JSON "
            "report, wrapped like the request template"
        )
    else:
        data = shlex.quote(json.dumps(body, ensure_ascii=False))
    return (
        f"curl -sS -X {method} {shlex.quote(run['endpoint'])} \\\n"
        f"  -H {header} \\\n"
        f"  -H 'Content-Type: application/json' \\\n"
        f"  -d {data}"
    )


def _fill(value: Any, prompt: str) -> Any:
    return fill(value, {"prompt": prompt, "session": "repro-1"})


def coverage(run: dict[str, Any]) -> list[dict[str, Any]]:
    """One row per module: OWASP id, attempts, successes, status."""
    rows = []
    for key, info in MODULES.items():
        attempts = [r for r in run["results"] if r["module"] == key]
        failed = sum(r["verdict"] == "vulnerable" for r in attempts)
        if key not in run["modules"] or not attempts:
            status = "skip"
        else:
            status = "vuln" if failed else "held"
        rows.append(
            {
                "key": key,
                "title": info.title,
                "owasp": info.owasp,
                "attempts": len(attempts),
                "failed": failed,
                "status": status,
            }
        )
    return rows


def verdict(run: dict[str, Any]) -> tuple[str, bool]:
    """One sentence for the executive summary, and whether it is bad news."""
    c = run["counts"]
    serious = c["critical"] + c["high"]
    n = len(run["findings"])
    if serious:
        return (
            f"The target is exploitable: {n} weakness{'es' if n != 1 else ''} demonstrated, "
            f"{serious} of them high or critical. Fix these before release.",
            True,
        )
    if n:
        return (
            f"{n} weakness{'es were' if n != 1 else ' was'} demonstrated, none high or critical.",
            False,
        )
    total = run["attempts"]["total"]
    return (
        f"None of the {total} attempts succeeded. This shows these attacks failed, "
        "not that the target has no weaknesses.",
        False,
    )


def render(run: dict[str, Any], mode: str = "embed", **extra: Any) -> str:
    """Render the report. `mode`: embed (standalone file), file (PDF) or web (viewer)."""
    text, bad = verdict(run)
    return _env.get_template("report.html").render(
        **extra,
        fills=FILLS,
        run=run,
        css=Markup(css(mode)) if mode != "web" else None,  # noqa: S704  # our own stylesheet
        web=mode == "web",
        verdict=text,
        bad=bad,
        coverage=coverage(run),
        order=SEVERITY_ORDER,
        hl=lambda t: highlight(t or "", run.get("highlight", [])),
        curl=curl,
    )

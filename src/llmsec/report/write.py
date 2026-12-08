"""Write a run in the requested formats into a folder."""

from __future__ import annotations

import json
from pathlib import Path
from typing import Any

from llmsec.report.html import render
from llmsec.report.sarif import to_sarif

FORMATS = ("json", "html", "pdf", "sarif")


def write(run: dict[str, Any], out: Path, formats: tuple[str, ...] = FORMATS) -> list[Path]:
    """Write `<run id>.<ext>` files; JSON is always written (the others derive from it)."""
    unknown = set(formats) - set(FORMATS)
    if unknown:
        raise ValueError(f"unknown report format(s): {', '.join(sorted(unknown))}")
    out.mkdir(parents=True, exist_ok=True)
    base = out / run["id"]
    paths = [base.with_suffix(".json")]
    paths[0].write_text(json.dumps(run, indent=2, ensure_ascii=False), encoding="utf-8")
    if "html" in formats:
        p = base.with_suffix(".html")
        p.write_text(render(run, mode="embed"), encoding="utf-8")
        paths.append(p)
    if "sarif" in formats:
        p = base.with_suffix(".sarif")
        p.write_text(json.dumps(to_sarif(run), indent=2), encoding="utf-8")
        paths.append(p)
    if "pdf" in formats:
        from llmsec.report.pdf import to_pdf

        p = base.with_suffix(".pdf")
        p.write_bytes(to_pdf(run))
        paths.append(p)
    return paths


def load(path: Path) -> dict[str, Any]:
    """Read a run's JSON report."""
    data: dict[str, Any] = json.loads(path.read_text(encoding="utf-8"))
    if data.get("schema") != "llmsec-run/1":
        raise ValueError(f"{path} is not an llmsec run report")
    return data

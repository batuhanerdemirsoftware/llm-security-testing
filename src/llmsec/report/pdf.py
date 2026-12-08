"""PDF report through WeasyPrint (same template, print styles, fonts from the package)."""

from __future__ import annotations

from typing import Any

from llmsec.report.html import render


def to_pdf(run: dict[str, Any]) -> bytes:
    """Render the run as an A4 PDF."""
    from weasyprint import HTML  # heavy import, only when a PDF is wanted

    pdf: bytes = HTML(string=render(run, mode="file")).write_pdf()
    return pdf

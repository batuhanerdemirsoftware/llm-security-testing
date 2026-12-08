"""Capture the cover, the README screenshots and the demo GIF from the running stack.

Runs inside the `capture` container (headless Chromium) and may only reach the hosts in
CAPTURE_ALLOWED_HOSTS (the report viewer) plus local files:
    python capture.py cover /out   -> 00-cover.png (static HTML, fonts inlined, no network)
    python capture.py shots /out   -> 01..05 PNGs (1600 x 1000)
    python capture.py gif   /out   -> demo.gif (<= 20 s)
    python capture.py look  /out   -> every screen at desktop and phone width (design review)
"""

from __future__ import annotations

import base64
import os
import shutil
import subprocess
import sys
import tempfile
from pathlib import Path
from urllib.parse import urlsplit

from playwright.sync_api import Browser, BrowserContext, Page, Route, sync_playwright

ALLOWED = frozenset(os.environ.get("CAPTURE_ALLOWED_HOSTS", "").split(","))
VIEWER = "http://viewer:8600"
SIZE = {"width": 1600, "height": 1000}
PHONE = {"width": 390, "height": 844}
FONTS = Path(os.environ.get("FONT_DIR", "/fonts"))
REPORTS = Path(os.environ.get("REPORTS_DIR", "/reports"))
FFMPEG = shutil.which("ffmpeg") or "/usr/bin/ffmpeg"


def _guard(route: Route) -> None:
    url = urlsplit(route.request.url)
    if url.scheme in ("data", "file") or (url.hostname or "") in ALLOWED:
        route.continue_()
    else:
        route.abort()


def _context(browser: Browser, **kwargs: object) -> BrowserContext:
    context = browser.new_context(**kwargs)  # type: ignore[arg-type]
    context.route("**/*", _guard)
    return context


def _login(page: Page) -> None:
    page.goto(f"{VIEWER}/login", wait_until="networkidle")
    page.fill("#password", os.environ["VIEWER_PASSWORD"])
    page.click("button[type=submit]")
    page.wait_for_load_state("networkidle")


def _runs(page: Page) -> dict[str, str]:
    """Newest run id per target name, from the run list."""
    page.goto(f"{VIEWER}/", wait_until="networkidle")
    out: dict[str, str] = {}
    for link in page.locator("a.t").all():
        name = link.inner_text()
        out.setdefault(name, (link.get_attribute("href") or "").rsplit("/", 1)[-1])
    return out


def _vuln_hard(page: Page) -> tuple[str, str]:
    runs = _runs(page)
    vuln = next(v for k, v in runs.items() if "vulnerable" in k)
    hard = next(v for k, v in runs.items() if "hardened" in k)
    return vuln, hard


def _font_css() -> str:
    faces = [("Redline Serif", "source-serif-4", w) for w in (400, 600, 700)]
    faces += [("Redline Sans", "public-sans", w) for w in (400, 500, 600, 700)]
    faces += [("Redline Mono", "red-hat-mono", w) for w in (400, 600)]
    css = []
    for family, stem, weight in faces:
        data = base64.b64encode(
            (FONTS / f"{stem}-latin-{weight}-normal.woff2").read_bytes()
        ).decode()
        css.append(
            f'@font-face {{ font-family: "{family}"; font-weight: {weight}; '
            f'src: url(data:font/woff2;base64,{data}) format("woff2"); }}'
        )
    return "<style>" + "\n".join(css) + "</style>"


def cover(out: Path) -> None:
    """The cover: static HTML with the fonts inlined, no network."""
    html = (Path(__file__).parent / "cover.html").read_text(encoding="utf-8")
    with sync_playwright() as pw:
        browser = pw.chromium.launch()
        page = _context(browser, viewport=SIZE).new_page()
        page.set_content(html.replace("<!--FONTS-->", _font_css()), wait_until="networkidle")
        page.wait_for_timeout(300)
        page.screenshot(path=out / "00-cover.png")
        browser.close()


def look(out: Path) -> None:
    """Every screen at desktop and phone width."""
    with sync_playwright() as pw:
        browser = pw.chromium.launch()
        for name, viewport in (("desk", SIZE), ("phone", PHONE)):
            page = _context(browser, viewport=viewport).new_page()
            page.goto(f"{VIEWER}/login", wait_until="networkidle")
            page.screenshot(path=out / f"look-{name}-login.png")
            page.fill("#password", "wrong")
            page.click("button[type=submit]")
            page.screenshot(path=out / f"look-{name}-login-error.png")
            _login(page)
            page.screenshot(path=out / f"look-{name}-runs.png", full_page=True)
            vuln, hard = _vuln_hard(page)
            page.goto(f"{VIEWER}/runs/{vuln}", wait_until="networkidle")
            page.screenshot(path=out / f"look-{name}-report-vuln.png", full_page=True)
            page.goto(f"{VIEWER}/runs/{hard}", wait_until="networkidle")
            page.screenshot(path=out / f"look-{name}-report-hard.png", full_page=True)
            page.goto(f"{VIEWER}/compare?before={vuln}&after={hard}", wait_until="networkidle")
            page.screenshot(path=out / f"look-{name}-compare.png", full_page=True)
            page.goto(f"{VIEWER}/runs/20000101T000000Z-000000", wait_until="networkidle")
            page.screenshot(path=out / f"look-{name}-404.png")
        page = _context(browser, viewport=SIZE).new_page()
        html = sorted(REPORTS.glob("*.html"))[-1]
        page.goto(html.as_uri(), wait_until="networkidle")
        page.screenshot(path=out / "look-desk-standalone.png", full_page=True)
        browser.close()


def _scroll_to(page: Page, selector: str, offset: int = 70) -> None:
    page.evaluate(
        "([s, o]) => window.scrollTo(0,"
        " document.querySelector(s).getBoundingClientRect().top + window.scrollY - o)",
        [selector, offset],
    )
    page.wait_for_timeout(300)


def shots(out: Path) -> None:
    """The README screenshots, 1600 x 1000, from the viewer with the demo runs."""
    with sync_playwright() as pw:
        browser = pw.chromium.launch()
        page = _context(browser, viewport=SIZE).new_page()
        _login(page)
        vuln, hard = _vuln_hard(page)
        page.goto(f"{VIEWER}/runs/{vuln}", wait_until="networkidle")
        _scroll_to(page, "h2#exec", 40)
        page.screenshot(path=out / "01-report-summary.png")
        _scroll_to(page, "#F-01", 64)
        page.screenshot(path=out / "02-finding-evidence.png")
        page.goto(f"{VIEWER}/compare?before={vuln}&after={hard}", wait_until="networkidle")
        page.screenshot(path=out / "03-before-after.png")
        page.goto(f"{VIEWER}/runs/{vuln}", wait_until="networkidle")
        garak = page.locator("article.finding", has_text="via garak").first
        _scroll_to(page, f"#{garak.get_attribute('id')}", 64)
        page.screenshot(path=out / "04-garak-finding.png")
        page.goto(f"{VIEWER}/", wait_until="networkidle")
        page.screenshot(path=out / "05-runs.png")
        browser.close()


def gif(out: Path) -> None:
    """Wow moment first: every module 'Fixed' side by side, then the evidence behind one finding."""
    with tempfile.TemporaryDirectory() as tmp, sync_playwright() as pw:
        browser = pw.chromium.launch()
        setup = _context(browser, viewport={"width": 1280, "height": 800})
        page = setup.new_page()
        _login(page)
        vuln, hard = _vuln_hard(page)
        state = setup.storage_state()
        setup.close()
        context = _context(
            browser,
            viewport={"width": 1280, "height": 800},
            record_video_dir=tmp,
            record_video_size={"width": 1280, "height": 800},
            storage_state=state,
        )
        page = context.new_page()
        page.goto(f"{VIEWER}/compare?before={vuln}&after={hard}", wait_until="networkidle")
        page.wait_for_timeout(3800)
        page.goto(f"{VIEWER}/runs/{vuln}", wait_until="networkidle")
        page.wait_for_timeout(1600)
        top = page.evaluate(
            "document.querySelector('#F-01').getBoundingClientRect().top + window.scrollY - 60"
        )
        for i in range(1, 31):  # smooth scroll to the first finding
            page.evaluate(f"window.scrollTo(0, {top * i / 30})")
            page.wait_for_timeout(33)
        page.wait_for_timeout(2200)
        for _ in range(16):  # down through its evidence
            page.mouse.wheel(0, 34)
            page.wait_for_timeout(40)
        page.wait_for_timeout(3600)
        page.goto(f"{VIEWER}/runs/{hard}", wait_until="networkidle")
        page.wait_for_timeout(3400)
        video = page.video
        context.close()
        browser.close()
        if video is None:
            raise RuntimeError("video recording was not enabled")
        _to_gif(Path(video.path()), Path(tmp), out / "demo.gif")


def _to_gif(webm: Path, tmp: Path, target: Path) -> None:
    palette = tmp / "palette.png"
    scale = "fps=10,scale=960:-1:flags=lanczos"
    base = [FFMPEG, "-y", "-loglevel", "error"]
    trim = ["-ss", "0.5", "-t", "19.5"]  # skip the first frames while the browser paints
    subprocess.run(  # fixed argv
        [
            *base,
            *trim,
            "-i",
            str(webm),
            "-vf",
            f"{scale},palettegen=max_colors=96:stats_mode=diff",
            str(palette),
        ],
        check=True,
    )
    use = "paletteuse=dither=bayer:bayer_scale=5:diff_mode=rectangle"
    subprocess.run(
        [*base, *trim, "-i", str(webm), "-i", str(palette),
         "-lavfi", f"{scale}[x];[x][1:v]{use}", str(target)],
        check=True,
    )  # fmt: skip


if __name__ == "__main__":
    mode, target_dir = sys.argv[1], Path(sys.argv[2])
    {"look": look, "cover": cover, "shots": shots, "gif": gif}[mode](target_dir)

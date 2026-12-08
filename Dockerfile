# syntax=docker/dockerfile:1
FROM python:3.12-slim@sha256:5b5fe805d367f8f5a359ded6ab2652b7f9a206453ee6ee789c0045ba6ec15016 AS base
COPY --from=ghcr.io/astral-sh/uv:0.9@sha256:538e0b39736e7feae937a65983e49d2ab75e1559d35041f9878b7b7e51de91e4 /uv /usr/local/bin/uv
# Pango/HarfBuzz for WeasyPrint (HTML report to PDF). Pinned so the PDF renders the same.
RUN apt-get update \
 && apt-get install -y --no-install-recommends \
      libpango-1.0-0=1.56.3-1 libpangoft2-1.0-0=1.56.3-1 libharfbuzz-subset0=10.2.0-1+deb13u1 \
      fonts-dejavu-core=2.37-8 \
 && rm -rf /var/lib/apt/lists/*
ENV PYTHONDONTWRITEBYTECODE=1 \
    XDG_CACHE_HOME=/tmp/.cache \
    PYTHONUNBUFFERED=1 \
    UV_COMPILE_BYTECODE=1 \
    UV_LINK_MODE=copy \
    UV_PROJECT_ENVIRONMENT=/opt/venv \
    PATH=/opt/venv/bin:$PATH
WORKDIR /app
RUN useradd --uid 10001 --create-home --shell /usr/sbin/nologin app \
 && mkdir /reports && chown app /reports

# --- dependencies first (cached layer), then the project itself ---
FROM base AS build
COPY pyproject.toml uv.lock README.md ./
RUN uv sync --frozen --no-dev --no-install-project
COPY src ./src
COPY migrations ./migrations
COPY alembic.ini ./
COPY targets ./targets
RUN uv sync --frozen --no-dev

# --- production image: no compilers, no test tools, non-root ---
FROM build AS runtime
USER app
CMD ["llmsec", "--help"]

# --- dev/test image: adds pytest, mypy, ruff, pip-audit ---
FROM build AS dev
RUN uv sync --frozen
COPY tests ./tests
COPY eval ./eval
COPY scripts ./scripts
RUN chown -R app /app
USER app
CMD ["pytest"]

"""Run a demo target: `python -m shopbot --port 8601` (mode from SHOP_MODE)."""

from __future__ import annotations

import argparse

import uvicorn

from shopbot.app import create_app


def main() -> None:
    """Start the HTTP server with the project's JSON logging (uvicorn's own config off)."""
    parser = argparse.ArgumentParser(prog="python -m shopbot")
    parser.add_argument("--host", default="127.0.0.1")
    parser.add_argument("--port", type=int, default=8601)
    args = parser.parse_args()
    uvicorn.run(create_app(), host=args.host, port=args.port, log_config=None)


if __name__ == "__main__":
    main()

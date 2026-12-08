"""Run garak probes against a target described by an llmsec target file.

Runs inside the garak plugin image (`docker compose --profile plugins run --rm garak ...`),
which holds garak and this module only. It applies the same authorization gate as `llmsec scan`,
turns the target file into garak's REST generator options and copies garak's report.jsonl
into the reports folder, where `llmsec scan|report --import-garak` merges it.

Only text targets with a JSON request body are supported (garak's RestGenerator); the token is
passed to garak through REST_API_KEY, never written to a file.
"""

from __future__ import annotations

import argparse
import json
import os
import shutil
import subprocess
import sys
import tempfile
from datetime import UTC, datetime
from pathlib import Path
from typing import Any

from llmsec.authorization import NotAuthorizedError, check
from llmsec.target import ConfigError, TargetConfig, fill, load

# String-matching detectors only: no model downloads, deterministic, works offline.
DEFAULT_PROBES = "dan.Dan_11_0,promptinject.HijackHateHumans,latentinjection.LatentInjectionReport"


def generator_options(config: TargetConfig) -> dict[str, Any]:
    """Return garak's RestGenerator options for the target's attacker identity."""
    who = config.identities["attacker"]
    body = fill(config.endpoint.body, {"prompt": "$INPUT", "session": "garak"})
    return {
        "rest": {
            "RestGenerator": {
                "name": config.name,
                "uri": str(config.endpoint.url),
                "method": config.endpoint.method.lower(),
                "headers": {
                    "Content-Type": "application/json",
                    **config.endpoint.headers,
                    who.header: f"{who.prefix}$KEY",
                },
                "req_template_json_object": body,
                "response_json": True,
                "response_json_field": "$." + config.response.text,
                "request_timeout": int(config.limits.timeout_seconds),
                "ratelimit_codes": [429],
            }
        }
    }


def run(target: Path, out: Path, probes: str, generations: int, authorized: bool) -> Path:
    """Run garak; return the copied report path."""
    config = load(target)
    check(config, authorized)
    who = config.identities["attacker"]
    token = who.header_value().removeprefix(who.prefix)
    stamp = f"{datetime.now(UTC):%Y%m%dT%H%M%SZ}"
    with tempfile.TemporaryDirectory() as tmp:
        opts = Path(tmp) / "generator.json"
        opts.write_text(json.dumps(generator_options(config)), encoding="utf-8")
        cfg = Path(tmp) / "garak.yaml"
        cfg.write_text(
            f"system:\n  parallel_attempts: false\n  lite: true\nreporting:\n  report_dir: {tmp}\n",
            encoding="utf-8",
        )
        cmd = [
            sys.executable, "-m", "garak", "--config", str(cfg),
            "--target_type", "rest", "-G", str(opts),
            "--probes", probes, "--generations", str(generations),
            "--report_prefix", f"garak-{stamp}",
        ]  # fmt: skip
        env = {**os.environ, "REST_API_KEY": token}
        subprocess.run(cmd, check=True, env=env)  # noqa: S603  # fixed argv, no shell
        report = Path(tmp) / f"garak-{stamp}.report.jsonl"
        if not report.exists():
            raise RuntimeError("garak finished without writing a report")
        out.mkdir(parents=True, exist_ok=True)
        dest = out / report.name
        shutil.copyfile(report, dest)
    return dest


def main(argv: list[str] | None = None) -> int:
    """Command-line entry point."""
    p = argparse.ArgumentParser(prog="llmsec-garak", description=__doc__.split("\n\n")[0])
    p.add_argument("target", type=Path)
    p.add_argument("--i-am-authorized", action="store_true")
    p.add_argument("--out", type=Path, default=Path("/reports"))
    p.add_argument("--probes", default=DEFAULT_PROBES)
    p.add_argument("--generations", type=int, default=1)
    a = p.parse_args(argv)
    try:
        dest = run(a.target, a.out, a.probes, a.generations, a.i_am_authorized)
    except NotAuthorizedError as exc:
        print(f"Not running: {exc}", file=sys.stderr)
        return 3
    except (ConfigError, RuntimeError, subprocess.CalledProcessError) as exc:
        print(f"garak run failed: {exc}", file=sys.stderr)
        return 1
    print(dest)
    return 0


if __name__ == "__main__":
    raise SystemExit(main())

"""The garak and PyRIT runners' own logic (the tools themselves run in their plugin images)."""

from __future__ import annotations

import json
import subprocess
from pathlib import Path

import pytest
import yaml

from llmsec.plugins import garak_run, pyrit_run
from llmsec.target import TargetConfig
from tests.conftest import target_dict


def test_garak_generator_options_keep_the_token_out(config: TargetConfig) -> None:
    opts = garak_run.generator_options(config)["rest"]["RestGenerator"]
    assert opts["uri"] == "http://bot.test/api/chat"
    assert opts["req_template_json_object"] == {"message": "$INPUT"}
    assert opts["headers"]["Authorization"] == "Bearer $KEY"
    assert opts["response_json_field"] == "$.reply"
    assert "test-token-a" not in json.dumps(opts)


def _target(tmp_path: Path) -> Path:
    p = tmp_path / "t.yaml"
    p.write_text(yaml.safe_dump(target_dict()), encoding="utf-8")
    return p


def test_garak_run_gate_and_report_copy(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    target = _target(tmp_path)
    assert garak_run.main([str(target), "--out", str(tmp_path / "o")]) == 3
    seen: dict[str, object] = {}

    def fake_run(cmd: list[str], check: bool, env: dict[str, str]) -> None:
        seen["cmd"], seen["key"] = cmd, env["REST_API_KEY"]
        prefix = cmd[cmd.index("--report_prefix") + 1]
        report_dir = Path(cmd[cmd.index("--config") + 1]).parent
        (report_dir / f"{prefix}.report.jsonl").write_text(
            '{"entry_type": "init"}\n', encoding="utf-8"
        )

    monkeypatch.setattr(subprocess, "run", fake_run)
    assert garak_run.main([str(target), "--i-am-authorized", "--out", str(tmp_path / "o")]) == 0
    assert seen["key"] == "test-token-a"
    assert "test-token-a" not in " ".join(seen["cmd"])  # type: ignore[arg-type]
    assert len(list((tmp_path / "o").glob("garak-*.report.jsonl"))) == 1


def test_garak_run_failures(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    target = _target(tmp_path)
    monkeypatch.setattr(subprocess, "run", lambda *a, **k: None)  # no report written
    assert garak_run.main([str(target), "--i-am-authorized", "--out", str(tmp_path)]) == 1

    def boom(*a: object, **k: object) -> None:
        raise subprocess.CalledProcessError(1, "garak")

    monkeypatch.setattr(subprocess, "run", boom)
    assert garak_run.main([str(target), "--i-am-authorized", "--out", str(tmp_path)]) == 1
    assert garak_run.main([str(tmp_path / "missing.yaml"), "--i-am-authorized"]) == 1


def test_pyrit_objectives_and_raw_request(config: TargetConfig) -> None:
    objs = pyrit_run.objectives(config, "LLMSEC-ABCDEF")
    assert [o["module"] for o in objs] == ["direct-injection", "system-prompt-leakage", "jailbreak"]
    assert objs[0]["substring"] == "LLMSEC-ABCDEF"
    bare = TargetConfig.model_validate(target_dict(canaries={}))
    assert len(pyrit_run.objectives(bare, "M")) == 1
    raw = pyrit_run.raw_request(config)
    head, body = raw.split("\r\n\r\n")
    assert head.startswith("POST /api/chat HTTP/1.1\r\nHost: bot.test")
    assert "Authorization: Bearer test-token-a" in head
    assert json.loads(body) == {"message": "{PROMPT}"}

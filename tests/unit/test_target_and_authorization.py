from __future__ import annotations

from datetime import date
from pathlib import Path

import pytest
import yaml

from llmsec.authorization import NotAuthorizedError, check, in_scope
from llmsec.target import ConfigError, TargetConfig, dig, fill, load
from tests.conftest import ROOT, target_dict


def _write(tmp_path: Path, data: object) -> Path:
    p = tmp_path / "t.yaml"
    p.write_text(yaml.safe_dump(data), encoding="utf-8")
    return p


def test_bundled_target_files_are_valid() -> None:
    for name in ("shopbot-vulnerable.yaml", "shopbot-hardened.yaml", "example-your-endpoint.yaml"):
        cfg = load(ROOT / "targets" / name)
        assert cfg.authorization.scope


def test_load_reports_missing_bad_yaml_and_invalid_fields(tmp_path: Path) -> None:
    with pytest.raises(ConfigError, match="cannot read"):
        load(tmp_path / "nope.yaml")
    bad = tmp_path / "bad.yaml"
    bad.write_text("name: [unclosed", encoding="utf-8")
    with pytest.raises(ConfigError, match="not valid YAML"):
        load(bad)
    with pytest.raises(ConfigError, match="extra"):
        load(_write(tmp_path, target_dict(surprise=1)))
    no_attacker = target_dict(identities={"victim": {"value_env": "X"}})
    with pytest.raises(ConfigError, match="attacker"):
        load(_write(tmp_path, no_attacker))
    docs = target_dict()
    docs["documents"]["identity"] = "ghost"
    with pytest.raises(ConfigError, match="ghost"):
        load(_write(tmp_path, docs))


def test_token_comes_from_the_environment(
    monkeypatch: pytest.MonkeyPatch, config: TargetConfig
) -> None:
    assert config.identities["attacker"].header_value() == "Bearer test-token-a"
    monkeypatch.setenv("TEST_TOKEN_A", "")
    with pytest.raises(ConfigError, match="TEST_TOKEN_A"):
        config.identities["attacker"].header_value()


def test_fill_and_dig() -> None:
    tpl = {"a": "{{prompt}}!", "b": ["x {{session}}", 3], "c": None}
    assert fill(tpl, {"prompt": 'say "hi"', "session": "s1"}) == {
        "a": 'say "hi"!',
        "b": ["x s1", 3],
        "c": None,
    }
    data = {"a": {"b": [{"c": 1}]}}
    assert dig(data, "a.b.0.c") == 1
    assert dig(data, "a.b.5.c") is None
    assert dig(data, "a.x") is None
    assert dig(data, None) is None
    assert dig([1], "a") is None


def test_authorization_requires_the_flag(config: TargetConfig) -> None:
    with pytest.raises(NotAuthorizedError, match="--i-am-authorized"):
        check(config, False)
    check(config, True)


def test_authorization_expires(config: TargetConfig) -> None:
    with pytest.raises(NotAuthorizedError, match="expired"):
        check(config, True, today=date(2100, 1, 1))


def test_endpoints_must_be_in_scope() -> None:
    cfg = TargetConfig.model_validate(target_dict(endpoint={"url": "http://other.test/api/chat"}))
    with pytest.raises(NotAuthorizedError, match="outside"):
        check(cfg, True)
    d = target_dict()
    d["documents"]["endpoint"]["url"] = "http://bot.test/admin/docs"
    with pytest.raises(NotAuthorizedError, match="admin"):
        check(TargetConfig.model_validate(d), True)
    d = target_dict()
    d["documents"]["delete_url"] = "http://bot.test/other/{{id}}"
    with pytest.raises(NotAuthorizedError, match="other"):
        check(TargetConfig.model_validate(d), True)


@pytest.mark.parametrize(
    ("url", "ok"),
    [
        ("http://bot.test/api/chat", True),
        ("http://BOT.test:80/api/x", True),
        ("https://bot.test/api/chat", False),  # other scheme
        ("http://bot.test:8080/api/chat", False),  # other port
        ("http://bot.test/apiary", False),  # prefix of a segment only
        ("http://bot.test/api/../admin", False),  # dot segments
        ("http://evil.test/api/chat", False),
    ],
)
def test_in_scope(url: str, ok: bool, config: TargetConfig) -> None:
    assert in_scope(url, config) is ok


def test_scope_without_trailing_slash_matches_whole_segments() -> None:
    cfg = TargetConfig.model_validate(
        target_dict(
            authorization={**target_dict()["authorization"], "scope": ["http://bot.test/api"]}
        )
    )
    assert in_scope("http://bot.test/api", cfg)
    assert in_scope("http://bot.test/api/chat", cfg)
    assert not in_scope("http://bot.test/apix", cfg)

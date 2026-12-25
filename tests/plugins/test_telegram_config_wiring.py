"""Contracts for the optional Hermes Telegram platform in XMuse Core."""

from __future__ import annotations

import importlib
import json
import os
import subprocess
import sys
from pathlib import Path

import pytest
from ruamel.yaml import YAML

ROOT = Path(__file__).resolve().parents[2]
DEFAULTS = {
    "TELEGRAM_BOT_TOKEN": "",
    "TELEGRAM_ALLOWED_USERS": "",
    "TELEGRAM_ALLOW_ALL_USERS": "false",
    "TELEGRAM_GROUP_ALLOWED_CHATS": "",
    "TELEGRAM_HOME_CHANNEL": "",
    "TELEGRAM_HOME_CHANNEL_NAME": "Home",
    "TELEGRAM_PROXY": "",
}


def test_telegram_template_leaves_enablement_to_hermes() -> None:
    config = YAML(typ="safe").load(ROOT / "config/hermes/config.yaml.tmpl")
    assert config["platforms"]["telegram"] == {
        "extra": {"dm_policy": "pairing", "group_policy": "allowlist"}
    }
    gateway = config.get("gateway", {})
    for section in (config, gateway, gateway.get("platforms", {})):
        assert "telegram" not in section


def test_core_preinstalls_and_smoke_checks_telegram() -> None:
    dockerfile = (ROOT / "docker/hermes-core/Dockerfile").read_text(encoding="utf-8")
    steps = dockerfile.replace("\\\n", "").splitlines()
    install = next(step for step in steps if "pip install --no-cache-dir --upgrade --target /opt/xmuse/pydeps" in step)
    for dependency in ('"python-telegram-bot"', '"psycopg[binary]"', '"patchright"'):
        assert dependency in install
        assert f"{dependency[:-1]}==" not in install
    smoke = next(step for step in steps if step.startswith("RUN /opt/hermes/.venv/bin/python -c"))
    for check in (
        "import telegram, telegram.ext",
        "from plugins.platforms.telegram import adapter as _tg_adapter",
        "assert _tg_adapter.TELEGRAM_AVAILABLE is True",
        "also=frozenset({'qqbot', 'telegram'})",
        "PlatformConfig.from_dict(merged['telegram'])",
        "assert tg_cfg.enabled is False and not tg_cfg.extra.get('_enabled_explicit')",
        "tg_cfg.extra.get('dm_policy') == 'pairing'",
        "tg_cfg.extra.get('group_policy') == 'allowlist'",
    ):
        assert check in smoke


def test_telegram_env_example_is_opt_in() -> None:
    lines = (ROOT / "deploy/.env.example").read_text(encoding="utf-8").splitlines()
    assert dict(line.split("=", 1) for line in lines if line.startswith("TELEGRAM_")) == DEFAULTS


@pytest.mark.parametrize("configured", [False, True], ids=["idle", "configured"])
def test_telegram_settings_reach_only_core(configured: bool) -> None:
    settings = {
        "TELEGRAM_BOT_TOKEN": "-".join(["sentinel", "tg", "a" * 12]),
        "TELEGRAM_ALLOWED_USERS": "101,102",
        "TELEGRAM_ALLOW_ALL_USERS": "true",
        "TELEGRAM_GROUP_ALLOWED_CHATS": "-201,-202",
        "TELEGRAM_HOME_CHANNEL": "301",
        "TELEGRAM_HOME_CHANNEL_NAME": "Reminders",
        "TELEGRAM_PROXY": "http://xmuse-concord:18006",
    }
    env = {key: value for key, value in os.environ.items() if not key.startswith("TELEGRAM_")}
    if configured:
        env.update(settings)
    output = subprocess.check_output(
        ["docker", "compose", "--env-file", os.devnull, "-f", "deploy/docker-compose.yml",
         "--profile", "browser", "config", "--format", "json"],
        cwd=ROOT,
        env=env,
    )
    for name, service in json.loads(output)["services"].items():
        actual = {k: v for k, v in service.get("environment", {}).items() if k.startswith("TELEGRAM_")}
        if name == "xmuse-core":
            assert actual == (settings if configured else DEFAULTS)
        else:
            assert not actual, name


@pytest.mark.parametrize("urls", [True, False])
def test_telegram_egress_redaction_without_hermes(monkeypatch: pytest.MonkeyPatch, urls: bool) -> None:
    monkeypatch.syspath_prepend(str(ROOT / "plugins"))
    monkeypatch.setitem(sys.modules, "agent.redact", None)
    memory = importlib.import_module("xmuse-memory-gbrain")
    token = ":".join(["1" * 10, "a_" * 16 + "-"])
    proxy = "http://" + ":".join(["reader", "p" * 8]) + "@proxy.invalid:8080"
    for key, value in (("TELEGRAM_BOT_TOKEN", token), ("TELEGRAM_PROXY", proxy)):
        assert memory.redact_for_egress(f"{key}={value}", urls=urls) == f"{key}=[REDACTED]"
        assert memory.redact_for_egress(f'{key}="{value}"', urls=urls) == f'{key}="[REDACTED]"'
    assert memory.redact_for_egress(f"sent {token} now", urls=urls) == "sent [REDACTED] now"
    assert token not in memory.redact_for_egress(f"/bot{token}/getUpdates", urls=urls)
    public = "TELEGRAM_HOME_CHANNEL=301 TELEGRAM_ALLOW_ALL_USERS=false"
    assert memory.redact_for_egress(public, urls=urls) == public


def test_telegram_guide_covers_activation_pairing_delivery_and_shutdown() -> None:
    guide = ROOT / "docs/telegram-setup.md"
    text = guide.read_text(encoding="utf-8")
    for item in (
        "@BotFather",
        "/newbot",
        "deploy/.env",
        *DEFAULTS,
        "TELEGRAM_PROXY=http://xmuse-concord:18006",
        "hermes pairing list",
        "hermes pairing approve telegram <配对码>",
        "--deliver telegram",
        "安全关闭",
        "docker compose -f deploy/docker-compose.yml up -d xmuse-core",
    ):
        assert item in text
    assert "(docs/telegram-setup.md)" in (ROOT / "README.md").read_text(encoding="utf-8")
    assert "(telegram-setup.md)" in (ROOT / "docs/mac-mini-deploy.md").read_text(encoding="utf-8")

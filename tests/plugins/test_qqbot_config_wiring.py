"""Behavior & contract tests for optional mobile QQ chat wiring (Hermes official qqbot plugin)."""

from __future__ import annotations

import importlib.util
import json
import os
import subprocess
import sys
from pathlib import Path
from typing import Any

import pytest

REPO_ROOT = Path(__file__).resolve().parents[2]
CONFIG_TMPL = REPO_ROOT / "config" / "hermes" / "config.yaml.tmpl"
ENV_EXAMPLE = REPO_ROOT / "deploy" / ".env.example"
COMPOSE_FILE = REPO_ROOT / "deploy" / "docker-compose.yml"
ENTRYPOINT = REPO_ROOT / "docker" / "hermes-core" / "entrypoint.sh"
QQ_SETUP_DOC = REPO_ROOT / "docs" / "qq-setup.md"
MEMORY_PLUGIN_DIR = REPO_ROOT / "plugins" / "xmuse-memory-gbrain"

EXPECTED_QQ_ENV_VARS = (
    "QQ_APP_ID",
    "QQ_CLIENT_SECRET",
    "QQ_ALLOWED_USERS",
    "QQ_GROUP_ALLOWED_USERS",
    "QQ_ALLOW_ALL_USERS",
    "QQBOT_HOME_CHANNEL",
    "QQBOT_HOME_CHANNEL_NAME",
)


def _load_memory_plugin() -> Any:
    spec = importlib.util.spec_from_file_location(
        "xmuse_memory_gbrain",
        MEMORY_PLUGIN_DIR / "__init__.py",
        submodule_search_locations=[str(MEMORY_PLUGIN_DIR)],
    )
    assert spec is not None and spec.loader is not None
    mod = importlib.util.module_from_spec(spec)
    sys.modules["xmuse_memory_gbrain"] = mod
    spec.loader.exec_module(mod)
    return mod


def _parse_env_example(path: Path) -> dict[str, str]:
    values: dict[str, str] = {}
    for raw_line in path.read_text(encoding="utf-8").splitlines():
        line = raw_line.strip()
        if not line or line.startswith("#") or "=" not in line:
            continue
        key, val = line.split("=", 1)
        values[key.strip()] = val.strip()
    return values


def _iter_qqbot_yaml_slots(cfg: dict[str, Any]) -> list[tuple[str, dict[str, Any]]]:
    """Every config.yaml slot Hermes gateway/config_loader.py merges for qqbot."""
    gateway = cfg.get("gateway") if isinstance(cfg.get("gateway"), dict) else {}
    candidates = (
        ("qqbot", cfg.get("qqbot")),
        ("platforms.qqbot", (cfg.get("platforms") or {}).get("qqbot") if isinstance(cfg.get("platforms"), dict) else None),
        ("gateway.qqbot", gateway.get("qqbot")),
        (
            "gateway.platforms.qqbot",
            (gateway.get("platforms") or {}).get("qqbot") if isinstance(gateway.get("platforms"), dict) else None,
        ),
    )
    return [(label, block) for label, block in candidates if isinstance(block, dict)]


def _run_entrypoint(
    tmp_path: Path, extra_env: dict[str, str]
) -> tuple[subprocess.CompletedProcess[str], Path]:
    hermes_home = tmp_path / "hermes-home"
    hermes_home.mkdir(parents=True, exist_ok=True)
    api_key_file = tmp_path / "api-auth" / "api_server.key"

    env = {
        "PATH": os.environ.get("PATH", "/usr/bin:/bin"),
        "HERMES_HOME": str(hermes_home),
        "XMUSE_CONFIG_TEMPLATE": str(CONFIG_TMPL),
        "XMUSE_MEMORY_PLUGIN_DIR": str(MEMORY_PLUGIN_DIR),
        "HERMES_PYTHON": sys.executable,
        "API_SERVER_KEY_FILE": str(api_key_file),
        "API_SERVER_KEY": "a" * 32,
    }
    env.update(extra_env)

    # Probe script executed via `exec "$@"` proves the child process actually ran and received env.
    probe = (
        "import json, os; "
        f"keys = {list(EXPECTED_QQ_ENV_VARS)!r}; "
        "print('ENV_DUMP=' + json.dumps({k: os.environ.get(k, '') for k in keys}))"
    )
    proc = subprocess.run(
        ["sh", str(ENTRYPOINT), sys.executable, "-c", probe],
        env=env,
        capture_output=True,
        text=True,
        check=False,
        timeout=20,
    )
    return proc, hermes_home


def _extract_env_dump(stdout: str) -> tuple[str, dict[str, str]]:
    lines = stdout.splitlines()
    dump_indices = [i for i, ln in enumerate(lines) if ln.startswith("ENV_DUMP=")]
    assert len(dump_indices) == 1, f"expected probe exec to emit ENV_DUMP once, got stdout={stdout!r}"
    idx = dump_indices[0]
    pre_probe = "\n".join(lines[:idx]).strip()
    payload = json.loads(lines[idx].split("ENV_DUMP=", 1)[1])
    return pre_probe, payload


def test_config_template_keeps_all_qqbot_slots_unblocked_with_safe_policies() -> None:
    mem_mod = _load_memory_plugin()
    cfg = mem_mod.load_yaml_mapping(CONFIG_TMPL.read_text(encoding="utf-8"))
    mem_mod.assert_builtin_memory_disabled(cfg)

    slots = _iter_qqbot_yaml_slots(cfg)
    assert [label for label, _ in slots] == ["platforms.qqbot"], (
        f"unexpected duplicate or nested qqbot blocks that could override enablement: {[s[0] for s in slots]}"
    )
    for label, block in slots:
        # Hermes gateway/config_loader.py sets `_enabled_explicit` whenever any merged slot sets `enabled`.
        assert "enabled" not in block, (
            f"{label} must omit `enabled` so unset env stays idle while configured env auto-enables qqbot"
        )
        extra = block.get("extra")
        assert isinstance(extra, dict)
        assert extra.get("dm_policy") == "pairing"
        assert extra.get("group_policy") == "allowlist"
        assert not extra.get("app_id")
        assert not extra.get("client_secret")

    # Verify Dockerfile build smoke test exercises real upstream Hermes merge_platform_sections on this template.
    dockerfile_text = (REPO_ROOT / "docker" / "hermes-core" / "Dockerfile").read_text(encoding="utf-8")
    assert "merge_platform_sections" in dockerfile_text
    assert "_enabled_explicit" in dockerfile_text


def test_env_example_and_compose_map_distinct_qqbot_sentinels_without_secrets() -> None:
    env_vars = _parse_env_example(ENV_EXAMPLE)
    for key in EXPECTED_QQ_ENV_VARS:
        assert key in env_vars, f"deploy/.env.example missing {key}"
    assert "QQ_SANDBOX" not in env_vars, "unused QQ_SANDBOX must not be advertised"

    assert env_vars["QQ_APP_ID"] == ""
    assert env_vars["QQ_CLIENT_SECRET"] == ""
    assert env_vars["QQ_ALLOW_ALL_USERS"].lower() == "false"

    sentinels = {
        "QQ_APP_ID": "-".join(["sentinel", "app", "101"]),
        "QQ_CLIENT_SECRET": "-".join(["sentinel", "sec", "202", "0" * 12]),
        "QQ_ALLOWED_USERS": "openid-dm-a,openid-dm-b",
        "QQ_GROUP_ALLOWED_USERS": "openid-grp-c",
        "QQ_ALLOW_ALL_USERS": "false",
        "QQBOT_HOME_CHANNEL": "openid-home-99",
        "QQBOT_HOME_CHANNEL_NAME": "MyQQ",
    }
    compose_env = os.environ.copy()
    compose_env.update(sentinels)
    proc = subprocess.run(
        ["docker", "compose", "-f", str(COMPOSE_FILE), "config", "--format", "json"],
        env=compose_env,
        capture_output=True,
        text=True,
        check=False,
    )
    assert proc.returncode == 0, proc.stderr
    compose = json.loads(proc.stdout)
    core_env = compose["services"]["xmuse-core"]["environment"]
    assert "QQ_SANDBOX" not in core_env
    for key, expected_val in sentinels.items():
        assert core_env.get(key) == expected_val, (
            f"xmuse-core compose mapping mismatch for {key}: got {core_env.get(key)!r}"
        )

    assert QQ_SETUP_DOC.is_file()
    doc_text = QQ_SETUP_DOC.read_text(encoding="utf-8")
    for required_token in (
        "QQ_APP_ID",
        "QQ_CLIENT_SECRET",
        "QQBOT_HOME_CHANNEL",
        "hermes pairing approve qqbot",
        "--deliver qqbot",
        "onebot-platform",
    ):
        assert required_token in doc_text
    assert "QQ_SANDBOX" not in doc_text


def test_entrypoint_stays_completely_silent_and_execs_when_qq_unset(tmp_path: Path) -> None:
    proc, hermes_home = _run_entrypoint(tmp_path, extra_env={})
    assert proc.returncode == 0, proc.stderr
    assert (hermes_home / "config.yaml").is_file()
    pre_probe_stdout, dumped = _extract_env_dump(proc.stdout)
    assert pre_probe_stdout == ""
    assert proc.stderr == ""
    assert dumped["QQ_APP_ID"] == ""
    assert dumped["QQ_CLIENT_SECRET"] == ""


@pytest.mark.parametrize(
    ("set_key", "missing_key", "sentinel_value"),
    [
        ("QQ_APP_ID", "QQ_CLIENT_SECRET", "-".join(["qq", "only", "app", "0001"])),
        ("QQ_CLIENT_SECRET", "QQ_APP_ID", "-".join(["qq", "only", "sec", "0" * 16])),
    ],
)
def test_entrypoint_warns_without_leaking_on_either_half_configured_credential(
    tmp_path: Path, set_key: str, missing_key: str, sentinel_value: str
) -> None:
    proc, _ = _run_entrypoint(tmp_path, extra_env={set_key: sentinel_value})
    assert proc.returncode == 0, proc.stderr
    pre_probe_stdout, dumped = _extract_env_dump(proc.stdout)
    assert pre_probe_stdout == ""
    assert sentinel_value not in proc.stderr
    assert set_key in proc.stderr and missing_key in proc.stderr
    assert dumped[set_key] == sentinel_value
    assert dumped[missing_key] == ""


def test_entrypoint_passes_qq_env_silently_without_logging_secret(tmp_path: Path) -> None:
    fake_app_id = "-".join(["qq", "test", "app", "1001"])
    fake_secret = "-".join(["qq", "test", "sec", "0" * 16])
    home_channel = "-".join(["openid", "home", "0001"])

    extra_env = {
        "QQ_APP_ID": fake_app_id,
        "QQ_CLIENT_SECRET": fake_secret,
        "QQBOT_HOME_CHANNEL": home_channel,
        "QQ_ALLOWED_USERS": "openid-user-1",
    }
    proc, _ = _run_entrypoint(tmp_path, extra_env=extra_env)
    assert proc.returncode == 0, proc.stderr
    pre_probe_stdout, dumped = _extract_env_dump(proc.stdout)

    # Entrypoint emits zero credential material to stdout/stderr.
    assert pre_probe_stdout == ""
    assert proc.stderr == ""
    assert fake_app_id not in pre_probe_stdout
    assert fake_secret not in pre_probe_stdout
    assert fake_secret not in proc.stderr

    assert dumped["QQ_APP_ID"] == fake_app_id
    assert dumped["QQ_CLIENT_SECRET"] == fake_secret
    assert dumped["QQBOT_HOME_CHANNEL"] == home_channel
    assert dumped["QQ_ALLOWED_USERS"] == "openid-user-1"

    # Verify memory egress redaction also scrubs secret key-value patterns if ever echoed.
    mem_mod = _load_memory_plugin()
    scrubbed = mem_mod.redact_for_egress(f"QQ_CLIENT_SECRET={fake_secret}")
    assert fake_secret not in scrubbed
    assert "[REDACTED]" in scrubbed

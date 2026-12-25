from __future__ import annotations

import json
import subprocess
import sys
from pathlib import Path

import pytest

REPO_ROOT = Path(__file__).resolve().parent.parent
sys.path.insert(0, str(REPO_ROOT / "scripts"))

import verify_upstream_lock as verifier  # noqa: E402

VALID_SHA_A = "a" * 40
VALID_SHA_B = "b" * 40
VALID_SHA256_A = "1" * 64
VALID_SHA256_B = "2" * 64
VALID_SHA256_C = "3" * 64
VALID_SHA256_D = "4" * 64


def _make_valid_lock() -> dict:
    return {
        "schema_version": 1,
        "upstreams": {
            "hermes_agent": {
                "repo": "NousResearch/hermes-agent",
                "license": "MIT",
                "ref": VALID_SHA_A,
                "integration": "pip-install-in-core-image",
            },
            "gbrain": {
                "repo": "garrytan/gbrain",
                "license": "MIT",
                "ref": VALID_SHA_B,
                "integration": "dedicated-http-daemon-image",
            },
            "steel_browser": {
                "repo": "steel-dev/steel-browser",
                "license": "Apache-2.0",
                "image": f"ghcr.io/steel-dev/steel-browser@sha256:{VALID_SHA256_A}",
                "integration": "compose-5-cell-pool",
            },
            "patchright": {
                "repo": "Kaliiiiiiiiii-Vinyzu/patchright",
                "license": "Apache-2.0",
                "version": "latest",
                "integration": "python-dep-in-browser-plugin",
            },
            "concord": {
                "repo": "concord-net/concord",
                "license": "GPL-3.0-or-later",
                "release_tag": "v0.1.1+3",
                "assets": {
                    "linux_arm64": "concord-v0.1.1.3-aarch64-unknown-linux-musl.tar.gz",
                    "linux_amd64": "concord-v0.1.1.3-x86_64-unknown-linux-musl.tar.gz",
                },
                "sha256": {
                    "linux_arm64": VALID_SHA256_B,
                    "linux_amd64": VALID_SHA256_C,
                },
                "integration": "isolated-gpl3-sidecar-image",
            },
            "postgres_pgvector": {
                "image": f"pgvector/pgvector:1.0.0-pg18@sha256:{VALID_SHA256_D}",
                "integration": "compose-database",
            },
        },
    }


def _make_valid_compose() -> str:
    return f"""services:
  xmuse-postgres:
    image: pgvector/pgvector:1.0.0-pg18@sha256:{VALID_SHA256_D}
    volumes:
      - "${{XMUSE_DATA_DIR:-~/.xmuse}}/postgres:/var/lib/postgresql"
    networks:
      - xmuse-internal
    healthcheck:
      test: ["CMD-SHELL", "pg_isready"]
  xmuse-gbrain:
    build:
      context: ../docker/gbrain
    volumes:
      - "${{XMUSE_DATA_DIR:-~/.xmuse}}/gbrain:/data/gbrain"
    networks:
      - xmuse-internal
      - xmuse-egress
    healthcheck:
      test: ["CMD-SHELL", "curl -fsS http://127.0.0.1:3131/health"]
  xmuse-concord:
    build:
      context: ../docker/concord-sidecar
    volumes:
      - "${{XMUSE_DATA_DIR:-~/.xmuse}}/concord:/data/concord"
    networks:
      - xmuse-internal
      - xmuse-egress
    healthcheck:
      test: ["CMD-SHELL", "curl -fsS http://127.0.0.1:9090/health"]
  xmuse-core:
    build:
      context: ../docker/hermes-core
    volumes:
      - "${{XMUSE_DATA_DIR:-~/.xmuse}}/hermes:/opt/data"
    ports:
      - "127.0.0.1:8080:8080"
    networks:
      - xmuse-internal
      - xmuse-egress
    healthcheck:
      test: ["CMD", "python3", "-c", "from gateway.status import read_runtime_status"]

networks:
  xmuse-internal:
    internal: true
  xmuse-browser-net:
    internal: true
  xmuse-egress:
    driver: bridge
"""


def _make_valid_repo(tmp_path: Path) -> Path:
    (tmp_path / "deploy").mkdir(parents=True)
    (tmp_path / "docker" / "hermes-core").mkdir(parents=True)
    (tmp_path / "docker" / "gbrain").mkdir(parents=True)
    (tmp_path / "docker" / "concord-sidecar").mkdir(parents=True)
    (tmp_path / ".github" / "workflows").mkdir(parents=True)

    (tmp_path / "deploy" / "upstream.lock.json").write_text(
        json.dumps(_make_valid_lock(), indent=2),
        encoding="utf-8",
    )
    (tmp_path / "deploy" / "docker-compose.yml").write_text(
        _make_valid_compose(),
        encoding="utf-8",
    )
    (tmp_path / "docker" / "hermes-core" / "Dockerfile").write_text(
        f"FROM python:3.14-slim\n"
        f"ARG HERMES_REPO=NousResearch/hermes-agent\nARG HERMES_REF={VALID_SHA_A}\n"
        "RUN /usr/local/bin/python3 -m pip install --no-cache-dir --upgrade --target /opt/xmuse/pydeps \\\n"
        '  "psycopg[binary]" \\\n  "python-telegram-bot" \\\n  "patchright" && \\\n'
        "    /usr/local/bin/python3 -m pip install --no-cache-dir --upgrade --no-deps --target /opt/xmuse/pydeps \\\n"
        '  "exa-py" \\\n  "firecrawl-py" \\\n  "nest-asyncio" && \\\n    echo ready\n',
        encoding="utf-8",
    )
    (tmp_path / "docker" / "gbrain" / "Dockerfile").write_text(
        f"FROM oven/bun:1.4.4-slim\nARG GBRAIN_REPO=garrytan/gbrain\nARG GBRAIN_REF={VALID_SHA_B}\n",
        encoding="utf-8",
    )
    (tmp_path / "docker" / "concord-sidecar" / "Dockerfile").write_text(
        "FROM alpine:3.21\n"
        "ARG CONCORD_RELEASE_TAG=v0.1.1+3\n"
        "ARG CONCORD_ASSET_ARM64=concord-v0.1.1.3-aarch64-unknown-linux-musl.tar.gz\n"
        "ARG CONCORD_ASSET_AMD64=concord-v0.1.1.3-x86_64-unknown-linux-musl.tar.gz\n"
        f"ARG CONCORD_SHA256_ARM64={VALID_SHA256_B}\n"
        f"ARG CONCORD_SHA256_AMD64={VALID_SHA256_C}\n",
        encoding="utf-8",
    )
    (tmp_path / ".github" / "workflows" / "ci.yml").write_text(
        "name: CI\njobs:\n  test:\n    steps:\n      - uses: actions/checkout@"
        + VALID_SHA_A
        + "\n",
        encoding="utf-8",
    )
    (tmp_path / "README.md").write_text(
        "Docs mentioning bare schemes `ss://` and `vless://` are allowed.\n",
        encoding="utf-8",
    )
    return tmp_path


def test_real_repository_passes() -> None:
    assert verifier.verify_repo(REPO_ROOT) == []


@pytest.fixture
def compose_services(monkeypatch: pytest.MonkeyPatch) -> dict:
    monkeypatch.setenv("POSTGRES_USER", "tester")
    monkeypatch.setenv("POSTGRES_PASSWORD", "placeholder")
    monkeypatch.setenv("POSTGRES_DB", "shared")
    monkeypatch.setenv("XMUSE_WEB_PORT", "18090")
    monkeypatch.setenv("XMUSE_CHROME_01_CDP_URL", "ws://steel:3000/")
    compose, error = verifier._load_compose_json(REPO_ROOT / "deploy" / "docker-compose.yml")
    assert compose is not None, error
    return compose["services"]


def test_gbrain_and_maintenance_explicitly_target_shared_postgres(compose_services: dict) -> None:
    postgres = compose_services["xmuse-postgres"]["environment"]
    expected = (
        f"postgresql://{postgres['POSTGRES_USER']}:{postgres['POSTGRES_PASSWORD']}"
        f"@xmuse-postgres:5432/{postgres['POSTGRES_DB']}?sslmode=disable"
    )
    for name in ("xmuse-gbrain", "xmuse-gbrain-maintenance"):
        env = compose_services[name]["environment"]
        assert env["GBRAIN_DATABASE_URL"] == expected
        assert "DATABASE_URL" not in env


def test_web_publishes_loopback_port_and_isolated_services_stay_internal(compose_services: dict) -> None:
    web = compose_services["xmuse-web"]
    assert set(web["networks"]) == {"xmuse-internal", "xmuse-egress"}
    (port,) = web["ports"]
    assert (port["host_ip"], str(port["published"]), port["target"]) == ("127.0.0.1", "18090", 8080)
    cells = [f"xmuse-chrome-0{i}" for i in range(1, 6)]
    for name in ("xmuse-postgres", "xmuse-arbiter", *cells):
        assert set(compose_services[name]["networks"]) == {"xmuse-internal"}
        assert not compose_services[name].get("ports")


def test_arbiter_receives_cell_cdp_override(compose_services: dict) -> None:
    env = compose_services["xmuse-arbiter"]["environment"]
    assert env["XMUSE_CHROME_01_CDP_URL"] == "ws://steel:3000/"


def test_hermes_entrypoint_creates_and_repairs_private_runtime_dir(tmp_path: Path) -> None:
    runtime = tmp_path / "runtime"
    env = {
        "HERMES_HOME": str(tmp_path / "data"),
        "XDG_RUNTIME_DIR": str(runtime),
        "API_SERVER_KEY": "unused",
    }
    command = ["sh", str(REPO_ROOT / "docker" / "hermes-core" / "entrypoint.sh"), "printenv", "XDG_RUNTIME_DIR"]
    for attempt in range(2):
        if attempt:
            runtime.chmod(0o755)
        output = subprocess.check_output(command, env=env, text=True)
        assert output.strip() == str(runtime)
        assert runtime.is_dir()
        assert runtime.stat().st_mode & 0o777 == 0o700


def test_valid_repo_passes(tmp_path: Path) -> None:
    repo = _make_valid_repo(tmp_path)
    assert verifier.verify_repo(repo) == []


def test_concord_latest_tag_allowed_but_missing_assets_or_sha_fails(tmp_path: Path) -> None:
    repo = _make_valid_repo(tmp_path)
    lock = _make_valid_lock()
    lock["upstreams"]["concord"]["release_tag"] = "latest"
    (repo / "deploy" / "upstream.lock.json").write_text(json.dumps(lock), encoding="utf-8")
    concord_df = repo / "docker" / "concord-sidecar" / "Dockerfile"
    concord_df.write_text(
        concord_df.read_text(encoding="utf-8").replace("v0.1.1+3", "latest"),
        encoding="utf-8",
    )
    assert verifier.verify_repo(repo) == []

    del lock["upstreams"]["concord"]["assets"]
    del lock["upstreams"]["concord"]["sha256"]["linux_arm64"]
    (repo / "deploy" / "upstream.lock.json").write_text(json.dumps(lock), encoding="utf-8")
    errors = verifier.verify_repo(repo)
    assert any("concord.assets" in e for e in errors)
    assert any("linux_arm64" in e for e in errors)


def test_concord_dockerfile_pin_drift_and_compose_guards_fail(tmp_path: Path) -> None:
    repo = _make_valid_repo(tmp_path)
    concord_df = repo / "docker" / "concord-sidecar" / "Dockerfile"
    concord_df.write_text(
        concord_df.read_text(encoding="utf-8")
        .replace("v0.1.1+3", "v0.0.1")
        .replace(VALID_SHA256_B, "9" * 64),
        encoding="utf-8",
    )
    bad_compose = (
        _make_valid_compose()
        .replace(
            '      - "${XMUSE_DATA_DIR:-~/.xmuse}/concord:/data/concord"',
            '      - "${XMUSE_DATA_DIR:-~/.xmuse}/concord:/tmp/wrong"',
        )
        .replace(
            "    build:\n      context: ../docker/concord-sidecar",
            '    build:\n      context: ../docker/concord-sidecar\n      args:\n        CONCORD_RELEASE_TAG: v0.1.1+3\n    ports:\n      - "127.0.0.1:17890:17890"',
        )
    )
    (repo / "deploy" / "docker-compose.yml").write_text(bad_compose, encoding="utf-8")

    errors = verifier.verify_repo(repo)
    assert any("CONCORD_RELEASE_TAG" in e and "Dockerfile" in e for e in errors)
    assert any("CONCORD_SHA256_ARM64" in e for e in errors)
    assert any("xmuse-concord" in e and "/data/concord" in e for e in errors)
    assert any("xmuse-concord" in e and "host ports" in e for e in errors)
    assert any("duplicate CONCORD_RELEASE_TAG" in e for e in errors)


def test_missing_steel_repo_null_integration_and_pg16_downgrade_fail(
    tmp_path: Path,
) -> None:
    repo = _make_valid_repo(tmp_path)
    lock = _make_valid_lock()
    del lock["upstreams"]["steel_browser"]["repo"]
    lock["upstreams"]["patchright"]["integration"] = None
    lock["upstreams"]["postgres_pgvector"]["image"] = f"pgvector/pgvector:pg16@sha256:{VALID_SHA256_D}"
    (repo / "deploy" / "upstream.lock.json").write_text(json.dumps(lock), encoding="utf-8")

    errors = verifier.verify_repo(repo)
    assert any("steel_browser.repo" in e for e in errors)
    assert any("patchright.integration" in e for e in errors)
    assert any("pg18" in e for e in errors)


@pytest.mark.parametrize("bad_version", ["1.64.4", ">=1.64.0"])
def test_unpinned_hermes_ref_and_patchright_version_fail(tmp_path: Path, bad_version: str) -> None:
    repo = _make_valid_repo(tmp_path)
    lock = _make_valid_lock()
    lock["upstreams"]["hermes_agent"]["ref"] = "main"
    lock["upstreams"]["patchright"]["version"] = bad_version
    (repo / "deploy" / "upstream.lock.json").write_text(json.dumps(lock), encoding="utf-8")

    errors = verifier.verify_repo(repo)
    assert any("hermes_agent" in e and "40" in e for e in errors)
    assert any("patchright" in e and "version" in e for e in errors)


@pytest.mark.parametrize(
    "dependency",
    [
        "psycopg[binary]",
        "python-telegram-bot",
        "patchright",
        "exa-py",
        "firecrawl-py",
        "nest-asyncio",
    ],
)
@pytest.mark.parametrize("specifier", ["==1.2.3", ">=1.0.0", "<=2.0.0", "~=1.2", ">1.0", "<2.0", "!=1.5.0"])
def test_plugin_runtime_dependency_versions_must_remain_unpinned(
    tmp_path: Path, dependency: str, specifier: str
) -> None:
    repo = _make_valid_repo(tmp_path)
    dockerfile = repo / "docker" / "hermes-core" / "Dockerfile"
    content = dockerfile.read_text(encoding="utf-8")
    content = content.replace(f'"{dependency}"', f'"{dependency}{specifier}"')
    dockerfile.write_text(content, encoding="utf-8")

    errors = verifier.verify_dockerfile_pins(repo, _make_valid_lock())
    assert any("plugin dependency" in error and dependency in error for error in errors)


@pytest.mark.parametrize("dependency", ["exa-py", "firecrawl-py", "nest-asyncio"])
def test_search_sdk_plugin_dependencies_must_be_installed(
    tmp_path: Path, dependency: str
) -> None:
    repo = _make_valid_repo(tmp_path)
    dockerfile = repo / "docker" / "hermes-core" / "Dockerfile"
    content = dockerfile.read_text(encoding="utf-8")
    content = content.replace(f'"{dependency}" \\\n', "")
    content = content.replace(f'"{dependency}" &&', "&&")
    dockerfile.write_text(content, encoding="utf-8")

    errors = verifier.verify_dockerfile_pins(repo, _make_valid_lock())
    assert any(
        f"plugin dependency {dependency} missing from /opt/xmuse/pydeps install" in error
        for error in errors
    )


def test_patchright_build_arg_is_rejected(tmp_path: Path) -> None:
    repo = _make_valid_repo(tmp_path)
    dockerfile = repo / "docker" / "hermes-core" / "Dockerfile"
    dockerfile.write_text(
        dockerfile.read_text(encoding="utf-8") + "ARG PATCHRIGHT_VERSION=latest\n",
        encoding="utf-8",
    )

    errors = verifier.verify_dockerfile_pins(repo, _make_valid_lock())
    assert any("ARG PATCHRIGHT_VERSION" in error for error in errors)


def test_unpinned_image_digest_fails(tmp_path: Path) -> None:
    repo = _make_valid_repo(tmp_path)
    lock = _make_valid_lock()
    lock["upstreams"]["steel_browser"]["image"] = "ghcr.io/steel-dev/steel-browser:latest"
    (repo / "deploy" / "upstream.lock.json").write_text(json.dumps(lock), encoding="utf-8")

    errors = verifier.verify_repo(repo)
    assert any("steel_browser" in e and "sha256" in e for e in errors)


@pytest.mark.parametrize(
    ("scheme", "payload"),
    [
        ("ss", "YWVzLTI1Ni1nY206cGFzc3dvcmQ@1.2.3.4:8388#node1"),
        ("vmess", "eyJhZGQiOiIxLjIuMy40In0="),
        ("vless", "11111111-2222-3333-4444-555555555555@example.invalid:443?security=reality"),
        ("trojan", "secretpass@example.invalid:443#hk"),
        ("hysteria2", "authpass@example.invalid:443/?sni=example.invalid"),
    ],
)
def test_proxy_subscription_uri_leak_fails_even_under_tests_dir(
    tmp_path: Path, scheme: str, payload: str
) -> None:
    repo = _make_valid_repo(tmp_path)
    tests_dir = repo / "tests"
    tests_dir.mkdir()
    (tests_dir / "leaked_fixture.txt").write_text(f"node={scheme}://{payload}\n", encoding="utf-8")

    errors = verifier.verify_repo(repo)
    assert any("proxy subscription URI" in e and "tests/leaked_fixture.txt" in e for e in errors)


def test_vendored_upstream_path_fails_without_gpl_header(tmp_path: Path) -> None:
    repo = _make_valid_repo(tmp_path)
    vendored = repo / "vendor" / "patchright"
    vendored.mkdir(parents=True)
    (vendored / "client.py").write_text("# plain MIT file\n", encoding="utf-8")

    errors = verifier.verify_repo(repo)
    assert any("vendored upstream path" in e for e in errors)


def test_vendored_upstream_manifest_and_concord_workspace_cargo_fail(tmp_path: Path) -> None:
    repo = _make_valid_repo(tmp_path)
    copied = repo / "copied_upstream"
    copied.mkdir()
    (copied / "package.json").write_text('{"name": "gbrain"}\n', encoding="utf-8")

    concord_ws = repo / "upstreams" / "concord"
    concord_ws.mkdir(parents=True)
    (concord_ws / "Cargo.toml").write_text("[workspace]\nmembers = [\"core\"]\n", encoding="utf-8")

    errors = verifier.verify_repo(repo)
    assert any("vendored upstream manifest" in e for e in errors)
    assert any("upstreams/concord/Cargo.toml" in e for e in errors)


def test_gpl_header_in_source_file_fails_independently(tmp_path: Path) -> None:
    repo = _make_valid_repo(tmp_path)
    src = repo / "plugins"
    src.mkdir()
    (src / "bad.py").write_text(f"# {'SPDX-License-Identifier'}: {'GPL'}-3.0-or-later\n", encoding="utf-8")

    errors = verifier.verify_repo(repo)
    assert any("GPL license header" in e for e in errors)


def test_compose_non_internal_postgres_or_profiled_chrome_cell_network_fails(tmp_path: Path) -> None:
    repo = _make_valid_repo(tmp_path)
    bad_compose = (
        _make_valid_compose()
        .replace(
            "  xmuse-browser-net:\n    internal: true",
            "  xmuse-browser-net:\n    driver: bridge",
        )
        .replace(
            "    networks:\n      - xmuse-internal\n    healthcheck:\n      test: [\"CMD-SHELL\", \"pg_isready\"]",
            "    ports:\n      - \"127.0.0.1:5432:5432\"\n    networks:\n      - xmuse-internal\n      - xmuse-egress\n    healthcheck:\n      test: [\"CMD-SHELL\", \"pg_isready\"]",
        )
        .replace(
            "\nnetworks:\n",
            "\n  xmuse-chrome-01:\n    profiles: [browser]\n    image: ghcr.io/steel-dev/steel-browser@sha256:"
            + VALID_SHA256_A
            + "\n    ports:\n      - \"127.0.0.1:9222:9222\"\n    networks:\n      - xmuse-browser-net\n      - xmuse-egress\n\nnetworks:\n",
        )
    )
    (repo / "deploy" / "docker-compose.yml").write_text(bad_compose, encoding="utf-8")

    errors = verifier.verify_repo(repo)
    assert any("xmuse-browser-net" in e and "internal: true" in e for e in errors)
    assert any("xmuse-postgres" in e and "internal" in e for e in errors)
    assert any("xmuse-postgres" in e and "ports" in e for e in errors)
    assert any("xmuse-chrome-01" in e and "xmuse-egress" in e for e in errors)
    assert any("xmuse-chrome-01" in e and "ports" in e for e in errors)


def test_compose_env_override_traversal_long_bind_duplicate_arg_and_drift_fail(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    repo = _make_valid_repo(tmp_path)
    # Caller passing XMUSE_DATA_DIR=./data must fail instead of being silently overridden.
    monkeypatch.setenv("XMUSE_DATA_DIR", "./data")
    env_errors = verifier.verify_repo(repo)
    assert any("xmuse-postgres" in e and "~/.xmuse" in e for e in env_errors)
    monkeypatch.delenv("XMUSE_DATA_DIR")

    bad_compose = (
        _make_valid_compose()
        .replace(
            '      - "${XMUSE_DATA_DIR:-~/.xmuse}/postgres:/var/lib/postgresql"',
            '      - type: bind\n        source: ./data/postgres\n        target: /var/lib/postgresql',
        )
        .replace(
            '      - "${XMUSE_DATA_DIR:-~/.xmuse}/gbrain:/data/gbrain"',
            '      - ${XMUSE_DATA_DIR:-~/.xmuse}/../escaped:/data/gbrain',
        )
        .replace(
            "    build:\n      context: ../docker/gbrain",
            "    build:\n      context: ../docker/gbrain\n      args:\n        GBRAIN_REF: main",
        )
    )
    (repo / "deploy" / "docker-compose.yml").write_text(bad_compose, encoding="utf-8")
    (repo / "docker" / "hermes-core" / "Dockerfile").write_text(
        f"FROM python:3.14-slim\nARG HERMES_REF={'f' * 40}\n",
        encoding="utf-8",
    )

    errors = verifier.verify_repo(repo)
    assert any("xmuse-postgres" in e and "~/.xmuse" in e for e in errors)
    assert any("xmuse-gbrain" in e and "~/.xmuse" in e for e in errors)
    assert any("duplicate GBRAIN_REF" in e for e in errors)
    assert any("HERMES_REF" in e for e in errors)


def test_compose_wrong_mount_target_disabled_or_shallow_healthcheck_fails(tmp_path: Path) -> None:
    repo = _make_valid_repo(tmp_path)
    bad_compose = (
        _make_valid_compose()
        .replace(
            '      - "${XMUSE_DATA_DIR:-~/.xmuse}/postgres:/var/lib/postgresql"',
            '      - "${XMUSE_DATA_DIR:-~/.xmuse}/postgres:/var/lib/postgresql/data"',
        )
        .replace(
            '    healthcheck:\n      test: ["CMD-SHELL", "curl -fsS http://127.0.0.1:3131/health"]',
            '    healthcheck:\n      disable: true',
        )
        .replace(
            '    healthcheck:\n      test: ["CMD", "python3", "-c", "from gateway.status import read_runtime_status"]',
            '    healthcheck:\n      test: ["CMD", "python3", "-c", "import hermes_cli.main"]',
        )
    )
    (repo / "deploy" / "docker-compose.yml").write_text(bad_compose, encoding="utf-8")

    errors = verifier.verify_repo(repo)
    assert any("xmuse-postgres" in e and "/var/lib/postgresql" in e for e in errors)
    assert any("xmuse-gbrain" in e and "active healthcheck" in e for e in errors)
    assert any("xmuse-core" in e and "runtime gateway status" in e for e in errors)


def test_workflow_unpinned_action_fails(tmp_path: Path) -> None:
    repo = _make_valid_repo(tmp_path)
    (repo / ".github" / "workflows" / "ci.yml").write_text(
        "name: CI\njobs:\n  test:\n    steps:\n      - uses: actions/checkout@v4\n",
        encoding="utf-8",
    )

    errors = verifier.verify_repo(repo)
    assert any("actions/checkout@v4" in e for e in errors)


def test_cli_exits_nonzero_on_invalid_repo(tmp_path: Path) -> None:
    repo = _make_valid_repo(tmp_path)
    (repo / "deploy" / "leaked.txt").write_text(
        f"{'vless'}://11111111-2222-3333-4444-555555555555@example.invalid:443\n",
        encoding="utf-8",
    )
    proc = subprocess.run(
        [sys.executable, str(REPO_ROOT / "scripts" / "verify_upstream_lock.py"), "--root", str(repo)],
        capture_output=True,
        text=True,
        check=False,
    )
    assert proc.returncode != 0
    assert "proxy subscription URI" in (proc.stdout + proc.stderr)

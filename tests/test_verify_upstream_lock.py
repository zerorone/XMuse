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
                "version": "1.64.4",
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
                "image": f"pgvector/pgvector:pg16@sha256:{VALID_SHA256_D}",
                "integration": "compose-database",
            },
        },
    }


def _make_valid_compose() -> str:
    return f"""services:
  xmuse-postgres:
    image: pgvector/pgvector:pg16@sha256:{VALID_SHA256_D}
    volumes:
      - "${{XMUSE_DATA_DIR:-~/.xmuse}}/postgres:/var/lib/postgresql/data"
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
      test: ["CMD", "true"]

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
        f"FROM python:3.14-slim\nARG HERMES_REF={VALID_SHA_A}\n",
        encoding="utf-8",
    )
    (tmp_path / "docker" / "gbrain" / "Dockerfile").write_text(
        f"FROM oven/bun:1.4.4-slim\nARG GBRAIN_REF={VALID_SHA_B}\n",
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


def test_valid_repo_passes(tmp_path: Path) -> None:
    repo = _make_valid_repo(tmp_path)
    assert verifier.verify_repo(repo) == []


def test_missing_concord_assets_or_latest_tag_fails(tmp_path: Path) -> None:
    repo = _make_valid_repo(tmp_path)
    lock = _make_valid_lock()
    lock["upstreams"]["concord"]["release_tag"] = "latest"
    del lock["upstreams"]["concord"]["assets"]
    del lock["upstreams"]["concord"]["sha256"]["linux_arm64"]
    (repo / "deploy" / "upstream.lock.json").write_text(json.dumps(lock), encoding="utf-8")

    errors = verifier.verify_repo(repo)
    assert any("release_tag" in e for e in errors)
    assert any("concord.assets" in e for e in errors)
    assert any("linux_arm64" in e for e in errors)


def test_missing_steel_repo_patchright_integration_and_pg15_downgrade_fail(
    tmp_path: Path,
) -> None:
    repo = _make_valid_repo(tmp_path)
    lock = _make_valid_lock()
    del lock["upstreams"]["steel_browser"]["repo"]
    del lock["upstreams"]["patchright"]["integration"]
    lock["upstreams"]["postgres_pgvector"]["image"] = f"pgvector/pgvector:pg15@sha256:{VALID_SHA256_D}"
    (repo / "deploy" / "upstream.lock.json").write_text(json.dumps(lock), encoding="utf-8")

    errors = verifier.verify_repo(repo)
    assert any("steel_browser.repo" in e for e in errors)
    assert any("patchright.integration" in e for e in errors)
    assert any("pgvector:pg16" in e for e in errors)


def test_unpinned_hermes_ref_and_patchright_range_fail(tmp_path: Path) -> None:
    repo = _make_valid_repo(tmp_path)
    lock = _make_valid_lock()
    lock["upstreams"]["hermes_agent"]["ref"] = "main"
    lock["upstreams"]["patchright"]["version"] = ">=1.64.0"
    (repo / "deploy" / "upstream.lock.json").write_text(json.dumps(lock), encoding="utf-8")

    errors = verifier.verify_repo(repo)
    assert any("hermes_agent" in e and "40" in e for e in errors)
    assert any("patchright" in e and "version" in e for e in errors)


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


def test_vendored_upstream_manifest_anywhere_in_repo_fails(tmp_path: Path) -> None:
    repo = _make_valid_repo(tmp_path)
    copied = repo / "copied_upstream"
    copied.mkdir()
    (copied / "package.json").write_text('{"name": "gbrain"}\n', encoding="utf-8")

    errors = verifier.verify_repo(repo)
    assert any("vendored upstream manifest" in e for e in errors)


def test_gpl_header_in_source_file_fails_independently(tmp_path: Path) -> None:
    repo = _make_valid_repo(tmp_path)
    src = repo / "plugins"
    src.mkdir()
    (src / "bad.py").write_text(f"# {'SPDX-License-Identifier'}: {'GPL'}-3.0-or-later\n", encoding="utf-8")

    errors = verifier.verify_repo(repo)
    assert any("GPL license header" in e for e in errors)


def test_compose_non_internal_postgres_or_chrome_cell_network_fails(tmp_path: Path) -> None:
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
            "\n  xmuse-chrome-01:\n    image: ghcr.io/steel-dev/steel-browser@sha256:"
            + VALID_SHA256_A
            + "\n    networks:\n      - xmuse-browser-net\n      - xmuse-egress\n\nnetworks:\n",
        )
    )
    (repo / "deploy" / "docker-compose.yml").write_text(bad_compose, encoding="utf-8")

    errors = verifier.verify_repo(repo)
    assert any("xmuse-browser-net" in e and "internal: true" in e for e in errors)
    assert any("xmuse-postgres" in e and "internal" in e for e in errors)
    assert any("xmuse-postgres" in e and "ports" in e for e in errors)
    assert any("xmuse-chrome-01" in e and "xmuse-egress" in e for e in errors)


def test_compose_traversal_long_bind_duplicate_arg_and_dockerfile_drift_fail(
    tmp_path: Path,
) -> None:
    repo = _make_valid_repo(tmp_path)
    bad_compose = (
        _make_valid_compose()
        .replace(
            '      - "${XMUSE_DATA_DIR:-~/.xmuse}/postgres:/var/lib/postgresql/data"',
            '      - type: bind\n        source: ./data/postgres\n        target: /var/lib/postgresql/data',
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


def test_compose_missing_persistent_volume_or_healthcheck_fails(tmp_path: Path) -> None:
    repo = _make_valid_repo(tmp_path)
    bad_compose = _make_valid_compose().replace(
        '    volumes:\n      - "${XMUSE_DATA_DIR:-~/.xmuse}/hermes:/opt/data"\n',
        "",
    ).replace(
        '    healthcheck:\n      test: ["CMD", "true"]\n',
        "",
    )
    (repo / "deploy" / "docker-compose.yml").write_text(bad_compose, encoding="utf-8")

    errors = verifier.verify_repo(repo)
    assert any("xmuse-core" in e and "persistent data" in e for e in errors)
    assert any("xmuse-core" in e and "healthcheck" in e for e in errors)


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

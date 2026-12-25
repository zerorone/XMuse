#!/usr/bin/env python3
"""Verify XMuse upstream lockfile, GPL-3.0 isolation, Compose invariants, and CI SHA pins."""

from __future__ import annotations

import argparse
import json
import os
import re
import subprocess
import sys
from pathlib import Path
from typing import Any

HEX40_RE = re.compile(r"^[0-9a-f]{40}$")
HEX64_RE = re.compile(r"^[0-9a-f]{64}$")
DIGEST_IMAGE_RE = re.compile(r"^[A-Za-z0-9._/-]+(?::[A-Za-z0-9._-]+)?@sha256:[0-9a-f]{64}$")
PG18_DIGEST_RE = re.compile(
    r"^pgvector/pgvector:(?:\d+\.\d+\.\d+-)?pg18(?:-trixie|-bookworm)?@sha256:[0-9a-f]{64}$"
)
REPO_SLUG_RE = re.compile(r"^[A-Za-z0-9_.-]+/[A-Za-z0-9_.-]+$")
PROXY_URI_RE = re.compile(
    r"(?i)\b(?:ss|ssr|vmess|vless|trojan|hysteria2?|tuic|wireguard)://[A-Za-z0-9@._%+:=-]{3,}"
)
ACTION_USES_RE = re.compile(r"^\s*-?\s*uses:\s*([^\s#]+)")
ARG_PIN_RE = re.compile(r"^\s*ARG\s+([A-Z0-9_]+)=([^\s#]+)")

SCAN_SKIP_DIRS = {
    ".git",
    ".scratch",
    ".venv",
    ".pytest_cache",
    ".ruff_cache",
    "__pycache__",
    "node_modules",
}

FORBIDDEN_VENDOR_PARTS = {
    "hermes-agent",
    "gbrain",
    "steel-browser",
    "concord",
    "patchright",
    "pgvector",
}

UPSTREAM_MANIFEST_PATTERNS: dict[str, tuple[str, ...]] = {
    "pyproject.toml": ('name = "hermes-agent"', 'name = "patchright"'),
    "package.json": ('"name": "gbrain"', '"name": "steel-browser"'),
    "Cargo.toml": ('name = "concord"',),
}

SOURCE_EXTS = {".py", ".ts", ".tsx", ".js", ".mjs", ".go", ".rs", ".c", ".cc", ".cpp", ".h", ".sh"}
GPL_MARKERS = ("gnu general public license", "spdx-license-identifier: gpl-")
BROWSER_SERVICE_TOKENS = ("chrome", "browser", "steel")
REQUIRED_PERSISTENT_TARGETS: dict[str, str] = {
    "xmuse-postgres": "/var/lib/postgresql",
    "xmuse-gbrain": "/data/gbrain",
    "xmuse-core": "/opt/data",
    "xmuse-concord": "/data/concord",
}


def _is_non_empty_str(val: Any) -> bool:
    return isinstance(val, str) and bool(val.strip())


def _validate_git_upstream(name: str, entry: Any, errors: list[str]) -> None:
    if not isinstance(entry, dict):
        errors.append(f"lockfile: upstreams.{name} must be an object")
        return
    if not _is_non_empty_str(entry.get("repo")) or not REPO_SLUG_RE.match(entry["repo"]):
        errors.append(f"lockfile: upstreams.{name}.repo must be owner/repo")
    if entry.get("license") != "MIT":
        errors.append(f"lockfile: upstreams.{name}.license must be MIT")
    if not _is_non_empty_str(entry.get("ref")) or not HEX40_RE.match(entry["ref"]):
        errors.append(f"lockfile: upstreams.{name}.ref must be a 40-char commit SHA")
    if not _is_non_empty_str(entry.get("integration")):
        errors.append(f"lockfile: upstreams.{name}.integration is required")


def _validate_concord_upstream(entry: Any, errors: list[str]) -> None:
    if not isinstance(entry, dict):
        errors.append("lockfile: upstreams.concord must be an object")
        return
    if entry.get("repo") != "concord-net/concord":
        errors.append("lockfile: upstreams.concord.repo must be concord-net/concord")
    if entry.get("license") != "GPL-3.0-or-later":
        errors.append("lockfile: upstreams.concord.license must be GPL-3.0-or-later")
    if entry.get("integration") != "isolated-gpl3-sidecar-image":
        errors.append(
            "lockfile: upstreams.concord.integration must be isolated-gpl3-sidecar-image"
        )
    if not _is_non_empty_str(entry.get("release_tag")):
        errors.append("lockfile: upstreams.concord.release_tag is required")

    assets = entry.get("assets")
    if not isinstance(assets, dict):
        errors.append("lockfile: upstreams.concord.assets must be an object")
    else:
        for arch in ("linux_arm64", "linux_amd64"):
            asset = assets.get(arch)
            if not _is_non_empty_str(asset) or not asset.endswith(".tar.gz"):
                errors.append(
                    f"lockfile: upstreams.concord.assets.{arch} must name a .tar.gz archive"
                )

    sha256 = entry.get("sha256")
    if not isinstance(sha256, dict):
        errors.append("lockfile: upstreams.concord.sha256 must be an object")
        return
    for arch in ("linux_arm64", "linux_amd64"):
        digest = sha256.get(arch)
        if not _is_non_empty_str(digest) or not HEX64_RE.match(digest):
            errors.append(
                f"lockfile: upstreams.concord.sha256.{arch} must be a 64-char sha256 hex digest"
            )


def verify_lockfile(repo_root: Path) -> tuple[dict[str, Any] | None, list[str]]:
    lock_path = repo_root / "deploy" / "upstream.lock.json"
    if not lock_path.is_file():
        return None, [f"lockfile: missing {lock_path.relative_to(repo_root)}"]
    try:
        data = json.loads(lock_path.read_text(encoding="utf-8"))
    except json.JSONDecodeError as exc:
        return None, [f"lockfile: invalid JSON ({exc})"]

    errors: list[str] = []
    if not isinstance(data, dict) or data.get("schema_version") != 1:
        errors.append("lockfile: schema_version must be 1")
    upstreams = data.get("upstreams") if isinstance(data, dict) else None
    if not isinstance(upstreams, dict):
        return None, errors + ["lockfile: upstreams object is required"]

    _validate_git_upstream("hermes_agent", upstreams.get("hermes_agent"), errors)
    _validate_git_upstream("gbrain", upstreams.get("gbrain"), errors)

    steel = upstreams.get("steel_browser")
    if not isinstance(steel, dict):
        errors.append("lockfile: upstreams.steel_browser must be an object")
    else:
        if steel.get("repo") != "steel-dev/steel-browser":
            errors.append("lockfile: upstreams.steel_browser.repo must be steel-dev/steel-browser")
        if steel.get("license") != "Apache-2.0":
            errors.append("lockfile: upstreams.steel_browser.license must be Apache-2.0")
        if not _is_non_empty_str(steel.get("image")) or not DIGEST_IMAGE_RE.match(steel["image"]):
            errors.append("lockfile: upstreams.steel_browser.image must pin @sha256:<64-hex>")
        if not _is_non_empty_str(steel.get("integration")):
            errors.append("lockfile: upstreams.steel_browser.integration is required")

    patchright = upstreams.get("patchright")
    if not isinstance(patchright, dict):
        errors.append("lockfile: upstreams.patchright must be an object")
    else:
        if patchright.get("repo") != "Kaliiiiiiiiii-Vinyzu/patchright":
            errors.append(
                "lockfile: upstreams.patchright.repo must be Kaliiiiiiiiii-Vinyzu/patchright"
            )
        if patchright.get("license") != "Apache-2.0":
            errors.append("lockfile: upstreams.patchright.license must be Apache-2.0")
        if patchright.get("version") != "latest":
            errors.append("lockfile: upstreams.patchright.version must be latest")
        if not _is_non_empty_str(patchright.get("integration")):
            errors.append("lockfile: upstreams.patchright.integration is required")

    _validate_concord_upstream(upstreams.get("concord"), errors)

    pg = upstreams.get("postgres_pgvector")
    if not isinstance(pg, dict):
        errors.append("lockfile: upstreams.postgres_pgvector must be an object")
    else:
        if not _is_non_empty_str(pg.get("image")) or not PG18_DIGEST_RE.match(pg["image"]):
            errors.append(
                "lockfile: upstreams.postgres_pgvector.image must pin pgvector/pgvector:<ver>-pg18@sha256:<64-hex>"
            )
        if not _is_non_empty_str(pg.get("integration")):
            errors.append("lockfile: upstreams.postgres_pgvector.integration is required")

    return data, errors


def _iter_repo_files(repo_root: Path) -> list[Path]:
    files: list[Path] = []
    for path in sorted(repo_root.rglob("*")):
        rel_parts = path.relative_to(repo_root).parts
        if any(part in SCAN_SKIP_DIRS for part in rel_parts):
            continue
        if path.is_file():
            files.append(path)
    return files


def verify_source_isolation_and_uris(repo_root: Path) -> list[str]:
    errors: list[str] = []
    for path in _iter_repo_files(repo_root):
        rel = path.relative_to(repo_root)
        rel_str = rel.as_posix()
        lower_parts = [p.lower() for p in rel.parts]

        if any(p in ("vendor", "third_party", "third-party") for p in lower_parts):
            if any(up in lower_parts for up in FORBIDDEN_VENDOR_PARTS):
                errors.append(f"isolation: forbidden vendored upstream path {rel_str}")
        if (
            path.name.upper().startswith(("LICENSE.GPL", "COPYING"))
            or path.name == "pgvector.control"
            or (path.name == "Cargo.toml" and "concord" in rel_str.lower())
        ):
            errors.append(f"isolation: forbidden GPL/upstream artifact {rel_str}")

        try:
            content = path.read_text(encoding="utf-8")
        except (UnicodeDecodeError, OSError):
            continue

        manifest_markers = UPSTREAM_MANIFEST_PATTERNS.get(path.name)
        if manifest_markers and any(marker in content for marker in manifest_markers):
            errors.append(f"isolation: vendored upstream manifest detected in {rel_str}")

        if path.suffix.lower() in SOURCE_EXTS and rel_str != "scripts/verify_upstream_lock.py":
            lowered = content.lower()
            if any(marker in lowered for marker in GPL_MARKERS):
                errors.append(f"isolation: GPL license header detected in source file {rel_str}")

        for lineno, line in enumerate(content.splitlines(), start=1):
            if PROXY_URI_RE.search(line):
                errors.append(
                    f"secret-guard: proxy subscription URI detected in {rel_str}:{lineno}"
                )
    return errors


def _load_compose_json(compose_path: Path) -> tuple[dict[str, Any] | None, str | None]:
    # Respect caller XMUSE_DATA_DIR if set; when unset, docker compose expands the real YAML default.
    proc = subprocess.run(
        [
            "docker",
            "compose",
            "--profile",
            "*",
            "--all-resources",
            "-f",
            str(compose_path),
            "config",
            "--format",
            "json",
        ],
        capture_output=True,
        text=True,
        env=os.environ.copy(),
        check=False,
    )
    if proc.returncode != 0:
        detail = (proc.stderr or proc.stdout).strip()
        return None, f"compose: docker compose config failed ({detail})"
    try:
        parsed = json.loads(proc.stdout)
    except json.JSONDecodeError as exc:
        return None, f"compose: invalid JSON from docker compose config ({exc})"
    return parsed if isinstance(parsed, dict) else None, None


def _check_internal_only_service(
    svc_name: str,
    svc_cfg: dict[str, Any],
    networks: dict[str, Any],
    errors: list[str],
) -> None:
    if svc_cfg.get("ports"):
        errors.append(f"compose: {svc_name} must not expose host ports")
    svc_nets = svc_cfg.get("networks")
    net_names = list(svc_nets.keys()) if isinstance(svc_nets, dict) else []
    if not net_names:
        errors.append(f"compose: {svc_name} must attach to an internal network")
    for net_name in net_names:
        net_cfg = networks.get(net_name)
        if not isinstance(net_cfg, dict) or net_cfg.get("internal") is not True:
            errors.append(f"compose: {svc_name} network {net_name} must be internal: true")


def _check_service_healthcheck(svc_name: str, svc_cfg: dict[str, Any], errors: list[str]) -> None:
    hc = svc_cfg.get("healthcheck")
    if not isinstance(hc, dict) or hc.get("disable") is True or not hc.get("test"):
        errors.append(f"compose: service {svc_name} must define an active healthcheck")
        return
    if svc_name == "xmuse-core":
        test_cmd = " ".join(str(part) for part in hc["test"]) if isinstance(hc["test"], list) else str(hc["test"])
        if not any(tok in test_cmd for tok in ("read_runtime_status", "/health")):
            errors.append(
                "compose: xmuse-core healthcheck must verify runtime gateway status or /health"
            )


def verify_compose(repo_root: Path, lock_data: dict[str, Any] | None) -> list[str]:
    compose_path = repo_root / "deploy" / "docker-compose.yml"
    if not compose_path.is_file():
        return ["compose: missing deploy/docker-compose.yml"]

    data_dir_env = os.environ.get("XMUSE_DATA_DIR", "").strip()
    allowed_data_root = (
        Path(data_dir_env).expanduser().resolve()
        if data_dir_env
        else (Path.home() / ".xmuse").resolve()
    )
    if allowed_data_root.is_relative_to(repo_root.resolve()):
        return [
            f"compose: XMUSE_DATA_DIR '{allowed_data_root}' must live outside the repository"
        ]
    data, load_err = _load_compose_json(compose_path)
    if load_err or data is None:
        return [load_err or "compose: failed to parse deploy/docker-compose.yml"]

    services = data.get("services")
    networks = data.get("networks")
    errors: list[str] = []

    if not isinstance(services, dict):
        return ["compose: missing top-level services mapping"]
    if not isinstance(networks, dict):
        return ["compose: missing top-level networks mapping"]

    for required_net in ("xmuse-internal", "xmuse-browser-net"):
        net_cfg = networks.get(required_net)
        if not isinstance(net_cfg, dict) or net_cfg.get("internal") is not True:
            errors.append(f"compose: network {required_net} must set internal: true")

    for required_svc, required_target in REQUIRED_PERSISTENT_TARGETS.items():
        svc_cfg = services.get(required_svc)
        if not isinstance(svc_cfg, dict):
            errors.append(f"compose: missing required service {required_svc}")
            continue
        _check_service_healthcheck(required_svc, svc_cfg, errors)
        bind_targets = {
            str(v.get("target", "")).strip()
            for v in (svc_cfg.get("volumes") or [])
            if isinstance(v, dict) and v.get("type") == "bind"
        }
        if required_target not in bind_targets:
            errors.append(
                f"compose: service {required_svc} must mount persistent data at {required_target} under ~/.xmuse"
            )

    pg_svc = services.get("xmuse-postgres")
    if isinstance(pg_svc, dict):
        if lock_data and isinstance(lock_data.get("upstreams"), dict):
            expected_pg = lock_data["upstreams"].get("postgres_pgvector", {}).get("image")
            if expected_pg and pg_svc.get("image") != expected_pg:
                errors.append(
                    "compose: xmuse-postgres image must match deploy/upstream.lock.json"
                )
        _check_internal_only_service("xmuse-postgres", pg_svc, networks, errors)

    concord_svc = services.get("xmuse-concord")
    if isinstance(concord_svc, dict) and concord_svc.get("ports"):
        errors.append("compose: xmuse-concord must not expose host ports")

    for svc_name, svc_cfg in services.items():
        if not isinstance(svc_cfg, dict):
            continue
        if any(tok in svc_name.lower() for tok in BROWSER_SERVICE_TOKENS):
            _check_internal_only_service(svc_name, svc_cfg, networks, errors)
            if lock_data and isinstance(lock_data.get("upstreams"), dict):
                expected_steel = lock_data["upstreams"].get("steel_browser", {}).get("image")
                if expected_steel and svc_cfg.get("image") != expected_steel:
                    errors.append(
                        f"compose: {svc_name} image must match deploy/upstream.lock.json"
                    )

        build_cfg = svc_cfg.get("build")
        if isinstance(build_cfg, dict) and isinstance(build_cfg.get("args"), dict):
            for forbidden_arg in (
                "HERMES_REF",
                "GBRAIN_REF",
                "CONCORD_RELEASE_TAG",
                "CONCORD_ASSET_ARM64",
                "CONCORD_ASSET_AMD64",
                "CONCORD_SHA256_ARM64",
                "CONCORD_SHA256_AMD64",
            ):
                if forbidden_arg in build_cfg["args"]:
                    errors.append(
                        f"compose: service {svc_name} must not duplicate {forbidden_arg} in build.args"
                    )

        for vol in svc_cfg.get("volumes") or []:
            if not isinstance(vol, dict) or vol.get("type") != "bind":
                continue
            source = str(vol.get("source", "")).strip()
            resolved_src = Path(source).expanduser().resolve()
            if not resolved_src.is_relative_to(allowed_data_root):
                errors.append(
                    f"compose: service {svc_name} volume '{source}' must live under ~/.xmuse"
                )

    return errors


def verify_dockerfile_pins(repo_root: Path, lock_data: dict[str, Any] | None) -> list[str]:
    if not lock_data or not isinstance(lock_data.get("upstreams"), dict):
        return []
    upstreams = lock_data["upstreams"]
    checks = [
        (
            repo_root / "docker" / "hermes-core" / "Dockerfile",
            "HERMES_REPO",
            upstreams.get("hermes_agent", {}).get("repo"),
        ),
        (
            repo_root / "docker" / "hermes-core" / "Dockerfile",
            "HERMES_REF",
            upstreams.get("hermes_agent", {}).get("ref"),
        ),
        (
            repo_root / "docker" / "gbrain" / "Dockerfile",
            "GBRAIN_REPO",
            upstreams.get("gbrain", {}).get("repo"),
        ),
        (
            repo_root / "docker" / "gbrain" / "Dockerfile",
            "GBRAIN_REF",
            upstreams.get("gbrain", {}).get("ref"),
        ),
        (
            repo_root / "docker" / "concord-sidecar" / "Dockerfile",
            "CONCORD_RELEASE_TAG",
            upstreams.get("concord", {}).get("release_tag"),
        ),
        (
            repo_root / "docker" / "concord-sidecar" / "Dockerfile",
            "CONCORD_ASSET_ARM64",
            (upstreams.get("concord", {}).get("assets") or {}).get("linux_arm64"),
        ),
        (
            repo_root / "docker" / "concord-sidecar" / "Dockerfile",
            "CONCORD_ASSET_AMD64",
            (upstreams.get("concord", {}).get("assets") or {}).get("linux_amd64"),
        ),
        (
            repo_root / "docker" / "concord-sidecar" / "Dockerfile",
            "CONCORD_SHA256_ARM64",
            (upstreams.get("concord", {}).get("sha256") or {}).get("linux_arm64"),
        ),
        (
            repo_root / "docker" / "concord-sidecar" / "Dockerfile",
            "CONCORD_SHA256_AMD64",
            (upstreams.get("concord", {}).get("sha256") or {}).get("linux_amd64"),
        ),
    ]
    errors: list[str] = []
    for dockerfile, arg_name, expected in checks:
        if not dockerfile.is_file():
            errors.append(f"dockerfile: missing {dockerfile.relative_to(repo_root)}")
            continue
        found: str | None = None
        for line in dockerfile.read_text(encoding="utf-8").splitlines():
            match = ARG_PIN_RE.match(line)
            if match and match.group(1) == arg_name:
                found = match.group(2).strip().strip('"').strip("'")
                break
        if found != expected:
            errors.append(
                f"dockerfile: {dockerfile.relative_to(repo_root)} ARG {arg_name}={found!r} "
                f"does not match upstream.lock.json ({expected!r})"
            )
    core_dockerfile = repo_root / "docker" / "hermes-core" / "Dockerfile"
    if not core_dockerfile.is_file():
        return errors
    core_text = core_dockerfile.read_text(encoding="utf-8")
    if re.search(r"^\s*ARG\s+PATCHRIGHT_VERSION(?:=|\s|$)", core_text, re.MULTILINE):
        errors.append("dockerfile: docker/hermes-core/Dockerfile must not declare ARG PATCHRIGHT_VERSION")
    install_text = core_text.replace("\\\n", " ")
    install_matches = list(
        re.finditer(
            r"pip\s+install\b(?:(?!&&)[^\n])*?--target\s+/opt/xmuse/pydeps(?P<args>(?:(?!&&)[^\n])*)",
            install_text,
        )
    )
    if not install_matches:
        errors.append("dockerfile: missing /opt/xmuse/pydeps plugin dependency install")
    else:
        requirements: list[str] = []
        for match in install_matches:
            requirements.extend(re.findall(r"['\"]([^'\"]+)['\"]", match.group("args")))
        required_dependencies = (
            "psycopg[binary]",
            "python-telegram-bot",
            "patchright",
            "exa-py",
            "firecrawl-py",
            "nest-asyncio",
        )
        version_pin_re = re.compile(r"(?:==|>=|<=|~=|>|<|!=)")
        for dependency in required_dependencies:
            matched = [
                item
                for item in requirements
                if version_pin_re.split(item, maxsplit=1)[0].strip() == dependency
            ]
            if not matched:
                errors.append(
                    f"dockerfile: plugin dependency {dependency} missing from /opt/xmuse/pydeps install"
                )
            elif any(version_pin_re.search(item) for item in matched):
                errors.append(f"dockerfile: plugin dependency {dependency} must not pin a version")
        for requirement in requirements:
            if version_pin_re.search(requirement):
                errors.append(f"dockerfile: plugin dependency {requirement} must not pin a version")
    return errors


def verify_workflow_action_pins(repo_root: Path) -> list[str]:
    workflows_dir = repo_root / ".github" / "workflows"
    if not workflows_dir.is_dir():
        return ["ci: missing .github/workflows directory"]

    workflow_files = sorted(
        list(workflows_dir.glob("*.yml")) + list(workflows_dir.glob("*.yaml"))
    )
    if not workflow_files:
        return ["ci: no workflow files found under .github/workflows"]

    errors: list[str] = []
    for wf in workflow_files:
        rel = wf.relative_to(repo_root).as_posix()
        for lineno, line in enumerate(wf.read_text(encoding="utf-8").splitlines(), start=1):
            match = ACTION_USES_RE.match(line)
            if not match:
                continue
            target = match.group(1).strip().strip('"').strip("'")
            if target.startswith(("./", "docker://")):
                continue
            _, sep, ref = target.partition("@")
            if not sep or not HEX40_RE.match(ref):
                errors.append(
                    f"ci: {rel}:{lineno} action '{target}' must pin a 40-char commit SHA"
                )
    return errors


def verify_repo(repo_root: Path) -> list[str]:
    lock_data, errors = verify_lockfile(repo_root)
    errors.extend(verify_source_isolation_and_uris(repo_root))
    errors.extend(verify_compose(repo_root, lock_data))
    errors.extend(verify_dockerfile_pins(repo_root, lock_data))
    errors.extend(verify_workflow_action_pins(repo_root))
    return errors


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description="Verify XMuse upstream lockfile and repo guards.")
    parser.add_argument(
        "--root",
        type=Path,
        default=Path(__file__).resolve().parent.parent,
        help="Repository root directory to verify.",
    )
    args = parser.parse_args(argv)
    errors = verify_repo(args.root.resolve())
    if errors:
        for err in errors:
            print(f"ERROR: {err}", file=sys.stderr)
        return 1
    print("OK: upstream.lock.json, isolation guards, compose invariants, and CI pins verified.")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())

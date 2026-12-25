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
PG16_DIGEST_RE = re.compile(r"^pgvector/pgvector:pg16@sha256:[0-9a-f]{64}$")
EXACT_SEMVER_RE = re.compile(r"^\d+\.\d+\.\d+(?:[.-][0-9A-Za-z.-]+)?$")
RELEASE_TAG_RE = re.compile(r"^v\d+\.\d+\.\d+(?:[+.-][0-9A-Za-z.-]+)?$")
REPO_SLUG_RE = re.compile(r"^[A-Za-z0-9_.-]+/[A-Za-z0-9_.-]+$")
CONCORD_ASSET_RE = {
    "linux_arm64": re.compile(r"^concord-v[0-9.]+-aarch64-unknown-linux-musl\.tar\.gz$"),
    "linux_amd64": re.compile(r"^concord-v[0-9.]+-x86_64-unknown-linux-musl\.tar\.gz$"),
}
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
REQUIRED_PERSISTENT_SERVICES = ("xmuse-postgres", "xmuse-gbrain", "xmuse-core")


def _validate_git_upstream(name: str, entry: Any, errors: list[str]) -> None:
    if not isinstance(entry, dict):
        errors.append(f"lockfile: upstreams.{name} must be an object")
        return
    if not REPO_SLUG_RE.match(str(entry.get("repo", ""))):
        errors.append(f"lockfile: upstreams.{name}.repo must be owner/repo")
    if entry.get("license") != "MIT":
        errors.append(f"lockfile: upstreams.{name}.license must be MIT")
    if not HEX40_RE.match(str(entry.get("ref", ""))):
        errors.append(f"lockfile: upstreams.{name}.ref must be a 40-char commit SHA")
    if not str(entry.get("integration", "")).strip():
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
    if not RELEASE_TAG_RE.match(str(entry.get("release_tag", ""))):
        errors.append("lockfile: upstreams.concord.release_tag must be a pinned semver tag (vX.Y.Z)")

    assets = entry.get("assets")
    if not isinstance(assets, dict):
        errors.append("lockfile: upstreams.concord.assets must be an object")
    else:
        for arch, pattern in CONCORD_ASSET_RE.items():
            if not pattern.match(str(assets.get(arch, ""))):
                errors.append(
                    f"lockfile: upstreams.concord.assets.{arch} must name a pinned musl tarball"
                )

    sha256 = entry.get("sha256")
    if not isinstance(sha256, dict):
        errors.append("lockfile: upstreams.concord.sha256 must be an object")
        return
    for arch in ("linux_arm64", "linux_amd64"):
        if not HEX64_RE.match(str(sha256.get(arch, ""))):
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
        if not DIGEST_IMAGE_RE.match(str(steel.get("image", ""))):
            errors.append("lockfile: upstreams.steel_browser.image must pin @sha256:<64-hex>")
        if not str(steel.get("integration", "")).strip():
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
        if not EXACT_SEMVER_RE.match(str(patchright.get("version", ""))):
            errors.append("lockfile: upstreams.patchright.version must be an exact version")
        if not str(patchright.get("integration", "")).strip():
            errors.append("lockfile: upstreams.patchright.integration is required")

    _validate_concord_upstream(upstreams.get("concord"), errors)

    pg = upstreams.get("postgres_pgvector")
    if not isinstance(pg, dict):
        errors.append("lockfile: upstreams.postgres_pgvector must be an object")
    else:
        if not PG16_DIGEST_RE.match(str(pg.get("image", ""))):
            errors.append(
                "lockfile: upstreams.postgres_pgvector.image must pin pgvector/pgvector:pg16@sha256:<64-hex>"
            )
        if not str(pg.get("integration", "")).strip():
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
        if path.name.upper().startswith(("LICENSE.GPL", "COPYING")) or path.name == "pgvector.control":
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


def _load_compose_json(compose_path: Path, data_root: Path) -> tuple[dict[str, Any] | None, str | None]:
    env = os.environ.copy()
    env["XMUSE_DATA_DIR"] = str(data_root)
    proc = subprocess.run(
        [
            "docker",
            "compose",
            "--all-resources",
            "-f",
            str(compose_path),
            "config",
            "--format",
            "json",
        ],
        capture_output=True,
        text=True,
        env=env,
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


def verify_compose(repo_root: Path, lock_data: dict[str, Any] | None) -> list[str]:
    compose_path = repo_root / "deploy" / "docker-compose.yml"
    if not compose_path.is_file():
        return ["compose: missing deploy/docker-compose.yml"]

    allowed_data_root = (Path.home() / ".xmuse").resolve()
    data, load_err = _load_compose_json(compose_path, allowed_data_root)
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

    for required_svc in REQUIRED_PERSISTENT_SERVICES:
        svc_cfg = services.get(required_svc)
        if not isinstance(svc_cfg, dict):
            errors.append(f"compose: missing required service {required_svc}")
            continue
        if not svc_cfg.get("healthcheck"):
            errors.append(f"compose: service {required_svc} must define a healthcheck")
        bind_vols = [
            v for v in (svc_cfg.get("volumes") or [])
            if isinstance(v, dict) and v.get("type") == "bind"
        ]
        if not bind_vols:
            errors.append(
                f"compose: service {required_svc} must mount persistent data under ~/.xmuse"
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

    for svc_name, svc_cfg in services.items():
        if not isinstance(svc_cfg, dict):
            continue
        if any(tok in svc_name.lower() for tok in BROWSER_SERVICE_TOKENS):
            _check_internal_only_service(svc_name, svc_cfg, networks, errors)

        build_cfg = svc_cfg.get("build")
        if isinstance(build_cfg, dict) and isinstance(build_cfg.get("args"), dict):
            for forbidden_arg in ("HERMES_REF", "GBRAIN_REF"):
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
            "HERMES_REF",
            upstreams.get("hermes_agent", {}).get("ref"),
        ),
        (
            repo_root / "docker" / "gbrain" / "Dockerfile",
            "GBRAIN_REF",
            upstreams.get("gbrain", {}).get("ref"),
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

#!/usr/bin/env python3
"""Verify XMuse upstream lockfile, GPL-3.0 isolation, Compose invariants, and CI SHA pins."""

from __future__ import annotations

import argparse
import json
import re
import sys
from pathlib import Path
from typing import Any

HEX40_RE = re.compile(r"^[0-9a-f]{40}$")
HEX64_RE = re.compile(r"^[0-9a-f]{64}$")
DIGEST_IMAGE_RE = re.compile(r"^[A-Za-z0-9._/-]+(?::[A-Za-z0-9._-]+)?@sha256:[0-9a-f]{64}$")
EXACT_SEMVER_RE = re.compile(r"^\d+\.\d+\.\d+(?:[.-][0-9A-Za-z.-]+)?$")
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
    "tests",
}

FORBIDDEN_VENDOR_PARTS = {
    "hermes-agent",
    "gbrain",
    "steel-browser",
    "concord",
}

SOURCE_EXTS = {".py", ".ts", ".tsx", ".js", ".mjs", ".go", ".rs", ".c", ".cc", ".cpp", ".h", ".sh"}
GPL_MARKERS = ("gnu general public license", "spdx-license-identifier: gpl-")


def _strip_yaml_comment(raw: str) -> str:
    in_single = False
    in_double = False
    for idx, ch in enumerate(raw):
        if ch == "'" and not in_double:
            in_single = not in_single
        elif ch == '"' and not in_single:
            in_double = not in_double
        elif ch == "#" and not in_single and not in_double:
            if idx == 0 or raw[idx - 1].isspace():
                return raw[:idx].rstrip()
    return raw.rstrip()


def _parse_yaml_scalar(value: str) -> Any:
    text = value.strip()
    if not text:
        return ""
    if (text.startswith('"') and text.endswith('"')) or (
        text.startswith("'") and text.endswith("'")
    ):
        return text[1:-1]
    if text == "true":
        return True
    if text == "false":
        return False
    if text in ("null", "~"):
        return None
    if text == "{}":
        return {}
    if text == "[]":
        return []
    if text.startswith("[") and text.endswith("]"):
        inner = text[1:-1].strip()
        if not inner:
            return []
        return [_parse_yaml_scalar(part) for part in inner.split(",")]
    if re.fullmatch(r"-?\d+", text):
        return int(text)
    return text


def _tokenize_yaml_lines(text: str) -> list[tuple[int, str]]:
    tokens: list[tuple[int, str]] = []
    for raw_line in text.splitlines():
        cleaned = _strip_yaml_comment(raw_line)
        if not cleaned.strip():
            continue
        indent = len(cleaned) - len(cleaned.lstrip(" "))
        tokens.append((indent, cleaned.lstrip(" ")))
    return tokens


def _parse_yaml_block(tokens: list[tuple[int, str]], start: int, base_indent: int) -> tuple[Any, int]:
    if start >= len(tokens):
        return {}, start
    first_indent, first_content = tokens[start]
    if first_content.startswith("- "):
        items: list[Any] = []
        idx = start
        while idx < len(tokens):
            indent, content = tokens[idx]
            if indent < base_indent or (indent == base_indent and not content.startswith("- ")):
                break
            if indent != base_indent:
                break
            item_rest = content[2:].strip()
            idx += 1
            if not item_rest:
                child, idx = _parse_yaml_block(tokens, idx, base_indent + 2)
                items.append(child)
            elif ":" in item_rest and not (
                item_rest.startswith('"') or item_rest.startswith("'")
            ):
                key, _, val = item_rest.partition(":")
                entry: dict[str, Any] = {key.strip(): _parse_yaml_scalar(val)}
                if idx < len(tokens) and tokens[idx][0] > base_indent:
                    extra, idx = _parse_yaml_block(tokens, idx, tokens[idx][0])
                    if isinstance(extra, dict):
                        entry.update(extra)
                items.append(entry)
            else:
                items.append(_parse_yaml_scalar(item_rest))
        return items, idx

    mapping: dict[str, Any] = {}
    idx = start
    while idx < len(tokens):
        indent, content = tokens[idx]
        if indent < base_indent:
            break
        if indent != base_indent or content.startswith("- "):
            break
        key, sep, val = content.partition(":")
        if not sep:
            idx += 1
            continue
        key_name = key.strip().strip('"').strip("'")
        val_text = val.strip()
        idx += 1
        if val_text:
            mapping[key_name] = _parse_yaml_scalar(val_text)
        elif idx < len(tokens) and tokens[idx][0] > base_indent:
            child, idx = _parse_yaml_block(tokens, idx, tokens[idx][0])
            mapping[key_name] = child
        else:
            mapping[key_name] = {}
    return mapping, idx


def parse_simple_yaml(text: str) -> dict[str, Any]:
    """Parse indentation-based Compose YAML without third-party dependencies."""
    tokens = _tokenize_yaml_lines(text)
    if not tokens:
        return {}
    parsed, _ = _parse_yaml_block(tokens, 0, tokens[0][0])
    return parsed if isinstance(parsed, dict) else {}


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
    if not str(entry.get("release_tag", "")).strip():
        errors.append("lockfile: upstreams.concord.release_tag is required")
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
        if steel.get("license") != "Apache-2.0":
            errors.append("lockfile: upstreams.steel_browser.license must be Apache-2.0")
        if not DIGEST_IMAGE_RE.match(str(steel.get("image", ""))):
            errors.append("lockfile: upstreams.steel_browser.image must pin @sha256:<64-hex>")

    patchright = upstreams.get("patchright")
    if not isinstance(patchright, dict):
        errors.append("lockfile: upstreams.patchright must be an object")
    else:
        if patchright.get("license") != "Apache-2.0":
            errors.append("lockfile: upstreams.patchright.license must be Apache-2.0")
        if not EXACT_SEMVER_RE.match(str(patchright.get("version", ""))):
            errors.append("lockfile: upstreams.patchright.version must be an exact version")

    _validate_concord_upstream(upstreams.get("concord"), errors)

    pg = upstreams.get("postgres_pgvector")
    if not isinstance(pg, dict) or not DIGEST_IMAGE_RE.match(str(pg.get("image", ""))):
        errors.append("lockfile: upstreams.postgres_pgvector.image must pin @sha256:<64-hex>")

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
        if path.name.upper().startswith(("LICENSE.GPL", "COPYING")) or (
            path.name == "Cargo.toml" and "concord" in rel_str.lower()
        ):
            errors.append(f"isolation: forbidden GPL/Concord upstream artifact {rel_str}")

        try:
            content = path.read_text(encoding="utf-8")
        except (UnicodeDecodeError, OSError):
            continue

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


def _extract_volume_host_source(mount: str) -> str | None:
    depth = 0
    for idx, ch in enumerate(mount):
        if ch == "$" and idx + 1 < len(mount) and mount[idx + 1] == "{":
            depth += 1
        elif ch == "}" and depth > 0:
            depth -= 1
        elif ch == ":" and depth == 0:
            return mount[:idx].strip()
    return None


def _extract_service_network_names(raw_networks: Any) -> list[str]:
    if isinstance(raw_networks, list):
        return [str(n) for n in raw_networks]
    if isinstance(raw_networks, dict):
        return [str(k) for k in raw_networks.keys()]
    return []


def verify_compose(repo_root: Path, lock_data: dict[str, Any] | None) -> list[str]:
    compose_path = repo_root / "deploy" / "docker-compose.yml"
    if not compose_path.is_file():
        return ["compose: missing deploy/docker-compose.yml"]

    data = parse_simple_yaml(compose_path.read_text(encoding="utf-8"))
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

    for required_svc in ("xmuse-postgres", "xmuse-gbrain", "xmuse-core"):
        if required_svc not in services:
            errors.append(f"compose: missing required service {required_svc}")

    pg_svc = services.get("xmuse-postgres")
    if isinstance(pg_svc, dict):
        if lock_data and isinstance(lock_data.get("upstreams"), dict):
            expected_pg = lock_data["upstreams"].get("postgres_pgvector", {}).get("image")
            if expected_pg and pg_svc.get("image") != expected_pg:
                errors.append(
                    "compose: xmuse-postgres image must match deploy/upstream.lock.json"
                )
        if pg_svc.get("ports"):
            errors.append("compose: xmuse-postgres must not expose host ports")
        pg_nets = _extract_service_network_names(pg_svc.get("networks"))
        if not pg_nets:
            errors.append("compose: xmuse-postgres must attach to an internal network")
        for net_name in pg_nets:
            net_cfg = networks.get(net_name)
            if not isinstance(net_cfg, dict) or net_cfg.get("internal") is not True:
                errors.append(
                    f"compose: xmuse-postgres network {net_name} must be internal: true"
                )

    for svc_name, svc_cfg in services.items():
        if not isinstance(svc_cfg, dict):
            continue
        volumes = svc_cfg.get("volumes")
        if not isinstance(volumes, list):
            continue
        for mount in volumes:
            if not isinstance(mount, str):
                continue
            host_src = _extract_volume_host_source(mount)
            if not host_src:
                continue
            if host_src.startswith((".", "/", "~", "${")):
                allowed = (
                    host_src.startswith("${XMUSE_DATA_DIR:-~/.xmuse}")
                    or host_src.startswith("~/.xmuse")
                )
                if not allowed:
                    errors.append(
                        f"compose: service {svc_name} volume '{host_src}' must live under ${{XMUSE_DATA_DIR:-~/.xmuse}}"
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

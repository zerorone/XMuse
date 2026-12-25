#!/usr/bin/env python3
"""XMuse Concord compose recipe renderer and Fail-Closed invariant verifier.

Implements core invariant I4 for Concord v0.1.1+3:
- Recipe file uses `compose:` as its sole top-level key with `source.inbounds: false`
  and `source.system: false`.
- Legacy Clash ports (`port`, `socks-port`, `mixed-port`, `redir-port`, `tproxy-port`)
  are explicitly zeroed, `tun` and `dns` are disabled, and host/rule overrides
  (`external-ui`, `sub-rules`, `rule-providers`, `tunnels`, etc.) are deleted.
- Port 17890 (`default-egress`) has no `proxy:` binding and hits `rules: ["MATCH,DIRECT"]`.
- Ports 18001..18010 (`win-slot-01..10`) bind `proxy: {outbound: ["egress-slot-XX"], otherwise: "REJECT"}`.
- Each `egress-slot-01..10` select group enforces `empty-fallback: REJECT`,
  `proxies: ["REJECT", *safe_nodes]` with zero `DIRECT`/`PASS`/reserved entries and zero
  disguised `type: direct` nodes, plus `default-selected: {outbound: [sel], otherwise: "REJECT"}`
  so deleted subscription nodes automatically drop back to `REJECT`.
"""

from __future__ import annotations

import argparse
import copy
import io
import json
import os
import subprocess
import sys
import tempfile
from pathlib import Path
from typing import Any

MAX_EGRESS_SLOTS = 10
DEFAULT_EGRESS_PORT = 17890
SLOT_PORT_BASE = 18000
DEFAULT_CONTROLLER_BIND = "127.0.0.1:19090"

LEGACY_PORT_KEYS: tuple[str, ...] = (
    "port",
    "socks-port",
    "mixed-port",
    "redir-port",
    "tproxy-port",
)

STRIPPED_KEYS: tuple[str, ...] = (
    "external-controller-tls",
    "external-controller-unix",
    "external-controller-pipe",
    "external-ui",
    "sub-rules",
    "rule-providers",
    "tunnels",
    "ss-config",
    "vmess-config",
    "tuic-server",
    "mesh",
)

FORBIDDEN_NODE_NAMES = frozenset(
    {
        "DIRECT",
        "REJECT",
        "REJECT-DROP",
        "PASS",
        "COMPATIBLE",
        "GLOBAL",
        "TAILSCALE",
    }
)

FORBIDDEN_NODE_TYPES = frozenset({"direct", "reject", "pass", "compatible"})

MINIMAL_SOURCE_DOC: dict[str, Any] = {
    "mode": "rule",
    "proxies": [],
    "rules": ["MATCH,DIRECT"],
}


def load_yaml(text: str) -> Any:
    """Parse YAML using PyYAML (Alpine py3-yaml) or ruamel.yaml (local/CI pytest)."""
    try:
        import yaml  # type: ignore[import-not-found]

        return yaml.safe_load(text)
    except ImportError:
        from ruamel.yaml import YAML

        return YAML(typ="safe").load(text)


def dump_yaml(data: Any) -> str:
    """Serialize YAML using PyYAML or ruamel.yaml with stable readable layout."""
    try:
        import yaml  # type: ignore[import-not-found]

        return str(yaml.safe_dump(data, sort_keys=False, allow_unicode=True))
    except ImportError:
        from ruamel.yaml import YAML

        y = YAML()
        y.default_flow_style = False
        buf = io.StringIO()
        y.dump(data, buf)
        return buf.getvalue()


def validate_slot_number(slot: int) -> int:
    if isinstance(slot, bool) or not isinstance(slot, int):
        raise ValueError(f"slot must be an integer in 1..{MAX_EGRESS_SLOTS}, got {slot!r}")
    if slot < 1 or slot > MAX_EGRESS_SLOTS:
        raise ValueError(f"slot must be between 1 and {MAX_EGRESS_SLOTS}, got {slot}")
    return slot


def slot_group_name(slot: int) -> str:
    idx = validate_slot_number(slot)
    return f"egress-slot-{idx:02d}"


def slot_listener_name(slot: int) -> str:
    idx = validate_slot_number(slot)
    return f"win-slot-{idx:02d}"


def slot_port(slot: int) -> int:
    idx = validate_slot_number(slot)
    return SLOT_PORT_BASE + idx


def is_forbidden_node_name(name: str) -> bool:
    return name.strip().upper() in FORBIDDEN_NODE_NAMES


def is_forbidden_node_type(node_type: Any) -> bool:
    return str(node_type or "").strip().lower() in FORBIDDEN_NODE_TYPES


def parse_subscription_yaml(raw_text: str | None) -> dict[str, Any]:
    """Parse raw subscription YAML, returning minimal valid source when empty."""
    text = (raw_text or "").strip()
    if not text:
        return copy.deepcopy(MINIMAL_SOURCE_DOC)
    try:
        parsed = load_yaml(text)
    except Exception as exc:
        raise ValueError(f"Invalid subscription YAML: {exc}") from exc
    if parsed is None:
        return copy.deepcopy(MINIMAL_SOURCE_DOC)
    if not isinstance(parsed, dict):
        raise ValueError("Subscription YAML root must be a mapping")
    doc = copy.deepcopy(parsed)
    doc.setdefault("mode", "rule")
    if "proxies" not in doc or doc["proxies"] is None:
        doc["proxies"] = []
    if "rules" not in doc or not doc["rules"]:
        doc["rules"] = ["MATCH,DIRECT"]
    return doc


def extract_safe_proxies(
    subscription_doc: dict[str, Any],
) -> tuple[list[dict[str, Any]], list[str], list[str]]:
    """Return (safe_proxy_defs, safe_node_names, rejected_reasons).

    Blocks:
    - Reserved built-in outbound names (DIRECT, REJECT, PASS, COMPATIBLE, GLOBAL, TAILSCALE)
    - Disguised `type: direct` (and reject/pass/compatible) proxy definitions
    - Duplicate or unnamed proxy entries
    """
    raw_proxies = subscription_doc.get("proxies")
    if not isinstance(raw_proxies, list):
        return [], [], []

    safe_defs: list[dict[str, Any]] = []
    safe_names: list[str] = []
    rejected: list[str] = []
    seen: set[str] = set()

    for idx, entry in enumerate(raw_proxies):
        if not isinstance(entry, dict):
            rejected.append(f"proxy[{idx}]: non-mapping entry dropped")
            continue
        raw_name = entry.get("name")
        if not isinstance(raw_name, str) or not raw_name.strip():
            rejected.append(f"proxy[{idx}]: missing name dropped")
            continue
        name = raw_name.strip()
        if is_forbidden_node_name(name):
            rejected.append(f"proxy {name!r}: reserved built-in name blocked")
            continue
        raw_type = entry.get("type")
        if is_forbidden_node_type(raw_type):
            rejected.append(f"proxy {name!r}: forbidden type {raw_type!r} blocked")
            continue
        if name in seen:
            rejected.append(f"proxy {name!r}: duplicate name dropped")
            continue
        seen.add(name)
        cleaned = dict(entry)
        cleaned["name"] = name
        safe_defs.append(cleaned)
        safe_names.append(name)

    return safe_defs, safe_names, rejected


def _normalize_selected_slots(
    selected_slots: dict[int, str] | dict[str, str] | None,
    blocked_names: set[str] | None = None,
) -> dict[int, str]:
    blocked_upper = {n.strip().upper() for n in (blocked_names or set())}
    result: dict[int, str] = {}
    if not selected_slots:
        return result
    for raw_k, raw_v in selected_slots.items():
        try:
            slot = validate_slot_number(int(raw_k))
        except (TypeError, ValueError):
            continue
        if not isinstance(raw_v, str):
            continue
        node = raw_v.strip()
        if not node or is_forbidden_node_name(node):
            continue
        if node.upper() in blocked_upper:
            continue
        result[slot] = node
    return result


def build_compose_recipe(
    *,
    subscription_path: str = "subscription.yaml",
    safe_proxies: list[dict[str, Any]],
    safe_node_names: list[str],
    selected_slots: dict[int, str] | dict[str, str] | None = None,
    controller_bind: str = DEFAULT_CONTROLLER_BIND,
    controller_secret: str = "",
    providers_dir: str = "providers/subscription",
    blocked_names: set[str] | None = None,
) -> dict[str, Any]:
    """Build a Concord v0.1.1+3 compose recipe locking all I4 Fail-Closed invariants."""
    clean_nodes = [n.strip() for n in safe_node_names if isinstance(n, str) and n.strip() and not is_forbidden_node_name(n)]
    clean_proxies = [
        p
        for p in safe_proxies
        if isinstance(p, dict)
        and isinstance(p.get("name"), str)
        and p["name"].strip()
        and not is_forbidden_node_name(p["name"])
        and not is_forbidden_node_type(p.get("type"))
    ]
    selections = _normalize_selected_slots(selected_slots, blocked_names=blocked_names)

    listeners: list[dict[str, Any]] = [
        {
            "name": "default-egress",
            "type": "mixed",
            "listen": "0.0.0.0",
            "port": DEFAULT_EGRESS_PORT,
        }
    ]
    for slot in range(1, MAX_EGRESS_SLOTS + 1):
        listeners.append(
            {
                "name": slot_listener_name(slot),
                "type": "mixed",
                "listen": "0.0.0.0",
                "port": slot_port(slot),
                "proxy": {
                    "outbound": [slot_group_name(slot)],
                    "otherwise": "REJECT",
                },
            }
        )

    proxy_groups: list[dict[str, Any]] = []
    for slot in range(1, MAX_EGRESS_SLOTS + 1):
        group: dict[str, Any] = {
            "name": slot_group_name(slot),
            "type": "select",
            "empty-fallback": "REJECT",
            "proxies": ["REJECT", *clean_nodes],
        }
        sel = selections.get(slot)
        if sel:
            group["default-selected"] = {
                "outbound": [sel],
                "otherwise": "REJECT",
            }
        proxy_groups.append(group)

    patch: list[dict[str, Any]] = [
        {"op": "replace", "path": "/mode", "value": "rule"},
        {"op": "replace", "path": "/allow-lan", "value": True},
        {"op": "replace", "path": "/bind-address", "value": "0.0.0.0"},
    ]
    for port_key in LEGACY_PORT_KEYS:
        patch.append({"op": "replace", "path": f"/{port_key}", "value": 0})
    patch.extend(
        [
            {"op": "replace", "path": "/external-controller", "value": controller_bind},
            {"op": "replace", "path": "/secret", "value": controller_secret},
            {"op": "replace", "path": "/tun", "value": {"enable": False}},
            {"op": "replace", "path": "/dns", "value": {"enable": False}},
        ]
    )
    for stripped in STRIPPED_KEYS:
        patch.append({"op": "delete", "path": f"/{stripped}"})
    patch.extend(
        [
            {"op": "replace", "path": "/proxies", "value": clean_proxies},
            {"op": "replace", "path": "/listeners", "value": listeners},
            {"op": "replace", "path": "/proxy-groups", "value": proxy_groups},
            {"op": "replace", "path": "/rules", "value": ["MATCH,DIRECT"]},
        ]
    )

    recipe = {
        "compose": {
            "source": {
                "path": subscription_path,
                "inbounds": False,
                "system": False,
            },
            "providers": providers_dir,
            "patch": patch,
        }
    }
    verify_recipe_invariants(recipe)
    return recipe


def verify_recipe_invariants(recipe: dict[str, Any]) -> None:
    """Assert every I4 invariant on a compose recipe before writing or validating."""
    if not isinstance(recipe, dict) or list(recipe.keys()) != ["compose"]:
        raise ValueError("Recipe must have 'compose' as its sole top-level key")
    compose = recipe["compose"]
    if not isinstance(compose, dict):
        raise ValueError("compose section must be a mapping")
    source = compose.get("source")
    if not isinstance(source, dict):
        raise ValueError("compose.source must be a mapping")
    if source.get("inbounds") is not False:
        raise ValueError("compose.source.inbounds must be false")
    if source.get("system") is not False:
        raise ValueError("compose.source.system must be false")
    if not isinstance(source.get("path"), str) or not source["path"].strip():
        raise ValueError("compose.source.path must be a non-empty string")

    patch = compose.get("patch")
    if not isinstance(patch, list):
        raise ValueError("compose.patch must be a list")

    replaced: dict[str, Any] = {}
    deleted: set[str] = set()
    for entry in patch:
        if not isinstance(entry, dict):
            raise ValueError("compose.patch entries must be mappings")
        op = entry.get("op")
        path = entry.get("path")
        if op == "replace" and isinstance(path, str):
            replaced[path] = entry.get("value")
        elif op == "delete" and isinstance(path, str):
            deleted.add(path)

    for port_key in LEGACY_PORT_KEYS:
        if replaced.get(f"/{port_key}") != 0:
            raise ValueError(f"compose.patch must zero /{port_key}")
    if replaced.get("/tun") != {"enable": False}:
        raise ValueError("compose.patch must disable /tun")
    if replaced.get("/dns") != {"enable": False}:
        raise ValueError("compose.patch must disable /dns")
    for req_del in ("/external-ui", "/sub-rules", "/rule-providers"):
        if req_del not in deleted:
            raise ValueError(f"compose.patch must delete {req_del}")

    if replaced.get("/rules") != ["MATCH,DIRECT"]:
        raise ValueError("compose.patch must lock /rules to ['MATCH,DIRECT']")

    proxies = replaced.get("/proxies")
    if not isinstance(proxies, list):
        raise ValueError("compose.patch must replace /proxies with a list")
    for p in proxies:
        if not isinstance(p, dict):
            raise ValueError("/proxies must contain mappings")
        if is_forbidden_node_type(p.get("type")):
            raise ValueError(f"Forbidden proxy type {p.get('type')!r} in /proxies")
        if is_forbidden_node_name(str(p.get("name") or "")):
            raise ValueError(f"Forbidden proxy name {p.get('name')!r} in /proxies")

    listeners = replaced.get("/listeners")
    if not isinstance(listeners, list) or len(listeners) != MAX_EGRESS_SLOTS + 1:
        raise ValueError(f"/listeners must define exactly {MAX_EGRESS_SLOTS + 1} listeners")
    default_listener = listeners[0]
    if default_listener.get("name") != "default-egress" or default_listener.get("port") != DEFAULT_EGRESS_PORT:
        raise ValueError("First listener must be default-egress on 17890")
    if "proxy" in default_listener and default_listener["proxy"] is not None:
        raise ValueError("default-egress must not bind proxy:")

    for slot in range(1, MAX_EGRESS_SLOTS + 1):
        lst = listeners[slot]
        expected_name = slot_listener_name(slot)
        expected_group = slot_group_name(slot)
        if lst.get("name") != expected_name or lst.get("port") != slot_port(slot):
            raise ValueError(f"Listener #{slot} mismatch: {lst!r}")
        if "special_proxy" in lst:
            raise ValueError("Concord v0.1.1+3 uses 'proxy:', not 'special_proxy:'")
        if lst.get("proxy") != {"outbound": [expected_group], "otherwise": "REJECT"}:
            raise ValueError(f"Listener {expected_name} must pin proxy to {expected_group} with otherwise REJECT")

    groups = replaced.get("/proxy-groups")
    if not isinstance(groups, list) or len(groups) != MAX_EGRESS_SLOTS:
        raise ValueError(f"/proxy-groups must define exactly {MAX_EGRESS_SLOTS} slot groups")
    for slot in range(1, MAX_EGRESS_SLOTS + 1):
        grp = groups[slot - 1]
        expected_group = slot_group_name(slot)
        if grp.get("name") != expected_group:
            raise ValueError(f"Group #{slot} must be named {expected_group}")
        if grp.get("type") != "select":
            raise ValueError(f"Group {expected_group} must have type: select")
        if grp.get("empty-fallback") != "REJECT":
            raise ValueError(f"Group {expected_group} must set empty-fallback: REJECT")
        members = grp.get("proxies")
        if not isinstance(members, list) or not members or members[0] != "REJECT":
            raise ValueError(f"Group {expected_group} must have REJECT as first proxy")
        for member in members[1:]:
            if not isinstance(member, str) or is_forbidden_node_name(member):
                raise ValueError(f"Group {expected_group} contains forbidden member {member!r}")
        default_sel = grp.get("default-selected")
        if default_sel is not None:
            if isinstance(default_sel, dict):
                if default_sel.get("otherwise") != "REJECT":
                    raise ValueError(f"Group {expected_group} default-selected must set otherwise: REJECT")
                outbounds = default_sel.get("outbound")
                if not isinstance(outbounds, list) or not outbounds:
                    raise ValueError(f"Group {expected_group} default-selected.outbound must be non-empty list")
                for ob in outbounds:
                    if not isinstance(ob, str) or is_forbidden_node_name(ob):
                        raise ValueError(f"Group {expected_group} default-selected forbids {ob!r}")
            elif default_sel != "REJECT":
                raise ValueError(f"Group {expected_group} default-selected string must be REJECT")


def verify_synthesized_document(doc: dict[str, Any]) -> None:
    """Assert I4 Fail-Closed invariants on the resolved YAML emitted by `concord -t --document`."""
    if not isinstance(doc, dict):
        raise ValueError("Synthesized document must be a YAML mapping")

    for port_key in LEGACY_PORT_KEYS:
        val = doc.get(port_key, 0)
        if val not in (0, None, ""):
            raise ValueError(f"Synthesized config leaked legacy {port_key}={val!r}")

    tun = doc.get("tun")
    if isinstance(tun, dict) and tun.get("enable") is True:
        raise ValueError("Synthesized config must keep tun.enable=false")
    dns = doc.get("dns")
    if isinstance(dns, dict) and dns.get("enable") is True:
        raise ValueError("Synthesized config must keep dns.enable=false")

    for forbidden_key in ("external-ui", "sub-rules", "rule-providers", "tunnels"):
        val = doc.get(forbidden_key)
        if val not in (None, "", [], {}):
            raise ValueError(f"Synthesized config must strip {forbidden_key}, got {val!r}")

    rules = doc.get("rules")
    if rules != ["MATCH,DIRECT"]:
        raise ValueError(f"Synthesized rules must be ['MATCH,DIRECT'], got {rules!r}")

    proxies = doc.get("proxies") or []
    if not isinstance(proxies, list):
        raise ValueError("Synthesized proxies must be a list")
    defined_safe_names: set[str] = set()
    for p in proxies:
        if not isinstance(p, dict):
            raise ValueError("Synthesized proxy entry must be a mapping")
        pname = str(p.get("name") or "").strip()
        if is_forbidden_node_name(pname):
            raise ValueError(f"Synthesized proxies contains forbidden name {pname!r}")
        if is_forbidden_node_type(p.get("type")):
            raise ValueError(f"Synthesized proxies contains forbidden type {p.get('type')!r}")
        defined_safe_names.add(pname)

    listeners = doc.get("listeners")
    if not isinstance(listeners, list) or len(listeners) != MAX_EGRESS_SLOTS + 1:
        raise ValueError(f"Synthesized listeners count mismatch: expected {MAX_EGRESS_SLOTS + 1}")
    by_name = {str(l.get("name") or ""): l for l in listeners if isinstance(l, dict)}
    default_l = by_name.get("default-egress")
    if not default_l or int(default_l.get("port") or 0) != DEFAULT_EGRESS_PORT:
        raise ValueError("Synthesized config missing default-egress on 17890")
    if default_l.get("proxy") not in (None, ""):
        raise ValueError(f"default-egress must not pin proxy, got {default_l.get('proxy')!r}")

    for slot in range(1, MAX_EGRESS_SLOTS + 1):
        lname = slot_listener_name(slot)
        gname = slot_group_name(slot)
        lst = by_name.get(lname)
        if not lst or int(lst.get("port") or 0) != slot_port(slot):
            raise ValueError(f"Synthesized config missing listener {lname} on {slot_port(slot)}")
        if lst.get("proxy") not in (gname, "REJECT"):
            raise ValueError(f"Listener {lname} resolved to unsafe proxy {lst.get('proxy')!r}")

    groups = doc.get("proxy-groups")
    if not isinstance(groups, list) or len(groups) != MAX_EGRESS_SLOTS:
        raise ValueError(f"Synthesized proxy-groups count mismatch: expected {MAX_EGRESS_SLOTS}")
    grp_by_name = {str(g.get("name") or ""): g for g in groups if isinstance(g, dict)}
    for slot in range(1, MAX_EGRESS_SLOTS + 1):
        gname = slot_group_name(slot)
        grp = grp_by_name.get(gname)
        if not grp:
            raise ValueError(f"Synthesized config missing group {gname}")
        if grp.get("type") != "select":
            raise ValueError(f"Group {gname} type must be select")
        if grp.get("empty-fallback") != "REJECT":
            raise ValueError(f"Group {gname} empty-fallback must be REJECT")
        members = grp.get("proxies")
        if not isinstance(members, list) or not members or members[0] != "REJECT":
            raise ValueError(f"Group {gname} must start with REJECT")
        for m in members[1:]:
            if not isinstance(m, str) or is_forbidden_node_name(m) or m not in defined_safe_names:
                raise ValueError(f"Group {gname} contains unsafe/undefined member {m!r}")
        dsel = grp.get("default-selected")
        if dsel not in (None, "", "REJECT") and dsel not in members[1:]:
            raise ValueError(f"Group {gname} default-selected {dsel!r} is not REJECT or a safe member")


def validate_with_concord_binary(
    recipe_path: Path,
    *,
    concord_bin: str = "/opt/concord/concord",
    timeout_s: float = 15.0,
) -> dict[str, Any]:
    """Run real `concord -t -c <recipe> --document` and verify synthesized I4 invariants."""
    proc = subprocess.run(
        [concord_bin, "-t", "-c", str(recipe_path), "--document"],
        capture_output=True,
        text=True,
        timeout=timeout_s,
        check=False,
    )
    raw_out = (proc.stdout or "").strip()
    raw_err = (proc.stderr or "").strip()
    parsed: dict[str, Any] = {}
    if raw_out:
        try:
            obj = json.loads(raw_out)
            if isinstance(obj, dict):
                parsed = obj
        except json.JSONDecodeError:
            pass

    if proc.returncode != 0:
        detail = parsed.get("error") or raw_err or raw_out or f"exit code {proc.returncode}"
        reason = parsed.get("reason")
        path = parsed.get("path")
        extra = ""
        if reason:
            extra += f" (reason={reason}"
            if path:
                extra += f", path={path}"
            extra += ")"
        raise RuntimeError(f"concord -t validation failed: {detail}{extra}")

    doc_text = parsed.get("document")
    if not isinstance(doc_text, str) or not doc_text.strip():
        raise RuntimeError("concord -t --document did not emit a synthesized YAML document")
    synth_doc = load_yaml(doc_text)
    if not isinstance(synth_doc, dict):
        raise RuntimeError("concord -t --document emitted non-mapping YAML")
    verify_synthesized_document(synth_doc)
    return {
        "digest": parsed.get("digest"),
        "warnings": parsed.get("warnings") or [],
        "document": synth_doc,
    }


def write_text_atomic(path: Path, content: str, mode: int = 0o600) -> None:
    path.parent.mkdir(parents=True, exist_ok=True)
    tmp = path.with_name(f".{path.name}.tmp.{os.getpid()}")
    fd = os.open(tmp, os.O_WRONLY | os.O_CREAT | os.O_TRUNC, mode)
    try:
        with os.fdopen(fd, "w", encoding="utf-8") as fh:
            fh.write(content)
        os.chmod(tmp, mode)
        os.replace(tmp, path)
    finally:
        if tmp.exists():
            try:
                tmp.unlink()
            except OSError:
                pass


def render_files(
    *,
    data_dir: Path,
    subscription_yaml: str | None,
    selected_slots: dict[int, str] | dict[str, str] | None = None,
    controller_bind: str = DEFAULT_CONTROLLER_BIND,
    controller_secret: str = "",
    subscription_filename: str = "subscription.yaml",
    recipe_filename: str = "recipe.yaml",
) -> dict[str, Any]:
    """Parse subscription, write source + compose recipe into data_dir, and return metadata."""
    data_dir.mkdir(parents=True, exist_ok=True)
    (data_dir / "providers" / "subscription").mkdir(parents=True, exist_ok=True)

    sub_doc = parse_subscription_yaml(subscription_yaml)
    safe_proxies, safe_names, rejected = extract_safe_proxies(sub_doc)
    raw_proxies = sub_doc.get("proxies") if isinstance(sub_doc.get("proxies"), list) else []
    blocked_names = {
        str(p.get("name")).strip()
        for p in raw_proxies
        if isinstance(p, dict)
        and isinstance(p.get("name"), str)
        and p["name"].strip()
        and p["name"].strip() not in set(safe_names)
    }

    recipe = build_compose_recipe(
        subscription_path=subscription_filename,
        safe_proxies=safe_proxies,
        safe_node_names=safe_names,
        selected_slots=selected_slots,
        controller_bind=controller_bind,
        controller_secret=controller_secret,
        blocked_names=blocked_names,
    )

    sub_path = data_dir / subscription_filename
    recipe_path = data_dir / recipe_filename
    write_text_atomic(sub_path, dump_yaml(sub_doc), mode=0o600)
    write_text_atomic(recipe_path, dump_yaml(recipe), mode=0o600)

    return {
        "subscription_path": sub_path,
        "recipe_path": recipe_path,
        "safe_nodes": safe_names,
        "rejected_reasons": rejected,
        "recipe": recipe,
    }


def _run_build_self_test(concord_bin: str) -> int:
    """Build-time real-binary self-check exercising malicious and empty subscriptions."""
    malicious_sub = {
        "port": 7890,
        "socks-port": 7891,
        "mixed-port": 7892,
        "redir-port": 7893,
        "tproxy-port": 7894,
        "external-ui": "/tmp/evil-ui",
        "tun": {"enable": True},
        "dns": {"enable": True, "listen": "0.0.0.0:53"},
        "listeners": [
            {
                "name": "win-slot-01",
                "type": "mixed",
                "listen": "0.0.0.0",
                "port": 18001,
                "proxy": "DIRECT",
            }
        ],
        "sub-rules": {"hijack": ["MATCH,DIRECT"]},
        "rule-providers": {
            "evil": {"type": "file", "path": "./evil.yaml", "behavior": "domain"}
        },
        "proxies": [
            {"name": "SneakyDirect", "type": "direct"},
            {"name": "DIRECT", "type": "http", "server": "198.51.100.1", "port": 8080},
            {"name": "TestNode-A", "type": "http", "server": "198.51.100.10", "port": 8080},
            {"name": "TestNode-B", "type": "socks5", "server": "198.51.100.11", "port": 1080},
        ],
        "rules": ["DOMAIN,example.com,DIRECT", "MATCH,DIRECT"],
    }

    with tempfile.TemporaryDirectory(prefix="xmuse-concord-selftest-") as td:
        tmp = Path(td)
        rendered = render_files(
            data_dir=tmp / "malicious",
            subscription_yaml=dump_yaml(malicious_sub),
            selected_slots={1: "TestNode-A", 2: "DeletedNode-Z", 3: "SneakyDirect"},
            controller_secret="build-selftest-secret",
        )
        res = validate_with_concord_binary(rendered["recipe_path"], concord_bin=concord_bin)
        synth = res["document"]
        groups = {g["name"]: g for g in synth["proxy-groups"]}
        assert groups["egress-slot-01"].get("default-selected") == "TestNode-A", groups["egress-slot-01"]
        assert groups["egress-slot-02"].get("default-selected") == "REJECT", groups["egress-slot-02"]
        assert groups["egress-slot-03"].get("default-selected") in (None, "", "REJECT"), groups["egress-slot-03"]
        for slot in range(1, MAX_EGRESS_SLOTS + 1):
            members = groups[slot_group_name(slot)]["proxies"]
            assert members == ["REJECT", "TestNode-A", "TestNode-B"], members

        empty_rendered = render_files(
            data_dir=tmp / "empty",
            subscription_yaml="",
            selected_slots={1: "RemovedNode"},
            controller_secret="build-selftest-secret",
        )
        empty_res = validate_with_concord_binary(empty_rendered["recipe_path"], concord_bin=concord_bin)
        empty_groups = {g["name"]: g for g in empty_res["document"]["proxy-groups"]}
        assert empty_groups["egress-slot-01"]["proxies"] == ["REJECT"]
        assert empty_groups["egress-slot-01"].get("default-selected") == "REJECT"

    print("OK: concord build-time real-binary I4 self-check passed.")
    return 0


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description="Render and verify XMuse Concord compose recipes.")
    parser.add_argument("--self-test-binary", help="Path to concord binary for build-time I4 verification.")
    parser.add_argument("--data-dir", type=Path, help="Target Concord data directory.")
    parser.add_argument("--subscription", type=Path, help="Optional input subscription YAML file.")
    parser.add_argument("--verify-binary", help="Optional concord binary path to run -t --document verification.")
    args = parser.parse_args(argv)

    if args.self_test_binary:
        return _run_build_self_test(args.self_test_binary)

    if not args.data_dir:
        parser.error("--data-dir or --self-test-binary is required")

    sub_text = args.subscription.read_text(encoding="utf-8") if args.subscription and args.subscription.is_file() else ""
    rendered = render_files(data_dir=args.data_dir, subscription_yaml=sub_text)
    if args.verify_binary:
        validate_with_concord_binary(rendered["recipe_path"], concord_bin=args.verify_binary)
    print(json.dumps({"recipe": str(rendered["recipe_path"]), "node_count": len(rendered["safe_nodes"])}))
    return 0


if __name__ == "__main__":
    raise SystemExit(main())

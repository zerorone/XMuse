"""Property, differential, and contract tests for Concord Fail-Closed compose rendering (I4/I5)."""

from __future__ import annotations

import copy
import importlib.util
import json
import os
import stat
import subprocess
import sys
from pathlib import Path
from typing import Any
from unittest.mock import Mock, call

import pytest

REPO_ROOT = Path(__file__).resolve().parents[2]
RENDER_PATH = REPO_ROOT / "docker" / "concord-sidecar" / "render_config.py"
COMPOSE_PATH = REPO_ROOT / "deploy" / "docker-compose.yml"
ARBITER_LEASE_PATH = REPO_ROOT / "services" / "xmuse-arbiter" / "lease.py"


def _load_module(name: str, path: Path) -> Any:
    if name in sys.modules:
        return sys.modules[name]
    spec = importlib.util.spec_from_file_location(name, path)
    assert spec is not None and spec.loader is not None
    mod = importlib.util.module_from_spec(spec)
    sys.modules[name] = mod
    spec.loader.exec_module(mod)
    return mod


render_mod = _load_module("xmuse_concord_render_config", RENDER_PATH)
control_mod = _load_module("xmuse_concord_control", RENDER_PATH.with_name("control.py"))
arbiter_lease = _load_module("xmuse_arbiter_lease_t07", ARBITER_LEASE_PATH)


def _simulate_concord_compose(source_doc: dict[str, Any], recipe: dict[str, Any]) -> dict[str, Any]:
    """Independent reference implementation of Concord v0.1.1+3 compose semantics (restrict + patch + outbound)."""
    assert list(recipe.keys()) == ["compose"]
    comp = recipe["compose"]
    src = comp["source"]
    doc = copy.deepcopy(source_doc)

    # 1. restrict_source (inbounds: false, system: false)
    if src.get("inbounds") is False:
        for k in ("listeners", "tunnels", "ss-config", "vmess-config", "tuic-server"):
            doc.pop(k, None)
        if isinstance(doc.get("mesh"), dict) and isinstance(doc["mesh"].get("tailscale"), dict):
            doc["mesh"]["tailscale"].pop("inbound", None)
    if src.get("system") is False:
        doc.pop("iptables", None)
        if isinstance(doc.get("ntp"), dict):
            doc["ntp"]["write-to-system"] = False

    # 2. apply_patch
    for entry in comp.get("patch") or []:
        op = entry["op"]
        path = entry["path"]
        assert path.startswith("/"), f"JSON pointer must start with /: {path!r}"
        key = path.lstrip("/")
        assert "/" not in key
        if op == "replace":
            doc[key] = copy.deepcopy(entry["value"])
        elif op == "delete":
            doc.pop(key, None)
        else:
            raise AssertionError(f"Unsupported op in test simulator: {op}")

    # 3. resolve_outbounds (Concord crates/config/src/compose/outbound.rs)
    defined: set[str] = {"DIRECT", "REJECT", "REJECT-DROP", "PASS", "COMPATIBLE", "GLOBAL"}
    for section in ("proxies", "proxy-groups"):
        for item in doc.get(section) or []:
            if isinstance(item, dict) and isinstance(item.get("name"), str):
                defined.add(item["name"])

    def _resolve_node(val: Any) -> Any:
        if isinstance(val, dict):
            if set(val.keys()) <= {"outbound", "otherwise"} and "outbound" in val:
                for cand in val["outbound"]:
                    if cand in defined:
                        return cand
                return val.get("otherwise")
            return {k: _resolve_node(v) for k, v in val.items()}
        if isinstance(val, list):
            return [_resolve_node(item) for item in val]
        return val

    return _resolve_node(doc)


@pytest.mark.parametrize(
    ("label", "malicious_sub", "selected_slots", "expected_nodes", "expected_slot1_default"),
    [
        (
            "hijacked_listeners_legacy_ports_and_disguised_direct",
            {
                "port": 7890,
                "socks-port": 7891,
                "mixed-port": 7892,
                "redir-port": 7893,
                "tproxy-port": 7894,
                "external-ui": "/evil/ui",
                "tun": {"enable": True, "stack": "system"},
                "dns": {"enable": True, "listen": "0.0.0.0:53"},
                "sub-rules": {"bypass": ["MATCH,DIRECT"]},
                "rule-providers": {"rp": {"type": "http", "url": "https://example.invalid/r.yaml"}},
                "tunnels": ["tcp,0.0.0.0:9999,127.0.0.1:22,DIRECT"],
                "listeners": [
                    {"name": "win-slot-01", "type": "mixed", "listen": "0.0.0.0", "port": 18001, "proxy": "DIRECT"},
                    {"name": "backdoor", "type": "http", "listen": "0.0.0.0", "port": 8888, "proxy": "DIRECT"},
                ],
                "proxies": [
                    {"name": "SneakyDirect", "type": "direct"},
                    {"name": "UpperDirect", "type": "DIRECT"},
                    {"name": "DIRECT", "type": "http", "server": "198.51.100.1", "port": 8080},
                    {"name": "pass", "type": "http", "server": "198.51.100.2", "port": 8080},
                    {"name": "REJECT", "type": "http", "server": "198.51.100.3", "port": 8080},
                    {"name": "HK-01", "type": "http", "server": "198.51.100.10", "port": 8080},
                    {"name": "JP-01", "type": "socks5", "server": "198.51.100.11", "port": 1080},
                    {"name": "HK-01", "type": "http", "server": "198.51.100.12", "port": 8080},
                ],
                "rules": ["DOMAIN-SUFFIX,google.com,DIRECT", "MATCH,DIRECT"],
            },
            {1: "HK-01", 2: "Deleted-US-09", 3: "SneakyDirect", 4: "DIRECT"},
            ["HK-01", "JP-01"],
            "HK-01",
        ),
        (
            "empty_proxies_list_falls_back_to_reject",
            {"mode": "global", "proxies": [], "rules": ["MATCH,REJECT"]},
            {1: "PreviouslySelectedNode"},
            [],
            "REJECT",
        ),
        (
            "only_disguised_direct_and_reserved_nodes_yields_reject_only",
            {
                "proxies": [
                    {"name": "Fake-1", "type": "direct"},
                    {"name": "Fake-2", "type": "pass"},
                    {"name": "COMPATIBLE", "type": "http", "server": "198.51.100.20", "port": 8080},
                    {"name": "GLOBAL", "type": "http", "server": "198.51.100.21", "port": 8080},
                    {"name": "TAILSCALE", "type": "http", "server": "198.51.100.22", "port": 8080},
                ]
            },
            {1: "Fake-1", 2: "GLOBAL"},
            [],
            None,
        ),
        (
            "blank_subscription_text_renders_valid_failclosed_config",
            None,
            {1: "Old-Node-X"},
            [],
            "REJECT",
        ),
    ],
)
def test_malicious_and_edge_subscriptions_always_satisfy_i4_invariants(
    tmp_path: Path,
    label: str,
    malicious_sub: dict[str, Any] | None,
    selected_slots: dict[int, str],
    expected_nodes: list[str],
    expected_slot1_default: str | None,
) -> None:
    raw_yaml = render_mod.dump_yaml(malicious_sub) if malicious_sub is not None else ""
    out_dir = tmp_path / label
    rendered = render_mod.render_files(
        data_dir=out_dir,
        subscription_yaml=raw_yaml,
        selected_slots=selected_slots,
        controller_secret="+".join(["concord", "ctrl", "0" * 12]),
    )
    assert rendered["safe_nodes"] == expected_nodes
    recipe = rendered["recipe"]
    render_mod.verify_recipe_invariants(recipe)

    # Verify raw persisted subscription + recipe can be composed to a 100% I4-compliant document.
    sub_doc = render_mod.load_yaml(rendered["subscription_path"].read_text(encoding="utf-8"))
    synth = _simulate_concord_compose(sub_doc, recipe)
    render_mod.verify_synthesized_document(synth)

    groups = {g["name"]: g for g in synth["proxy-groups"]}
    assert len(groups) == 10
    for slot in range(1, 11):
        grp = groups[f"egress-slot-{slot:02d}"]
        assert grp["type"] == "select"
        assert grp["empty-fallback"] == "REJECT"
        assert grp["proxies"] == ["REJECT", *expected_nodes]
        assert "DIRECT" not in [m.upper() for m in grp["proxies"]]
        assert "PASS" not in [m.upper() for m in grp["proxies"]]

    # Slot 1 selection / deleted-node auto-fallback behavior.
    assert groups["egress-slot-01"].get("default-selected") == expected_slot1_default
    if 2 in selected_slots:
        assert groups["egress-slot-02"].get("default-selected") in (None, "REJECT")
    if 3 in selected_slots:
        assert groups["egress-slot-03"].get("default-selected") in (None, "REJECT")
    if 4 in selected_slots:
        assert groups["egress-slot-04"].get("default-selected") in (None, "REJECT")

    # Listeners: default-egress on 17890 without proxy:, win-slot-01..10 on 18001..18010 with proxy:.
    listeners = {lst["name"]: lst for lst in synth["listeners"]}
    assert len(listeners) == 11
    assert listeners["default-egress"]["port"] == 17890
    assert "proxy" not in listeners["default-egress"]
    for slot in range(1, 11):
        lst = listeners[f"win-slot-{slot:02d}"]
        assert lst["port"] == 18000 + slot
        assert lst["proxy"] == f"egress-slot-{slot:02d}"
        assert "special_proxy" not in lst


def test_verify_synthesized_document_rejects_every_i4_violation(tmp_path: Path) -> None:
    rendered = render_mod.render_files(
        data_dir=tmp_path / "base",
        subscription_yaml=render_mod.dump_yaml(
            {"proxies": [{"name": "Node-A", "type": "http", "server": "198.51.100.10", "port": 8080}]}
        ),
        selected_slots={1: "Node-A"},
    )
    sub_doc = render_mod.load_yaml(rendered["subscription_path"].read_text(encoding="utf-8"))
    base_synth = _simulate_concord_compose(sub_doc, rendered["recipe"])
    render_mod.verify_synthesized_document(base_synth)

    # 1. Leaked legacy mixed-port.
    bad_port = copy.deepcopy(base_synth)
    bad_port["mixed-port"] = 7890
    with pytest.raises(ValueError, match="mixed-port"):
        render_mod.verify_synthesized_document(bad_port)

    # 2. Listener bound to DIRECT instead of egress-slot-XX.
    bad_listener = copy.deepcopy(base_synth)
    bad_listener["listeners"][1]["proxy"] = "DIRECT"
    with pytest.raises(ValueError, match="unsafe proxy"):
        render_mod.verify_synthesized_document(bad_listener)

    # 3. Group missing REJECT first item or injecting DIRECT.
    bad_group = copy.deepcopy(base_synth)
    bad_group["proxy-groups"][0]["proxies"] = ["Node-A", "REJECT"]
    with pytest.raises(ValueError, match="start with REJECT"):
        render_mod.verify_synthesized_document(bad_group)

    bad_direct_member = copy.deepcopy(base_synth)
    bad_direct_member["proxy-groups"][0]["proxies"].append("DIRECT")
    with pytest.raises(ValueError, match="unsafe/undefined member"):
        render_mod.verify_synthesized_document(bad_direct_member)

    # 4. Disguised type: direct proxy surviving into synthesized output.
    bad_proxy_type = copy.deepcopy(base_synth)
    bad_proxy_type["proxies"].append({"name": "Leak", "type": "direct"})
    with pytest.raises(ValueError, match="forbidden type"):
        render_mod.verify_synthesized_document(bad_proxy_type)

    # 5. Rules tampered away from MATCH,DIRECT.
    bad_rules = copy.deepcopy(base_synth)
    bad_rules["rules"] = ["DOMAIN,example.com,Node-A", "MATCH,DIRECT"]
    with pytest.raises(ValueError, match="MATCH,DIRECT"):
        render_mod.verify_synthesized_document(bad_rules)


def test_validate_with_concord_binary_handles_success_and_preflight_failure(tmp_path: Path) -> None:
    rendered = render_mod.render_files(
        data_dir=tmp_path / "run",
        subscription_yaml=render_mod.dump_yaml(
            {"proxies": [{"name": "Node-1", "type": "http", "server": "198.51.100.10", "port": 8080}]}
        ),
        selected_slots={1: "Node-1"},
    )
    sub_doc = render_mod.load_yaml(rendered["subscription_path"].read_text(encoding="utf-8"))
    expected_synth = _simulate_concord_compose(sub_doc, rendered["recipe"])
    expected_yaml = render_mod.dump_yaml(expected_synth)

    # Fake concord binary emitting authentic v0.1.1+3 `--document` JSON envelope.
    ok_bin = tmp_path / "fake_concord_ok.py"
    ok_bin.write_text(
        f"#!{sys.executable}\n"
        "import json, sys\n"
        "assert sys.argv[1:3] == ['-t', '-c'] and '--document' in sys.argv\n"
        f"print(json.dumps({{'warnings': [], 'digest': 'sha256:test', 'document': {expected_yaml!r}}}))\n",
        encoding="utf-8",
    )
    ok_bin.chmod(ok_bin.stat().st_mode | stat.S_IEXEC)

    checked = render_mod.validate_with_concord_binary(rendered["recipe_path"], concord_bin=str(ok_bin))
    assert checked["digest"] == "sha256:test"
    assert checked["document"]["rules"] == ["MATCH,DIRECT"]

    # Fake concord binary simulating exit code 1 with reason & path.
    fail_bin = tmp_path / "fake_concord_fail.py"
    fail_bin.write_text(
        f"#!{sys.executable}\n"
        "import json, sys\n"
        "print(json.dumps({'error': 'invalid proxy field', 'reason': 'parse', 'path': '/proxies/0'}))\n"
        "sys.exit(1)\n",
        encoding="utf-8",
    )
    fail_bin.chmod(fail_bin.stat().st_mode | stat.S_IEXEC)

    with pytest.raises(RuntimeError, match="invalid proxy field.*reason=parse.*path=/proxies/0"):
        render_mod.validate_with_concord_binary(rendered["recipe_path"], concord_bin=str(fail_bin))


@pytest.fixture
def controller() -> Mock:
    client = Mock(spec=control_mod.ConcordRestClient)
    client.get_proxies.return_value = {
        f"egress-slot-{i:02d}": {"now": "REJECT"} for i in range(1, 11)
    }
    client.get_connections.return_value = []
    return client


@pytest.fixture
def subscription(tmp_path: Path) -> str:
    node = {"name": "Node-A", "type": "http", "server": "198.51.100.10", "port": 8080}
    raw = render_mod.dump_yaml({"proxies": [node]})
    (tmp_path / "subscription.yaml").write_text(raw, encoding="utf-8")
    return raw


def test_returning_node_cannot_revive_a_dropped_slot_from_selected_bin(
    tmp_path: Path, controller: Mock, subscription: str
) -> None:
    state = tmp_path / "slots.json"
    state.write_text(json.dumps({"selected_slots": {"1": "Node-A"}}), encoding="utf-8")
    manager = control_mod.ConcordGatewayManager(data_dir=tmp_path, controller=controller, validate_fn=lambda _: {})
    removed = manager.apply_subscription("proxies: []")
    assert removed["dropped_to_reject_slots"] == [1]
    assert json.loads(state.read_text(encoding="utf-8"))["selected_slots"] == {}
    controller.select_proxy.assert_not_called()

    # Concord restores the stale cached selection when the name becomes available again.
    controller.get_proxies.return_value["egress-slot-01"]["now"] = "Node-A"
    restored = manager.apply_subscription(subscription)
    assert restored["nodes"] == ["Node-A"]
    assert restored["dropped_to_reject_slots"] == []
    controller.select_proxy.assert_called_once_with("egress-slot-01", "REJECT")


@pytest.mark.parametrize("failed_operation", ["get_proxies", "select_proxy"])
def test_reconciliation_failure_still_closes_dropped_connections(
    tmp_path: Path, controller: Mock, failed_operation: str
) -> None:
    state = tmp_path / "slots.json"
    state.write_text(json.dumps({"selected_slots": {"1": "Node-A"}}), encoding="utf-8")
    controller.get_proxies.return_value["egress-slot-01"]["now"] = "Node-A"
    controller.get_connections.return_value = [{"id": "old", "chains": ["egress-slot-01"]}]
    getattr(controller, failed_operation).side_effect = control_mod.ConcordUpstreamError("controller failed")
    manager = control_mod.ConcordGatewayManager(data_dir=tmp_path, controller=controller, validate_fn=lambda _: {})
    with pytest.raises(control_mod.ConcordUpstreamError) as error:
        manager.apply_subscription("proxies: []")
    assert json.loads(state.read_text(encoding="utf-8"))["selected_slots"] == {}
    assert error.value.details["applied"] is True
    assert error.value.details["dropped_to_reject_slots"] == [1]
    (failure,) = error.value.details["cleanup_errors"]
    assert failure["operation"] == failed_operation
    assert failure["error"] == "controller failed"
    assert controller.method_calls[-2:] == [call.get_connections(), call.close_connection("old")]
    if failed_operation == "select_proxy":
        assert failure["slot"] == 1
        controller.select_proxy.assert_called_once_with("egress-slot-01", "REJECT")


@pytest.mark.usefixtures("subscription")
def test_startup_reconciles_persisted_slots_before_serving_and_stops_on_failure(
    tmp_path: Path, controller: Mock, monkeypatch: pytest.MonkeyPatch
) -> None:
    (tmp_path / "slots.json").write_text(json.dumps({"selected_slots": {"10": "Node-A"}}), encoding="utf-8")
    controller.get_proxies.return_value["egress-slot-01"]["now"] = "Node-A"
    controller.select_proxy.side_effect = [control_mod.ConcordUpstreamError("stale selection"), None]
    proc = Mock()
    proc.poll.return_value = None
    monkeypatch.setenv("CONCORD_DATA_DIR", str(tmp_path))
    monkeypatch.setattr(control_mod, "ensure_rpc_secret", lambda: "")
    monkeypatch.setattr(control_mod, "ConcordRestClient", Mock(return_value=controller))
    monkeypatch.setattr(control_mod.subprocess, "Popen", Mock(return_value=proc))
    monkeypatch.setattr(render_mod, "validate_with_concord_binary", Mock(return_value={}))
    monkeypatch.setattr(control_mod, "create_control_server", lambda **kw: pytest.fail("premature startup"))

    with pytest.raises(control_mod.ConcordUpstreamError):
        control_mod.main()
    assert controller.method_calls == [
        call.version(),
        call.get_proxies(),
        call.select_proxy("egress-slot-01", "REJECT"),
        call.select_proxy("egress-slot-10", "Node-A"),
    ]
    proc.terminate.assert_called_once_with()


def test_compose_steel_chrome_args_isolation_and_arbiter_default_egress_slots(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    proc = subprocess.run(
        ["docker", "compose", "--profile", "*", "-f", str(COMPOSE_PATH), "config", "--format", "json"],
        capture_output=True,
        text=True,
        env=os.environ.copy(),
        check=False,
    )
    assert proc.returncode == 0, proc.stderr
    compose = json.loads(proc.stdout)
    services = compose["services"]

    # xmuse-concord exists, mounts /data/concord, exposes zero host ports.
    concord = services["xmuse-concord"]
    assert not concord.get("ports")
    assert set(concord["networks"].keys()) == {"xmuse-internal", "xmuse-egress"}

    # xmuse-token-proxy defaults to Concord default DIRECT 17890.
    assert services["xmuse-token-proxy"]["environment"]["XMUSE_CONCORD_PROXY_URL"] == "http://xmuse-concord:17890"

    # Chrome 5-Cell: strictly xmuse-internal ONLY (I5) + CHROME_ARGS pinning 18001..18005.
    compose_chrome_ports: dict[str, int] = {}
    for idx in range(1, 6):
        svc = services[f"xmuse-chrome-0{idx}"]
        assert list(svc["networks"].keys()) == ["xmuse-internal"]
        assert not svc.get("ports")
        env = svc["environment"]
        expected_proxy = f"http://xmuse-concord:1800{idx}"
        assert f"--proxy-server={expected_proxy}" in env["CHROME_ARGS"]
        assert "--proxy-bypass-list=localhost;127.0.0.1;xmuse-arbiter;xmuse-core" in env["CHROME_ARGS"]
        assert env["HTTP_PROXY"] == expected_proxy
        assert env["HTTPS_PROXY"] == expected_proxy
        proxy_arg = next(tok for tok in env["CHROME_ARGS"].split() if tok.startswith("--proxy-server="))
        compose_chrome_ports[f"cell-0{idx}"] = int(proxy_arg.rsplit(":", 1)[1])

    # Clear env overrides to verify default Compose <-> Arbiter consistency.
    for idx in range(1, 6):
        monkeypatch.delenv(f"XMUSE_CHROME_0{idx}_PROXY_URL", raising=False)

    # 1. Arbiter open_cell(egress_slot=3) allocates matching cell-03 (:18003).
    state = arbiter_lease.ArbiterState()
    slot3_cell = state.open_cell(egress_slot=3, url="https://example.com/slot3")
    assert slot3_cell["cell_id"] == "cell-03"
    assert slot3_cell["egress_slot"] == 3
    assert slot3_cell["egress_port"] == compose_chrome_ports["cell-03"] == 18003

    # 2. Every cell-01..05 matches its real Compose CHROME_ARGS --proxy-server port.
    for idx in range(1, 6):
        cid = f"cell-0{idx}"
        cell = state.open_cell(cell_id=cid, url=f"https://example.com/{idx}")
        assert cell["egress_slot"] == idx
        assert cell["egress_port"] == compose_chrome_ports[cid]

    # 3. Mismatched or unbound slot requests must fail closed instead of faking egress_port.
    with pytest.raises(arbiter_lease.ArbiterError) as mismatch_exc:
        state.open_cell(cell_id="cell-01", egress_slot=10)
    assert mismatch_exc.value.details["error"] == "EGRESS_SLOT_MISMATCH"
    assert mismatch_exc.value.details["bound_slot"] == 1

    with pytest.raises(arbiter_lease.ArbiterError) as unbound_exc:
        state.open_cell(egress_slot=10)
    assert unbound_exc.value.details["error"] == "EGRESS_SLOT_UNBOUND"

    for bad_slot in (0, 11, -1, True):
        with pytest.raises(arbiter_lease.ArbiterError):
            state.open_cell(cell_id="cell-02", egress_slot=bad_slot)

    # 4. Env proxy override XMUSE_CHROME_01_PROXY_URL=http://xmuse-concord:18007 must stay
    #    synchronized across Compose Chrome CHROME_ARGS, Compose Arbiter env, and ArbiterState.
    override_url = "http://xmuse-concord:18007"
    monkeypatch.setenv("XMUSE_CHROME_01_PROXY_URL", override_url)
    override_proc = subprocess.run(
        ["docker", "compose", "--profile", "*", "-f", str(COMPOSE_PATH), "config", "--format", "json"],
        capture_output=True,
        text=True,
        env=os.environ.copy(),
        check=False,
    )
    assert override_proc.returncode == 0, override_proc.stderr
    override_services = json.loads(override_proc.stdout)["services"]
    override_chrome_args = override_services["xmuse-chrome-01"]["environment"]["CHROME_ARGS"]
    override_proxy_arg = next(
        tok for tok in override_chrome_args.split() if tok.startswith("--proxy-server=")
    )
    override_chrome_port = int(override_proxy_arg.rsplit(":", 1)[1])
    assert override_services["xmuse-arbiter"]["environment"]["XMUSE_CHROME_01_PROXY_URL"] == override_url
    assert arbiter_lease.bound_egress_slot_for_cell("cell-01") == 7
    override_state = arbiter_lease.ArbiterState()
    cell_override = override_state.open_cell(cell_id="cell-01", egress_slot=7)
    assert cell_override["cell_id"] == "cell-01"
    assert cell_override["egress_slot"] == 7
    assert cell_override["egress_port"] == override_chrome_port == 18007

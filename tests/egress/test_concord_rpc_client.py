"""Real loopback HTTP integration tests for Concord control plane, RPC plugin, and Web proxy."""

from __future__ import annotations

import importlib.util
import json
import sys
import threading
import urllib.error
import urllib.parse
import urllib.request
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from pathlib import Path
from typing import Any

import pytest

REPO_ROOT = Path(__file__).resolve().parents[2]
RENDER_PATH = REPO_ROOT / "docker" / "concord-sidecar" / "render_config.py"
CONTROL_PATH = REPO_ROOT / "docker" / "concord-sidecar" / "control.py"
PLUGIN_DIR = REPO_ROOT / "plugins" / "xmuse-proxy-concord"
WEB_SERVER_PATH = REPO_ROOT / "web" / "server.py"


def _dyn_secret(tag: str) -> str:
    return "+".join(["xmuse", tag, "0" * 16])


def _load_module(name: str, path: Path) -> Any:
    if name in sys.modules:
        return sys.modules[name]
    spec = importlib.util.spec_from_file_location(name, path)
    assert spec is not None and spec.loader is not None
    mod = importlib.util.module_from_spec(spec)
    sys.modules[name] = mod
    spec.loader.exec_module(mod)
    return mod


def _load_plugin_pkg() -> Any:
    name = "xmuse_proxy_concord_testpkg"
    if name in sys.modules:
        return sys.modules[name]
    spec = importlib.util.spec_from_file_location(
        name,
        PLUGIN_DIR / "__init__.py",
        submodule_search_locations=[str(PLUGIN_DIR)],
    )
    assert spec is not None and spec.loader is not None
    mod = importlib.util.module_from_spec(spec)
    sys.modules[name] = mod
    spec.loader.exec_module(mod)
    return mod


render_mod = _load_module("xmuse_concord_render_config", RENDER_PATH)
control_mod = _load_module("xmuse_concord_control", CONTROL_PATH)
plugin_mod = _load_plugin_pkg()
web_server_mod = _load_module("xmuse_web_server_t07", WEB_SERVER_PATH)


def _http_json(
    url: str,
    *,
    method: str = "GET",
    body: dict[str, Any] | None = None,
    token: str | None = None,
) -> tuple[int, dict[str, Any]]:
    headers = {"Accept": "application/json"}
    raw: bytes | None = None
    if body is not None:
        raw = json.dumps(body, ensure_ascii=False).encode("utf-8")
        headers["Content-Type"] = "application/json"
    if token:
        headers["Authorization"] = f"Bearer {token}"
    req = urllib.request.Request(url, data=raw, headers=headers, method=method)
    try:
        with urllib.request.urlopen(req, timeout=5) as resp:
            return int(resp.status), json.loads(resp.read().decode("utf-8"))
    except urllib.error.HTTPError as exc:
        data = exc.read().decode("utf-8", errors="replace")
        return int(exc.code), (json.loads(data) if data.startswith("{") else {"raw": data})


class _FakeConcordRuntime:
    """In-process mock of Concord v0.1.1+3 mihomo REST external-controller."""

    def __init__(self, secret: str, initial_nodes: list[str]) -> None:
        self.secret = secret
        self.nodes = list(initial_nodes)
        self.selected: dict[str, str] = {f"egress-slot-{i:02d}": "REJECT" for i in range(1, 11)}
        self.connections: list[dict[str, Any]] = [
            {
                "id": "conn-slot1-a",
                "chains": ["HK-01", "egress-slot-01"],
                "metadata": {"inboundName": "win-slot-01", "inboundPort": "18001", "specialProxy": "egress-slot-01"},
            },
            {
                "id": "conn-slot1-b",
                "chains": ["HK-01", "egress-slot-01"],
                "metadata": {"inboundName": "win-slot-01", "inboundPort": "18001", "specialProxy": "egress-slot-01"},
            },
            {
                "id": "conn-slot2-keep",
                "chains": ["JP-02", "egress-slot-02"],
                "metadata": {"inboundName": "win-slot-02", "inboundPort": "18002", "specialProxy": "egress-slot-02"},
            },
            {
                "id": "conn-default-keep",
                "chains": ["DIRECT"],
                "metadata": {"inboundName": "default-egress", "inboundPort": "17890"},
            },
        ]
        self.select_calls: list[tuple[str, str]] = []
        self.closed_conn_ids: list[str] = []
        self.global_close_called = False
        self.reload_calls: list[str] = []
        self.fail_next_reload = False
        self.fail_close_conn_ids: set[str] = set()

        rt = self

        class Handler(BaseHTTPRequestHandler):
            def log_message(self, format: str, *args: Any) -> None:  # noqa: A002
                return

            def _check_auth(self) -> bool:
                if self.headers.get("Authorization") != f"Bearer {rt.secret}":
                    self.send_response(401)
                    self.end_headers()
                    return False
                return True

            def _send(self, code: int, payload: dict[str, Any] | None = None) -> None:
                self.send_response(code)
                if payload is None:
                    self.send_header("Content-Length", "0")
                    self.end_headers()
                    return
                raw = json.dumps(payload).encode("utf-8")
                self.send_header("Content-Type", "application/json")
                self.send_header("Content-Length", str(len(raw)))
                self.end_headers()
                self.wfile.write(raw)

            def do_GET(self) -> None:  # noqa: N802
                if not self._check_auth():
                    return
                path = urllib.parse.urlsplit(self.path).path
                if path == "/version":
                    self._send(200, {"meta": True, "version": "v0.1.1+3"})
                    return
                if path == "/proxies":
                    proxies: dict[str, Any] = {}
                    for i in range(1, 11):
                        g = f"egress-slot-{i:02d}"
                        proxies[g] = {
                            "name": g,
                            "type": "Selector",
                            "now": rt.selected[g],
                            "all": ["REJECT", *rt.nodes],
                        }
                    self._send(200, {"proxies": proxies})
                    return
                if path == "/connections":
                    self._send(200, {"connections": list(rt.connections)})
                    return
                self._send(404, {"error": "not_found"})

            def do_PUT(self) -> None:  # noqa: N802
                if not self._check_auth():
                    return
                parsed = urllib.parse.urlsplit(self.path)
                length = int(self.headers.get("Content-Length", "0"))
                body = json.loads(self.rfile.read(length).decode("utf-8")) if length else {}
                if parsed.path.startswith("/proxies/"):
                    group = urllib.parse.unquote(parsed.path[len("/proxies/") :])
                    node = str(body.get("name") or "")
                    if group not in rt.selected or node not in ["REJECT", *rt.nodes]:
                        self._send(400, {"message": "invalid group or node"})
                        return
                    rt.selected[group] = node
                    rt.select_calls.append((group, node))
                    self._send(204)
                    return
                if parsed.path == "/configs":
                    recipe_path = str(body.get("path") or "")
                    rt.reload_calls.append(recipe_path)
                    if rt.fail_next_reload:
                        rt.fail_next_reload = False
                        self._send(400, {"message": "reload rejected"})
                        return
                    # Refresh live groups from the newly written recipe file.
                    recipe = render_mod.load_yaml(Path(recipe_path).read_text(encoding="utf-8"))
                    patch = recipe["compose"]["patch"]
                    new_nodes = [
                        p["name"]
                        for entry in patch
                        if entry.get("op") == "replace" and entry.get("path") == "/proxies"
                        for p in entry["value"]
                    ]
                    rt.nodes = new_nodes
                    for i in range(1, 11):
                        g = f"egress-slot-{i:02d}"
                        if rt.selected[g] not in ["REJECT", *rt.nodes]:
                            rt.selected[g] = "REJECT"
                    self._send(204)
                    return
                self._send(404, {"error": "not_found"})

            def do_DELETE(self) -> None:  # noqa: N802
                if not self._check_auth():
                    return
                path = urllib.parse.urlsplit(self.path).path
                if path == "/connections":
                    rt.global_close_called = True
                    self._send(500, {"message": "global connection close forbidden"})
                    return
                if path.startswith("/connections/"):
                    cid = urllib.parse.unquote(path[len("/connections/") :])
                    if cid in rt.fail_close_conn_ids:
                        self._send(500, {"message": f"failed closing {cid}"})
                        return
                    rt.closed_conn_ids.append(cid)
                    rt.connections = [c for c in rt.connections if c.get("id") != cid]
                    self._send(204)
                    return
                self._send(404, {"error": "not_found"})

        self.server = ThreadingHTTPServer(("127.0.0.1", 0), Handler)
        self.url = f"http://127.0.0.1:{self.server.server_port}"
        threading.Thread(target=self.server.serve_forever, daemon=True).start()

    def close(self) -> None:
        self.server.shutdown()
        self.server.server_close()


class _LoopbackProbeProxy:
    """Real local HTTP forward proxy returning distinct simulated outbound IPs per slot."""

    def __init__(self, ip_map: dict[int, str]) -> None:
        self.ip_map = ip_map
        self.servers: dict[int, ThreadingHTTPServer] = {}
        self.hits: list[tuple[int, str]] = []
        for slot, ip_addr in ip_map.items():
            srv = self._spawn_slot_proxy(slot, ip_addr)
            self.servers[slot] = srv

    def _spawn_slot_proxy(self, slot: int, ip_addr: str) -> ThreadingHTTPServer:
        parent = self

        class ProxyHandler(BaseHTTPRequestHandler):
            def log_message(self, format: str, *args: Any) -> None:  # noqa: A002
                return

            def do_GET(self) -> None:  # noqa: N802
                parent.hits.append((slot, self.path))
                body = json.dumps({"ip": ip_addr}).encode("utf-8")
                self.send_response(200)
                self.send_header("Content-Type", "application/json")
                self.send_header("Content-Length", str(len(body)))
                self.end_headers()
                self.wfile.write(body)

        srv = ThreadingHTTPServer(("127.0.0.1", 0), ProxyHandler)
        threading.Thread(target=srv.serve_forever, daemon=True).start()
        return srv

    def proxy_url_for(self, slot: int) -> str:
        srv = self.servers.get(slot, self.servers[0])
        return f"http://127.0.0.1:{srv.server_port}"

    def close(self) -> None:
        for srv in self.servers.values():
            srv.shutdown()
            srv.server_close()


@pytest.fixture()
def concord_stack(tmp_path: Path):
    ctrl_secret = _dyn_secret("ctrl")
    rpc_secret = _dyn_secret("rpc")
    runtime = _FakeConcordRuntime(ctrl_secret, initial_nodes=["HK-01", "JP-02", "US-03"])
    probes = _LoopbackProbeProxy({0: "203.0.113.10", 1: "198.51.100.41", 2: "198.51.100.42"})

    data_dir = tmp_path / "concord-data"
    initial_sub = render_mod.dump_yaml(
        {
            "proxies": [
                {"name": "HK-01", "type": "http", "server": "198.51.100.1", "port": 8080},
                {"name": "JP-02", "type": "http", "server": "198.51.100.2", "port": 8080},
                {"name": "US-03", "type": "http", "server": "198.51.100.3", "port": 8080},
            ]
        }
    )
    data_dir.mkdir(parents=True)
    (data_dir / "subscription.yaml").write_text(initial_sub, encoding="utf-8")

    preflight_state = {"fail_next": False}

    def _validate(recipe_path: Path) -> dict[str, Any]:
        recipe = render_mod.load_yaml(recipe_path.read_text(encoding="utf-8"))
        render_mod.verify_recipe_invariants(recipe)
        if preflight_state["fail_next"]:
            preflight_state["fail_next"] = False
            raise RuntimeError("concord -t validation failed: bad proxy spec")
        return {"digest": "sha256:mock-ok", "warnings": [], "document": {}}

    alive = {"ok": True}
    ctrl_client = control_mod.ConcordRestClient(runtime.url, secret=ctrl_secret)
    manager = control_mod.ConcordGatewayManager(
        data_dir=data_dir,
        controller=ctrl_client,
        controller_secret=ctrl_secret,
        validate_fn=_validate,
        probe_urls=("http://probe.example.invalid/ip",),
        proxy_url_for_slot=probes.proxy_url_for,
        probe_timeout_s=3.0,
    )
    manager.bootstrap_config(run_validator=True)

    control_srv = control_mod.create_control_server(
        host="127.0.0.1",
        port=0,
        manager=manager,
        rpc_secret=rpc_secret,
        child_alive_fn=lambda: alive["ok"],
    )
    control_url = f"http://127.0.0.1:{control_srv.server_port}"
    threading.Thread(target=control_srv.serve_forever, daemon=True).start()

    web_srv = web_server_mod.create_server(
        host="127.0.0.1",
        port=0,
        concord_url=control_url,
        concord_secret=rpc_secret,
    )
    web_url = f"http://127.0.0.1:{web_srv.server_port}"
    threading.Thread(target=web_srv.serve_forever, daemon=True).start()

    try:
        yield {
            "runtime": runtime,
            "probes": probes,
            "manager": manager,
            "control_url": control_url,
            "web_url": web_url,
            "rpc_secret": rpc_secret,
            "preflight_state": preflight_state,
            "alive": alive,
            "data_dir": data_dir,
        }
    finally:
        web_srv.shutdown()
        web_srv.server_close()
        control_srv.shutdown()
        control_srv.server_close()
        probes.close()
        runtime.close()


def test_bearer_auth_and_health_reflect_concord_liveness(concord_stack: dict[str, Any]) -> None:
    url = concord_stack["control_url"]

    st_h, health = _http_json(f"{url}/health")
    assert st_h == 200
    assert health["status"] == "ok"
    assert health["concord_online"] is True
    assert health["max_egress_slots"] == 10
    assert health["default_egress_port"] == 17890

    # Missing or wrong Bearer secret -> 401.
    st_unauth, _ = _http_json(
        f"{url}/rpc",
        method="POST",
        body={"jsonrpc": "2.0", "id": 1, "method": "proxy.groups", "params": {}},
    )
    assert st_unauth == 401

    st_wrong, _ = _http_json(
        f"{url}/egress/status",
        method="GET",
        token=_dyn_secret("wrong"),
    )
    assert st_wrong == 401

    # Child process exit makes /health return 503.
    concord_stack["alive"]["ok"] = False
    st_down, down = _http_json(f"{url}/health")
    assert st_down == 503
    assert down["status"] == "degraded"


def test_zero_reload_slot_switch_forbids_direct_targeted_close_and_real_probe(
    concord_stack: dict[str, Any],
) -> None:
    runtime = concord_stack["runtime"]
    probes = concord_stack["probes"]
    rpc = plugin_mod.ConcordRpcClient(
        base_url=concord_stack["control_url"],
        secret=concord_stack["rpc_secret"],
    )

    # 1. Default slot=1 starts in REJECT -> probe reports blocked=True without hitting proxy.
    blocked_probe = rpc.probe_outbound_ip(1)
    assert blocked_probe["blocked"] is True
    assert blocked_probe["selected"] == "REJECT"
    assert blocked_probe["ip"] is None
    assert probes.hits == []

    # 2. Default egress slot=0 probes through 17890 DIRECT loopback proxy.
    direct_probe = rpc.probe_outbound_ip(0)
    assert direct_probe["blocked"] is False
    assert direct_probe["port"] == 17890
    assert direct_probe["ip"] == "203.0.113.10"
    assert direct_probe["rtt_ms"] >= 0.0

    # 3. Attempting to select DIRECT or PASS fails closed on client AND server without touching Concord.
    for bad_node in ("DIRECT", "direct", "PASS", "GLOBAL"):
        with pytest.raises(plugin_mod.ConcordRpcError):
            rpc.switch_slot(1, bad_node)
        st, raw_rpc = _http_json(
            f"{concord_stack['control_url']}/rpc",
            method="POST",
            token=concord_stack["rpc_secret"],
            body={
                "jsonrpc": "2.0",
                "id": 99,
                "method": "proxy.select",
                "params": {"slot": 1, "node": bad_node},
            },
        )
        assert st == 200
        assert raw_rpc["error"]["code"] == -32602
    assert runtime.select_calls == []
    assert runtime.reload_calls == []

    # 4. Zero-reload switch on slot 1 -> HK-01:
    #    - calls PUT /proxies/egress-slot-01 (ZERO PUT /configs reloads!)
    #    - closes ONLY slot 1 connections (conn-slot1-a, conn-slot1-b)
    #    - preserves slot 2 (conn-slot2-keep) and default-egress (conn-default-keep)
    #    - NEVER calls global DELETE /connections
    #    - probes real loopback proxy for slot 1 IP
    switched = rpc.switch_slot(1, "HK-01", probe=True)
    assert switched["selected"] == "HK-01"
    assert switched["reloaded"] is False
    assert runtime.reload_calls == []
    assert runtime.select_calls == [("egress-slot-01", "HK-01")]
    assert runtime.global_close_called is False
    assert sorted(switched["closed_connections"]["closed_ids"]) == ["conn-slot1-a", "conn-slot1-b"]
    remaining_ids = {c["id"] for c in runtime.connections}
    assert remaining_ids == {"conn-slot2-keep", "conn-default-keep"}
    assert switched["probe"]["blocked"] is False
    assert switched["probe"]["ip"] == "198.51.100.41"


def test_subscription_apply_preserves_old_config_on_failure_and_drops_deleted_node_to_reject(
    concord_stack: dict[str, Any],
) -> None:
    runtime = concord_stack["runtime"]
    data_dir = concord_stack["data_dir"]
    rpc = plugin_mod.ConcordRpcClient(
        base_url=concord_stack["control_url"],
        secret=concord_stack["rpc_secret"],
    )

    # Bind slot 1 -> HK-01 and slot 2 -> JP-02 (switching slot 2 clears its pre-switch connection).
    rpc.switch_slot(1, "HK-01", probe=False)
    rpc.switch_slot(2, "JP-02", probe=False)
    assert all(c["id"] != "conn-slot2-keep" for c in runtime.connections)
    runtime.connections.extend(
        [
            {
                "id": "conn-slot1-after-switch",
                "chains": ["HK-01", "egress-slot-01"],
                "metadata": {
                    "inboundName": "win-slot-01",
                    "inboundPort": "18001",
                    "specialProxy": "egress-slot-01",
                },
            },
            {
                "id": "conn-slot2-after-switch",
                "chains": ["JP-02", "egress-slot-02"],
                "metadata": {
                    "inboundName": "win-slot-02",
                    "inboundPort": "18002",
                    "specialProxy": "egress-slot-02",
                },
            },
        ]
    )

    prev_sub = (data_dir / "subscription.yaml").read_text(encoding="utf-8")
    prev_recipe = (data_dir / "recipe.yaml").read_text(encoding="utf-8")

    # 1. Preflight failure rejects update and preserves on-disk and running config untouched.
    concord_stack["preflight_state"]["fail_next"] = True
    with pytest.raises(plugin_mod.ConcordRpcError, match="preflight"):
        rpc.apply_subscription(
            render_mod.dump_yaml(
                {"proxies": [{"name": "Broken-Node", "type": "http", "server": "198.51.100.99", "port": 8080}]}
            )
        )
    assert runtime.reload_calls == []
    assert (data_dir / "subscription.yaml").read_text(encoding="utf-8") == prev_sub
    assert (data_dir / "recipe.yaml").read_text(encoding="utf-8") == prev_recipe
    assert runtime.selected["egress-slot-01"] == "HK-01"

    # 2. Valid update that deletes HK-01 and tries to sneak in a type: direct node:
    #    - filters out SneakyDirect
    #    - reloads Concord cleanly via PUT /configs?force=true
    #    - drops slot 1 back to REJECT and closes conn-slot1-after-switch
    #    - keeps slot 2 on JP-02 and keeps conn-slot2-after-switch untouched
    new_sub = render_mod.dump_yaml(
        {
            "proxies": [
                {"name": "SneakyDirect", "type": "direct"},
                {"name": "JP-02", "type": "http", "server": "198.51.100.2", "port": 8080},
                {"name": "SG-04", "type": "http", "server": "198.51.100.4", "port": 8080},
            ]
        }
    )
    applied = rpc.apply_subscription(new_sub)
    assert applied["applied"] is True
    assert applied["nodes"] == ["JP-02", "SG-04"]
    assert applied["rejected_count"] == 1
    assert applied["dropped_to_reject_slots"] == [1]
    assert len(runtime.reload_calls) == 1
    assert runtime.selected["egress-slot-01"] == "REJECT"
    assert runtime.selected["egress-slot-02"] == "JP-02"
    remaining_ids = {c["id"] for c in runtime.connections}
    assert "conn-slot1-after-switch" not in remaining_ids
    assert "conn-slot2-after-switch" in remaining_ids
    assert "conn-default-keep" in remaining_ids


def test_subscription_apply_surfaces_stale_connection_cleanup_error_instead_of_swallowing(
    concord_stack: dict[str, Any],
) -> None:
    runtime = concord_stack["runtime"]
    rpc = plugin_mod.ConcordRpcClient(
        base_url=concord_stack["control_url"],
        secret=concord_stack["rpc_secret"],
    )

    rpc.switch_slot(1, "HK-01", probe=False)
    rpc.switch_slot(2, "JP-02", probe=False)
    runtime.connections.extend(
        [
            {
                "id": "conn-slot1-stuck",
                "chains": ["HK-01", "egress-slot-01"],
                "metadata": {
                    "inboundName": "win-slot-01",
                    "inboundPort": "18001",
                    "specialProxy": "egress-slot-01",
                },
            },
            {
                "id": "conn-slot2-healthy",
                "chains": ["JP-02", "egress-slot-02"],
                "metadata": {
                    "inboundName": "win-slot-02",
                    "inboundPort": "18002",
                    "specialProxy": "egress-slot-02",
                },
            },
        ]
    )
    runtime.fail_close_conn_ids.add("conn-slot1-stuck")

    # Deleting HK-01 drops slot 1 to REJECT; if targeted DELETE /connections/{id} fails,
    # apply_subscription must raise ConcordRpcError with structured cleanup_errors instead of returning ok.
    updated_sub = render_mod.dump_yaml(
        {
            "proxies": [
                {"name": "JP-02", "type": "http", "server": "198.51.100.2", "port": 8080},
                {"name": "SG-04", "type": "http", "server": "198.51.100.4", "port": 8080},
            ]
        }
    )
    with pytest.raises(plugin_mod.ConcordRpcError) as exc_info:
        rpc.apply_subscription(updated_sub)

    err = exc_info.value
    assert err.code == -32002
    assert err.data["applied"] is True
    assert err.data["dropped_to_reject_slots"] == [1]
    assert len(err.data["cleanup_errors"]) == 1
    assert err.data["cleanup_errors"][0]["slot"] == 1
    assert "conn-slot1-stuck" in err.data["cleanup_errors"][0]["error"] or "egress-slot-01" in err.data["cleanup_errors"][0]["error"]
    assert runtime.global_close_called is False
    # Unaffected slot 2 and default connections stay intact.
    remaining_ids = {c["id"] for c in runtime.connections}
    assert "conn-slot2-healthy" in remaining_ids
    assert "conn-default-keep" in remaining_ids
    # Persisted subscription state reflects the reloaded Concord nodes even though cleanup raised.
    status = rpc.subscription_status()
    assert status["nodes"] == ["JP-02", "SG-04"]


def test_hermes_plugin_registration_tool_calls_and_web_egress_proxy(
    concord_stack: dict[str, Any],
) -> None:
    # 1. Hermes plugin register() exposes exact 3 tools under toolset xmuse-proxy-concord.
    registered: dict[str, dict[str, Any]] = {}

    class FakeCtx:
        def register_tool(self, *, name: str, toolset: str, schema: dict[str, Any], handler: Any) -> None:
            registered[name] = {"toolset": toolset, "schema": schema, "handler": handler}

    rpc = plugin_mod.ConcordRpcClient(
        base_url=concord_stack["control_url"],
        secret=concord_stack["rpc_secret"],
    )
    plugin_mod.register(FakeCtx(), controller=plugin_mod.XMuseEgressController(rpc_client=rpc))
    assert set(registered.keys()) == {"egress_list_slots", "egress_select_slot", "egress_probe_ip"}
    assert all(item["toolset"] == "xmuse-proxy-concord" for item in registered.values())

    listed = json.loads(registered["egress_list_slots"]["handler"]({}))
    assert listed["max_egress_slots"] == 10
    assert len(listed["slots"]) == 10

    switched = json.loads(
        registered["egress_select_slot"]["handler"]({"slot": 2, "node": "JP-02", "probe": True})
    )
    assert switched["selected"] == "JP-02"
    assert switched["probe"]["ip"] == "198.51.100.42"

    # Error response must never echo CONCORD_RPC_SECRET.
    bad_rpc = plugin_mod.ConcordRpcClient(
        base_url="http://127.0.0.1:1",
        secret=concord_stack["rpc_secret"],
        timeout_s=1.0,
    )
    bad_ctx = FakeCtx()
    registered.clear()
    plugin_mod.register(bad_ctx, controller=plugin_mod.XMuseEgressController(rpc_client=bad_rpc))
    err_out = registered["egress_list_slots"]["handler"]({})
    assert concord_stack["rpc_secret"] not in err_out

    # 2. Web console server proxies /api/egress/* with Bearer secret injection.
    web_url = concord_stack["web_url"]
    st_h, h_body = _http_json(f"{web_url}/api/egress/health")
    assert st_h == 200 and h_body["status"] == "ok"

    st_s, s_body = _http_json(f"{web_url}/api/egress/status")
    assert st_s == 200
    assert len(s_body["slots"]) == 10
    assert s_body["slots"][1]["selected"] == "JP-02"

    st_sel, sel_body = _http_json(
        f"{web_url}/api/egress/slots/1/select",
        method="POST",
        body={"node": "HK-01", "probe": True},
    )
    assert st_sel == 200
    assert sel_body["selected"] == "HK-01"
    assert sel_body["probe"]["ip"] == "198.51.100.41"

    st_bad_sel, _ = _http_json(
        f"{web_url}/api/egress/slots/1/select",
        method="POST",
        body={"node": "DIRECT"},
    )
    assert st_bad_sel == 400

    st_p0, p0_body = _http_json(f"{web_url}/api/egress/slots/0/probe", method="POST", body={})
    assert st_p0 == 200 and p0_body["ip"] == "203.0.113.10"

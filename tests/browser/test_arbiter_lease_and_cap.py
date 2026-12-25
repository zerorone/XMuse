"""Behavioral tests for XMuse 5-Cell Arbiter: 5-window cap, monotonic epoch fencing,
vault_filled_unsubmitted screenshot block, live-view interactive enforcement, and Web proxy."""

from __future__ import annotations

import base64
import hashlib
import http.client
import importlib.util
import json
import os
import select
import socket
import sys
import threading
import urllib.error
import urllib.request
from contextlib import contextmanager, nullcontext
from http.server import BaseHTTPRequestHandler, HTTPServer
from pathlib import Path
from types import SimpleNamespace
from typing import Any

import pytest

REPO_ROOT = Path(__file__).resolve().parents[2]
ARBITER_DIR = REPO_ROOT / "services" / "xmuse-arbiter"


def _load_module(name: str, path: Path) -> Any:
    if name in sys.modules:
        return sys.modules[name]
    spec = importlib.util.spec_from_file_location(name, path)
    assert spec and spec.loader
    mod = importlib.util.module_from_spec(spec)
    sys.modules[name] = mod
    spec.loader.exec_module(mod)
    return mod


lease_mod = _load_module("xmuse_arbiter_lease", ARBITER_DIR / "lease.py")
arbiter_server_mod = _load_module("xmuse_arbiter_server_t06", ARBITER_DIR / "server.py")

MAX_CONCURRENT_WINDOWS = lease_mod.MAX_CONCURRENT_WINDOWS
ArbiterState = lease_mod.ArbiterState
CapacityExceededError = lease_mod.CapacityExceededError
HumanHasControlError = lease_mod.HumanHasControlError
ScreenshotBlockedError = lease_mod.ScreenshotBlockedError
StaleEpochError = lease_mod.StaleEpochError
create_arbiter_server = arbiter_server_mod.create_arbiter_server


def _load_web_server_mod() -> Any:
    spec = importlib.util.spec_from_file_location("xmuse_web_server_t06", REPO_ROOT / "web" / "server.py")
    assert spec and spec.loader
    mod = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(mod)
    return mod


def _http_json(
    url: str,
    *,
    method: str = "GET",
    body: dict[str, Any] | None = None,
    token: str | None = None,
) -> tuple[int, dict[str, Any]]:
    headers = {"Accept": "application/json", "Content-Type": "application/json"}
    if token:
        headers["Authorization"] = f"Bearer {token}"
    raw = json.dumps(body).encode("utf-8") if body is not None else None
    req = urllib.request.Request(url, data=raw, headers=headers, method=method)
    try:
        with urllib.request.urlopen(req, timeout=5) as resp:
            return resp.status, json.loads(resp.read().decode("utf-8"))
    except urllib.error.HTTPError as exc:
        return exc.code, json.loads(exc.read().decode("utf-8"))


def test_cell_uses_steel_websocket_and_separate_devtools_http(monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.setenv("XMUSE_CHROME_01_CDP_URL", "wss://steel.example.invalid/cdp")
    monkeypatch.setenv("XMUSE_CHROME_01_CDP_PORT", "9333")
    monkeypatch.setenv("XMUSE_CHROME_02_API_PORT", "3001")
    monkeypatch.setenv("XMUSE_CHROME_02_CDP_URL", "")
    state = ArbiterState()
    assert state.open_cell(cell_id="cell-01")["cdp_url"] == "wss://steel.example.invalid/cdp"
    assert state.get_upstream_devtools_http_url("cell-01") == "http://xmuse-chrome-01:9333"
    assert state.open_cell(cell_id="cell-02")["cdp_url"] == "ws://xmuse-chrome-02:3001/"
    assert state.get_upstream_api_url("cell-02") == "http://xmuse-chrome-02:3001"
    assert state.get_upstream_devtools_http_url("cell-02") == "http://xmuse-chrome-02:9223"


def test_partial_cell_endpoints_keep_legacy_http_and_supply_missing_steel_cells() -> None:
    legacy = "http://127.0.0.1:9333"
    state = ArbiterState(cell_endpoints={"cell-01": {"api_url": legacy, "cdp_url": legacy}})
    state.open_cell(cell_id="cell-01")
    assert state.get_upstream_devtools_http_url("cell-01") == legacy
    assert state.open_cell(cell_id="cell-05")["cdp_url"] == "ws://xmuse-chrome-05:3000/"
    assert state.get_upstream_devtools_http_url("cell-05") == "http://xmuse-chrome-05:9223"
    with pytest.raises(lease_mod.CellNotFoundError):
        state.get_upstream_devtools_http_url("cell-04")


def test_five_window_hard_cap_returns_429_and_lists_active_cells(tmp_path: Path) -> None:
    token = "+".join(["xmuse", "arbiter", "0" * 16])
    state = ArbiterState(state_file=tmp_path / "leases.json")
    srv = create_arbiter_server(host="127.0.0.1", port=0, state=state, auth_token=token)
    port = srv.server_address[1]
    t = threading.Thread(target=srv.serve_forever, daemon=True)
    t.start()
    base = f"http://127.0.0.1:{port}"
    try:
        assert MAX_CONCURRENT_WINDOWS == 5
        opened: list[str] = []
        for idx in range(5):
            status, data = _http_json(
                f"{base}/cells",
                method="POST",
                body={"url": f"https://example.com/{idx + 1}"},
                token=token,
            )
            assert status == 201
            assert data["holder"] == "AGENT"
            assert data["interactive"] is False
            assert data["epoch"] == 1
            opened.append(data["cell_id"])
        assert len(opened) == 5

        # 6th concurrent window must be rejected with 429 CAPACITY_EXCEEDED + active_cells list.
        status, err = _http_json(
            f"{base}/cells",
            method="POST",
            body={"url": "https://example.com/6"},
            token=token,
        )
        assert status == 429
        assert err["error"] == "CAPACITY_EXCEEDED"
        assert err["max_concurrent_windows"] == 5
        assert len(err["active_cells"]) == 5

        # Closing one cell frees a slot for the next open.
        status, closed = _http_json(f"{base}/cells/{opened[0]}", method="DELETE", token=token)
        assert status == 200
        assert closed["closed"] is True

        status, reopened = _http_json(
            f"{base}/cells",
            method="POST",
            body={"url": "https://example.com/reopened"},
            token=token,
        )
        assert status == 201
        assert reopened["cell_id"] == opened[0]
    finally:
        srv.shutdown()
        srv.server_close()


def test_monotonic_epoch_preemption_isolates_cells_and_blocks_stale_actions() -> None:
    now = [100.0]
    state = ArbiterState(clock=lambda: now[0], viewer_grace_seconds=30.0)

    c1 = state.open_cell(cell_id="cell-01", url="https://bank.example/login")
    c2 = state.open_cell(cell_id="cell-02", url="https://news.example/")
    assert c1["epoch"] == 1 and c1["interactive"] is False
    assert c2["epoch"] == 1 and c2["interactive"] is False

    # Agent can act on cell-01 with epoch 1.
    state.assert_agent_action("cell-01", epoch=1, action="click")

    # Human takes over cell-01 -> epoch 1 -> 2, interactive=True.
    taken = state.takeover("cell-01", viewer_id="owner-web")
    assert taken["holder"] == "HUMAN"
    assert taken["interactive"] is True
    assert taken["epoch"] == 2

    # Cell-01 blocks BOTH old-epoch and current-epoch Agent CDP actions & screenshots.
    with pytest.raises(HumanHasControlError):
        state.assert_agent_action("cell-01", epoch=1, action="click")
    with pytest.raises(HumanHasControlError):
        state.assert_agent_action("cell-01", epoch=2, action="screenshot", is_screenshot=True)

    # Cell-02 is completely unaffected (zero cross-talk).
    c2_ok = state.assert_agent_action("cell-02", epoch=1, action="click")
    assert c2_ok["holder"] == "AGENT" and c2_ok["epoch"] == 1

    # Human hands back cell-01 -> epoch 2 -> 3, interactive=False.
    handed = state.handback("cell-01")
    assert handed["holder"] == "AGENT"
    assert handed["interactive"] is False
    assert handed["epoch"] == 3

    # Stale epochs (1 and 2) are still rejected; new epoch 3 resumes seamlessly.
    with pytest.raises(StaleEpochError):
        state.assert_agent_action("cell-01", epoch=1, action="click")
    with pytest.raises(StaleEpochError):
        state.assert_agent_action("cell-01", epoch=2, action="click")
    resumed = state.assert_agent_action("cell-01", epoch=3, action="click")
    assert resumed["epoch"] == 3

    # Viewer disconnect grace timer auto-hands back after 30s with monotonic epoch increment.
    # Refresh heartbeat first and advance only 31s (< 45s heartbeat timeout) so auto-handback
    # must come strictly from explicit viewer-disconnect.
    state.takeover("cell-01", viewer_id="owner-web")  # epoch -> 4
    now[0] += 10.0
    state.mark_viewer_heartbeat("cell-01")
    state.mark_viewer_disconnected("cell-01")
    now[0] += 29.0
    with pytest.raises(HumanHasControlError):
        state.assert_agent_action("cell-01", epoch=4, action="click")
    now[0] += 2.0  # 31s since disconnect (< 45s heartbeat timeout)
    auto_resumed = state.get_cell("cell-01")
    assert auto_resumed["holder"] == "AGENT"
    assert auto_resumed["interactive"] is False
    assert auto_resumed["epoch"] == 5


def test_reopen_keeps_epoch_strictly_monotonic_and_heartbeat_timeout_auto_hands_back(tmp_path: Path) -> None:
    now = [100.0]
    state_file = tmp_path / "leases.json"
    state = ArbiterState(state_file=state_file, clock=lambda: now[0], viewer_grace_seconds=30.0)

    c1 = state.open_cell(cell_id="cell-01", url="https://example.com")
    assert c1["epoch"] == 1
    taken = state.takeover("cell-01", viewer_id="owner")
    assert taken["epoch"] == 2
    handed = state.handback("cell-01")
    assert handed["epoch"] == 3
    state.close_cell("cell-01")

    # Reopening the same cell must NEVER reset epoch back to 1 (even across restarts).
    reloaded = ArbiterState(state_file=state_file, clock=lambda: now[0], viewer_grace_seconds=30.0)
    reopened = reloaded.open_cell(cell_id="cell-01", url="https://example.com/2")
    assert reopened["epoch"] == 4
    with pytest.raises(StaleEpochError):
        reloaded.assert_agent_action("cell-01", epoch=1, action="click")

    # Heartbeat expiry without explicit viewer-disconnect also auto-hands back after 45s timeout.
    reloaded.takeover("cell-01", viewer_id="owner")  # epoch -> 5
    now[0] += 35.0
    assert reloaded.get_cell("cell-01")["holder"] == "HUMAN"
    now[0] += 11.0  # 46s elapsed >= 45s heartbeat timeout
    auto = reloaded.get_cell("cell-01")
    assert auto["holder"] == "AGENT"
    assert auto["interactive"] is False
    assert auto["epoch"] == 6


def test_vault_filled_unsubmitted_blocks_raw_screenshots_until_cleared() -> None:
    state = ArbiterState()
    c1 = state.open_cell(cell_id="cell-01", url="https://app.example/login")
    epoch = c1["epoch"]

    # Mark vault_filled_unsubmitted=True.
    locked = state.set_vault_filled_state("cell-01", epoch=epoch, unsubmitted=True)
    assert locked["vault_filled_unsubmitted"] is True

    # Non-screenshot CDP actions (like clicking Submit) remain allowed,
    # while raw screenshots are hard-blocked.
    state.assert_agent_action("cell-01", epoch=epoch, action="click", is_screenshot=False)
    with pytest.raises(ScreenshotBlockedError):
        state.assert_agent_action("cell-01", epoch=epoch, action="screenshot", is_screenshot=True)

    # Fragment-only (#hash) URL change must NOT clear vault_filled_unsubmitted lock.
    same_doc = state.update_page_metadata("cell-01", epoch=epoch, url="https://app.example/login#step2")
    assert same_doc["vault_filled_unsubmitted"] is True
    with pytest.raises(ScreenshotBlockedError):
        state.assert_agent_action("cell-01", epoch=epoch, action="screenshot", is_screenshot=True)

    # Clearing on submit or real document navigation re-enables screenshots.
    state.update_page_metadata("cell-01", epoch=epoch, url="https://app.example/dashboard")
    ok = state.assert_agent_action("cell-01", epoch=epoch, action="screenshot", is_screenshot=True)
    assert ok["vault_filled_unsubmitted"] is False


def test_live_view_proxy_forces_interactive_false_in_watch_only_and_web_proxies_arbiter() -> None:
    captured_paths: list[str] = []

    class FakeSteelHandler(BaseHTTPRequestHandler):
        def log_message(self, format: str, *args: Any) -> None:  # noqa: A002
            return

        def do_GET(self) -> None:  # noqa: N802
            captured_paths.append(self.path)
            body = (
                f"<html><script>const wsUrl = 'ws://localhost:3000/v1/sessions/cast?interactive=true';"
                f"</script><body>steel-live:{self.path}</body></html>"
            ).encode("utf-8")
            self.send_response(200)
            self.send_header("Content-Type", "text/html; charset=utf-8")
            self.send_header("Content-Length", str(len(body)))
            self.end_headers()
            self.wfile.write(body)

    steel = HTTPServer(("127.0.0.1", 0), FakeSteelHandler)
    base = f"http://127.0.0.1:{steel.server_port}"
    state = ArbiterState(cell_endpoints={"cell-01": {"api_url": base, "cdp_url": base}})
    with _serving(steel), _browser_servers(state) as (web_port, _, _):
        # Open cell via Web proxy -> arbiter.
        status, opened = _http_json(
            f"http://127.0.0.1:{web_port}/api/browser/cells",
            method="POST",
            body={"cell_id": "cell-01", "url": "https://example.com"},
        )
        assert status == 201
        assert opened["interactive"] is False

        live = f"127.0.0.1:{web_port}/api/browser/cells/cell-01/live"
        with urllib.request.urlopen(f"http://{live}?interactive=true&epoch=99", timeout=5) as resp:
            assert resp.status == 200
            assert resp.headers["Content-Type"] == "text/html; charset=utf-8"
            assert resp.headers["Cache-Control"] == "no-store"
            assert resp.headers.get("X-XMuse-Interactive") == "false"
            html = resp.read().decode("utf-8")
            assert f"ws://{live}/ws?interactive=false&epoch={opened['epoch']}" in html
            assert "<canvas" in html
            assert "ws://localhost:3000" not in html
        assert captured_paths == []
        with pytest.raises(urllib.error.HTTPError) as error:
            urllib.request.urlopen(f"http://{live}/ws", timeout=3)
        assert error.value.code == 426
        assert error.value.headers["Upgrade"] == "websocket"
        error.value.close()

        # Explicit Steel paths keep the legacy HTML rewrite and lease enforcement.
        with urllib.request.urlopen(f"http://{live}/v1/sessions/debug?interactive=true", timeout=5) as resp:
            assert f"ws://{live}/v1/sessions/cast?interactive=false" in resp.read().decode()
        assert captured_paths == ["/v1/sessions/debug?interactive=false"]

        # After takeover, live proxy switches to interactive=true.
        status, taken = _http_json(
            f"http://127.0.0.1:{web_port}/api/browser/cells/cell-01/takeover",
            method="POST",
            body={"viewer_id": "web-owner"},
        )
        assert status == 200 and taken["interactive"] is True

        req = urllib.request.Request(f"http://{live}?interactive=false", headers={"X-Forwarded-Proto": "https"})
        with urllib.request.urlopen(req, timeout=5) as resp:
            assert resp.status == 200
            assert resp.headers.get("X-XMuse-Interactive") == "true"
            html = resp.read().decode("utf-8")
            assert f"wss://{live}/ws?interactive=true&epoch={taken['epoch']}" in html
        assert len(captured_paths) == 1


@pytest.fixture
def steel_requests(monkeypatch: pytest.MonkeyPatch) -> list[tuple[str, str, str | None]]:
    requests = []
    urlopen = urllib.request.urlopen

    def capture(url: str | urllib.request.Request, *, timeout: float) -> Any:
        req = urllib.request.Request(url) if isinstance(url, str) else url
        if req.get_method() == "POST":
            return urlopen(req, timeout=timeout)  # Real loopback POST to the arbiter.
        requests.append((req.get_method(), req.full_url, req.get_header("Host")))
        if req.full_url == "http://offline:3000/v1/health":
            raise urllib.error.URLError("health unavailable")
        return nullcontext(SimpleNamespace(status=200))

    monkeypatch.setattr(urllib.request, "urlopen", capture)
    return requests


def test_open_cell_uses_configured_devtools_port_and_local_host_header(steel_requests) -> None:
    state = ArbiterState(
        cell_endpoints={
            "cell-01": {
                "api_url": "http://steel:3000",
                "cdp_url": "ws://steel:3000/",
                "devtools_http_url": "http://steel:9333/",
            },
        }
    )
    srv = create_arbiter_server(host="127.0.0.1", port=0, state=state, require_cell_probe=True)
    threading.Thread(target=srv.serve_forever, daemon=True).start()
    try:
        status, cell = _http_json(
            f"http://127.0.0.1:{srv.server_port}/cells",
            method="POST",
            body={"cell_id": "cell-01", "url": "https://example.org/a b"},
        )
        assert status == 201
        assert cell["cdp_url"] == "ws://steel:3000/"
        assert steel_requests == [
            ("GET", "http://steel:3000/v1/health", None),
            ("PUT", "http://steel:9333/json/new?https://example.org/a%20b", "localhost:9333"),
        ]
    finally:
        srv.shutdown()
        srv.server_close()


@pytest.mark.parametrize("scheme", ["ws", "wss"])
def test_failed_health_probe_never_sends_http_to_websocket(steel_requests, scheme: str) -> None:
    with pytest.raises(lease_mod.CellUnavailableError):
        arbiter_server_mod.probe_steel_cell_ready("http://offline:3000", f"{scheme}://steel:3000/")
    assert steel_requests == [("GET", "http://offline:3000/v1/health", None)]


def test_http_probe_fallback_uses_devtools_host_header(steel_requests) -> None:
    arbiter_server_mod.probe_steel_cell_ready("http://offline:3000", "https://steel:9443/")
    assert steel_requests == [
        ("GET", "http://offline:3000/v1/health", None),
        ("GET", "https://steel:9443/json/version", "localhost:9443"),
    ]


@pytest.mark.parametrize(
    ("cdp", "base", "host"),
    [
        ("wss://steel:3000/session", "http://steel:9223", "localhost:9223"),
        ("ws://[::1]:3000/", "http://[::1]:9223", None),
        ("http://127.0.0.1:9229", "http://127.0.0.1:9229", None),
        ("https://localhost:9443/", "https://localhost:9443", None),
        ("http://steel", "http://steel", "localhost:80"),
        ("https://steel", "https://steel", "localhost:443"),
    ],
)
def test_navigation_derives_http_endpoint_and_preserves_literal_hosts(
    steel_requests, cdp: str, base: str, host: str | None
) -> None:
    arbiter_server_mod.navigate_steel_cell_cdp(cdp, "https://example.org/")
    assert steel_requests == [("PUT", f"{base}/json/new?https://example.org/", host)]


def test_navigation_rejects_unsupported_cdp_scheme_before_sending(steel_requests) -> None:
    with pytest.raises(lease_mod.NavigationFailedError):
        arbiter_server_mod.navigate_steel_cell_cdp("invalid://steel:3000/", "https://example.org/")
    assert steel_requests == []


def test_open_cell_fails_closed_503_when_probe_enabled_and_container_unreachable(tmp_path: Path) -> None:
    token = "+".join(["xmuse", "probe", "3" * 16])
    state = ArbiterState(
        state_file=tmp_path / "leases.json",
        cell_endpoints={
            "cell-01": {"api_url": "http://127.0.0.1:1", "cdp_url": "http://127.0.0.1:1"},
        },
    )
    srv = create_arbiter_server(
        host="127.0.0.1",
        port=0,
        state=state,
        auth_token=token,
        require_cell_probe=True,
    )
    port = srv.server_address[1]
    threading.Thread(target=srv.serve_forever, daemon=True).start()
    try:
        status, err = _http_json(
            f"http://127.0.0.1:{port}/cells",
            method="POST",
            body={"cell_id": "cell-01", "url": "https://example.com"},
            token=token,
        )
        assert status == 503
        assert err["error"] == "CELL_UNAVAILABLE"
        # Failed probe must roll back the newly allocated lease slot.
        assert state.list_cells()["active_count"] == 0
    finally:
        srv.shutdown()
        srv.server_close()


def test_delete_cell_blocks_agent_during_human_takeover_but_allows_force(tmp_path: Path) -> None:
    token = "+".join(["xmuse", "force", "4" * 16])
    state = ArbiterState(state_file=tmp_path / "leases.json")
    srv = create_arbiter_server(host="127.0.0.1", port=0, state=state, auth_token=token)
    port = srv.server_address[1]
    threading.Thread(target=srv.serve_forever, daemon=True).start()
    base = f"http://127.0.0.1:{port}"
    try:
        status, opened = _http_json(
            f"{base}/cells",
            method="POST",
            body={"cell_id": "cell-01", "url": "https://example.com"},
            token=token,
        )
        assert status == 201 and opened["cell_id"] == "cell-01"

        status, taken = _http_json(
            f"{base}/cells/cell-01/takeover",
            method="POST",
            body={"viewer_id": "owner-web"},
            token=token,
        )
        assert status == 200 and taken["holder"] == "HUMAN"

        # Agent DELETE without force must be rejected with 409 HumanHasControl.
        status, err = _http_json(f"{base}/cells/cell-01", method="DELETE", token=token)
        assert status == 409
        assert err["error"] == "HumanHasControl"
        assert state.list_cells()["active_count"] == 1

        # Human Web Console DELETE with ?force=1 closes the cell.
        status, closed = _http_json(f"{base}/cells/cell-01?force=1", method="DELETE", token=token)
        assert status == 200
        assert closed["closed"] is True
        assert state.list_cells()["active_count"] == 0
    finally:
        srv.shutdown()
        srv.server_close()


def test_open_cell_rolls_back_and_returns_502_when_cdp_navigation_fails(tmp_path: Path) -> None:
    class FailingNavHandler(BaseHTTPRequestHandler):
        def log_message(self, format: str, *args: Any) -> None:  # noqa: A002
            return

        def do_GET(self) -> None:  # noqa: N802
            body = b'{"status":"ok"}'
            self.send_response(200)
            self.send_header("Content-Type", "application/json")
            self.send_header("Content-Length", str(len(body)))
            self.end_headers()
            self.wfile.write(body)

        def do_PUT(self) -> None:  # noqa: N802
            body = b"navigation failed"
            self.send_response(500)
            self.send_header("Content-Length", str(len(body)))
            self.end_headers()
            self.wfile.write(body)

    steel_srv = HTTPServer(("127.0.0.1", 0), FailingNavHandler)
    steel_port = steel_srv.server_address[1]
    threading.Thread(target=steel_srv.serve_forever, daemon=True).start()

    token = "+".join(["xmuse", "navfail", "5" * 16])
    state = ArbiterState(
        state_file=tmp_path / "leases.json",
        cell_endpoints={
            "cell-01": {
                "api_url": f"http://127.0.0.1:{steel_port}",
                "cdp_url": f"http://127.0.0.1:{steel_port}",
            }
        },
    )
    arbiter_srv = create_arbiter_server(
        host="127.0.0.1",
        port=0,
        state=state,
        auth_token=token,
        require_cell_probe=True,
    )
    arbiter_port = arbiter_srv.server_address[1]
    threading.Thread(target=arbiter_srv.serve_forever, daemon=True).start()
    try:
        status, err = _http_json(
            f"http://127.0.0.1:{arbiter_port}/cells",
            method="POST",
            body={"cell_id": "cell-01", "url": "https://example.com/landing"},
            token=token,
        )
        assert status == 502
        assert err["error"] == "NAVIGATION_FAILED"
        # Newly allocated cell must be rolled back on navigation failure.
        assert state.list_cells()["active_count"] == 0
    finally:
        arbiter_srv.shutdown()
        arbiter_srv.server_close()
        steel_srv.shutdown()
        steel_srv.server_close()


@contextmanager
def _serving(server):
    thread = threading.Thread(target=server.serve_forever, kwargs={"poll_interval": 0.02})
    thread.start()
    try:
        yield server.server_port
    finally:
        server.shutdown()
        server.server_close()
        thread.join(timeout=2)
        assert not thread.is_alive()


@contextmanager
def _browser_servers(state):
    token = os.urandom(16).hex()
    arbiter = create_arbiter_server(host="127.0.0.1", port=0, state=state, auth_token=token)
    with _serving(arbiter) as arbiter_port:
        web = _load_web_server_mod().create_server(
            host="127.0.0.1", port=0, arbiter_url=f"http://127.0.0.1:{arbiter_port}", arbiter_token=token,
        )
        with _serving(web) as web_port:
            yield web_port, arbiter_port, token


def _ws_accept(key):
    guid = "258EAFA5-E914-47DA-95CA-C5AB0DC85B11"
    return base64.b64encode(hashlib.sha1((key + guid).encode("ascii")).digest()).decode("ascii")


def _upgrade_request(port, path, extra_headers=""):
    key = base64.b64encode(os.urandom(16)).decode("ascii")
    request = (
        f"GET {path} HTTP/1.1\r\nHost: 127.0.0.1:{port}\r\n{extra_headers}"
        "Upgrade: websocket\r\nConnection: Upgrade\r\n"
        f"Sec-WebSocket-Key: {key}\r\nSec-WebSocket-Version: 13\r\n\r\n"
    )
    return request.encode("ascii"), _ws_accept(key)


def _upgrade_response(accept):
    return (
        "HTTP/1.1 101 Switching Protocols\r\nUpgrade: websocket\r\nConnection: Upgrade\r\n"
        f"Sec-WebSocket-Accept: {accept}\r\n\r\n"
    ).encode("ascii")


def test_live_ws_rejects_invalid_handshake_before_connecting_to_chrome():
    state = ArbiterState()
    state.open_cell(cell_id="cell-01")
    with _browser_servers(state) as (web_port, _, _):
        request, _ = _upgrade_request(web_port, "/api/browser/cells/cell-01/live/ws")
        with socket.create_connection(("127.0.0.1", web_port), timeout=3) as client:
            client.sendall(request.replace(b"Version: 13", b"Version: 12"))
            with client.makefile("rb") as response:
                assert b" 400 " in response.readline()


@pytest.mark.parametrize("via_web", [False, True])
def test_live_ws_real_loopback_upgrade_handshake_and_bidirectional_relay(via_web) -> None:
    with socket.create_server(("127.0.0.1", 0)) as steel:
        steel.settimeout(3)
        base = f"http://127.0.0.1:{steel.getsockname()[1]}"
        state = ArbiterState(cell_endpoints={"cell-01": {"api_url": base, "cdp_url": base}})
        state.open_cell(cell_id="cell-01")
        with _browser_servers(state) as (web_port, arbiter_port, token):
            port = web_port if via_web else arbiter_port
            prefix = "/api/browser" if via_web else ""
            extra = "X-Forwarded-Proto: https\r\n" if via_web else f"Authorization: Bearer {token}\r\n"
            request, accept = _upgrade_request(port, prefix + "/cells/cell-01/live-ws?interactive=true", extra)
            with socket.create_connection(("127.0.0.1", port), timeout=3) as client:
                # 同一批字节内的掩码帧必须从 HTTP 空行后第一字节开始，不能丢掉预读内容。
                frame = b"\x81\x84\x01\x02\x03\x04qkmc"
                client.sendall(request + frame)
                upstream, _ = steel.accept()
                with upstream, upstream.makefile("rb") as reader:
                    upstream.settimeout(2)
                    assert reader.readline() == b"GET /v1/sessions/cast?interactive=false HTTP/1.1\r\n"
                    headers = http.client.parse_headers(reader)
                    assert "Authorization" not in headers
                    assert _ws_accept(headers["Sec-WebSocket-Key"]) == accept
                    upstream.sendall(_upgrade_response(accept) + b"\x81\x04pong")
                    assert reader.read(len(frame)) == frame
                    if via_web:
                        assert headers.get_all("X-Forwarded-Host") == [f"127.0.0.1:{web_port}"]
                        assert headers.get_all("X-Forwarded-Proto") == ["https"]
                    with client.makefile("rb") as response:
                        assert response.readline() == b"HTTP/1.1 101 Switching Protocols\r\n"
                        assert http.client.parse_headers(response)["Sec-WebSocket-Accept"] == accept
                        assert response.read(6) == b"\x81\x04pong"


def _frame(data, *, masked=False, opcode=1, final=True):
    size = len(data)
    extra = b""
    if size >= 65536:
        extra, size = size.to_bytes(8, "big"), 127
    elif size >= 126:
        extra, size = size.to_bytes(2, "big"), 126
    header = bytes([opcode | (128 if final else 0), size | (128 if masked else 0)]) + extra
    if not masked:
        return header + data
    mask = os.urandom(4)
    return header + mask + bytes(b ^ mask[i % 4] for i, b in enumerate(data))


class _Wire:
    """Independent wire peer for both sides of the real HTTP/WS proxy chain."""

    def __init__(self, sock, reader, *, client):
        self.sock = sock
        self.reader = reader
        self.client = client

    def receive_frame(self, opcode=1):
        flags, size = self.reader.read(2)
        assert flags == 128 | opcode
        assert bool(size & 128) is not self.client
        size &= 127
        if size >= 126:
            size = int.from_bytes(self.reader.read(2 if size == 126 else 8), "big")
        mask = b"" if self.client else self.reader.read(4)
        data = self.reader.read(size)
        assert len(data) == size
        if mask:
            return bytes(b ^ mask[i % 4] for i, b in enumerate(data))
        return data

    def receive(self):
        return json.loads(self.receive_frame())

    def send(self, **message):
        self.sock.sendall(_frame(json.dumps(message).encode(), masked=self.client))

    def command(self, method, **result):
        cmd = self.receive()
        assert cmd["method"] == method
        if method.startswith("Target."):
            assert "sessionId" not in cmd
        else:
            assert cmd["sessionId"] == "attached"
        if method != "Page.stopScreencast":
            self.send(id=cmd["id"], result=result, sessionId=cmd.get("sessionId"))
        return cmd.get("params", {})


@contextmanager
def _cdp_bridge(*, discover=False):
    with socket.create_server(("127.0.0.1", 0)) as listener:
        listener.settimeout(3)
        address = f"127.0.0.1:{listener.getsockname()[1]}"
        endpoint = {"api_url": "http://" + address, "cdp_url": ("http://" if discover else "ws://") + address + "/"}
        state = ArbiterState(cell_endpoints={"cell-01": endpoint})
        state.open_cell(cell_id="cell-01", url="https://app.example/")
        with _browser_servers(state) as (port, _, _):
            with socket.create_connection(("127.0.0.1", port), timeout=3) as client, client.makefile("rb") as viewer:
                request, accept = _upgrade_request(port, "/api/browser/cells/cell-01/live/ws?interactive=true&epoch=99")
                client.sendall(request)
                assert viewer.readline().startswith(b"HTTP/1.1 101 ")
                assert http.client.parse_headers(viewer)["Sec-WebSocket-Accept"] == accept
                path = "/"
                if discover:
                    probe, _ = listener.accept()
                    with probe, probe.makefile("rb") as version:
                        probe.settimeout(3)
                        assert version.readline() == b"GET /json/version HTTP/1.1\r\n"
                        assert http.client.parse_headers(version)["Host"] == address
                        path = "/devtools/browser/test?mode=cdp"
                        body = json.dumps({"webSocketDebuggerUrl": f"ws://{address}{path}"}).encode()
                        probe.sendall(f"HTTP/1.1 200 OK\r\nContent-Length: {len(body)}\r\n\r\n".encode() + body)
                remote, _ = listener.accept()
                with remote, remote.makefile("rb") as chrome:
                    remote.settimeout(3)
                    assert chrome.readline() == f"GET {path} HTTP/1.1\r\n".encode()
                    headers = http.client.parse_headers(chrome)
                    assert headers["Upgrade"].lower() == "websocket"
                    assert headers["Sec-WebSocket-Version"] == "13"
                    assert "Authorization" not in headers
                    remote.sendall(_upgrade_response(_ws_accept(headers["Sec-WebSocket-Key"])))
                    yield state, _Wire(client, viewer, client=True), _Wire(remote, chrome, client=False)


def _attach_page(chrome, pages, expected):
    chrome.command("Target.getTargets", targetInfos=pages)
    if not pages:
        assert chrome.command("Target.createTarget", targetId=expected) == {"url": "about:blank"}
    assert chrome.command("Target.attachToTarget", sessionId="attached") == {"targetId": expected, "flatten": True}
    assert chrome.command("Page.enable") == {}
    assert chrome.command("Page.startScreencast") == {
        "format": "jpeg", "quality": 75, "maxWidth": 1280, "maxHeight": 720, "everyNthFrame": 1,
    }


def _close_viewer(viewer, chrome):
    payload = (1000).to_bytes(2, "big")
    viewer.sock.sendall(_frame(payload, masked=True, opcode=8))
    assert viewer.receive_frame(opcode=8) == payload
    assert chrome.command("Page.stopScreencast") == {}
    assert chrome.receive_frame(opcode=8)
    assert chrome.reader.read(1) == b""


def test_native_screencast_static_first_frame_fragmented_jpeg_ack_and_close():
    with _cdp_bridge() as (_, viewer, chrome):
        pages = [
            {"type": "page", "targetId": "other", "url": "https://other.example/"},
            {"type": "page", "targetId": "selected", "url": "https://app.example/", "title": "Example"},
        ]
        _attach_page(chrome, pages, "selected")
        still = base64.b64encode(b"still" * 200).decode()
        assert chrome.command("Page.captureScreenshot", data=still) == {"format": "jpeg", "quality": 75}
        first = viewer.receive()
        assert first["type"] == "frame" and first["data"] == still
        assert first["interactive"] is False and first["epoch"] == 1
        assert first["url"] == "https://app.example/" and first["title"] == "Example"

        # A large continuation and an interleaved control frame exercise both extended lengths.
        jpeg = base64.b64encode(b"frame" * 24000).decode()
        event = json.dumps({
            "sessionId": "attached", "method": "Page.screencastFrame",
            "params": {"sessionId": 71, "data": jpeg, "metadata": {"deviceWidth": 1440, "deviceHeight": 900}},
        }).encode()
        chrome.sock.sendall(_frame(event[:512], final=False) + _frame(b"hi", opcode=9) + _frame(event[512:], opcode=0))
        assert chrome.receive_frame(opcode=10) == b"hi"
        assert chrome.command("Page.screencastFrameAck") == {"sessionId": 71}
        assert viewer.receive() == {
            "type": "frame", "data": jpeg, "width": 1440, "height": 900,
            "interactive": False, "epoch": 1, "url": "https://app.example/", "title": "Example",
        }
        chrome.send(method="Page.frameNavigated", sessionId="attached", params={"frame": {"parentId": "p", "url": "child"}})
        chrome.send(method="Page.frameNavigated", sessionId="attached", params={"frame": {"url": "https://app.example/next"}})
        meta = viewer.receive()
        assert meta["type"] == "meta" and meta["url"] == "https://app.example/next"
        _close_viewer(viewer, chrome)


def test_screencast_inputs_follow_live_lease_and_fence_navigation_history(monkeypatch):
    with _cdp_bridge(discover=True) as (state, viewer, chrome):
        pages = [
            {"type": "worker", "targetId": "worker", "url": "https://app.example/"},
            {"type": "page", "targetId": "tools", "url": "devtools://devtools"},
            {"type": "page", "targetId": "extension", "url": "chrome-extension://example"},
            {"type": "page", "targetId": "blank", "url": "about:blank"},
            {"type": "page", "targetId": "visible", "url": "https://visible.example/"},
        ]
        _attach_page(chrome, pages, "visible")
        chrome.command("Page.captureScreenshot", data="AA==")
        assert viewer.receive()["url"] == "https://visible.example/"
        mouse = {"event": "mousePressed", "x": 30, "y": 14, "button": "left", "clickCount": 1, "modifiers": 2}
        key = {"event": "rawKeyDown", "key": "x", "code": "KeyX", "windowsVirtualKeyCode": 88, "modifiers": 0}
        url = "https://example.org/next"
        for kind, fields in [("mouse", mouse), ("key", key), ("navigate", {"url": url})]:
            viewer.send(type=kind, interactive=True, **fields)
            assert viewer.receive() == {"type": "rejected", "reason": "watch_only", "interactive": False, "epoch": 1}
        viewer.send(type="ping")
        assert viewer.receive() == {"type": "pong", "interactive": False, "epoch": 1}
        assert not select.select([chrome.sock], [], [], 0)[0]

        calls = []
        heartbeat = state.mark_viewer_heartbeat

        def record_heartbeat(cell_id):
            calls.append(cell_id)
            return heartbeat(cell_id)

        monkeypatch.setattr(state, "mark_viewer_heartbeat", record_heartbeat)
        assert state.takeover("cell-01")["epoch"] == 2
        viewer.send(type="mouse", **mouse)
        assert chrome.command("Input.dispatchMouseEvent") == {
            "type": "mousePressed", "x": 30, "y": 14, "button": "left", "clickCount": 1, "modifiers": 2,
        }
        wheel = {"x": 44, "y": 8, "deltaX": -2.5, "deltaY": 100, "modifiers": 1}
        viewer.send(type="wheel", **wheel)
        assert chrome.command("Input.dispatchMouseEvent") == {"type": "mouseWheel", **wheel}
        viewer.send(type="key", **key)
        assert chrome.command("Input.dispatchKeyEvent") == {
            "type": "rawKeyDown", "key": "x", "code": "KeyX", "windowsVirtualKeyCode": 88, "modifiers": 0,
        }
        text = "输入法" * 30
        data = json.dumps({"type": "text", "text": text}).encode()
        viewer.sock.sendall(
            _frame(data[:10], masked=True, final=False)
            + _frame(b"ok", masked=True, opcode=9)
            + _frame(data[10:], masked=True, opcode=0)
        )
        assert viewer.receive_frame(opcode=10) == b"ok"
        assert chrome.command("Input.insertText") == {"text": text}
        viewer.send(type="navigate", url="about:blank")
        assert viewer.receive()["reason"] == "invalid_url"
        viewer.send(type="navigate", url=url)
        assert chrome.command("Page.navigate") == {"url": url}
        viewer.send(type="reload")
        assert chrome.command("Page.reload") == {}
        assert calls == ["cell-01"]
        viewer.send(type="reload", epoch=1)
        assert viewer.receive() == {"type": "rejected", "reason": "stale_epoch", "epoch": 2, "interactive": True}
        history = {"currentIndex": 1, "entries": [{"id": 17}, {"id": 23}, {"id": 29}]}
        for kind, expected in [("back", 17), ("forward", 29)]:
            viewer.send(type=kind)
            assert chrome.command("Page.getNavigationHistory", **history) == {}
            assert chrome.command("Page.navigateToHistoryEntry") == {"entryId": expected}

        viewer.send(type="back")
        pending = chrome.receive()
        assert pending["method"] == "Page.getNavigationHistory"
        state.handback("cell-01")
        chrome.send(id=pending["id"], sessionId="attached", result=history)
        assert viewer.receive() == {"type": "rejected", "reason": "watch_only", "interactive": False, "epoch": 3}
        viewer.send(type="text", text="stale")
        assert viewer.receive()["reason"] == "watch_only"
        _close_viewer(viewer, chrome)


def test_screencast_masks_inflight_screenshot_and_acks_frames_during_blind_fill():
    with _cdp_bridge() as (state, viewer, chrome):
        _attach_page(chrome, [], "created")
        pending = chrome.receive()
        assert pending["method"] == "Page.captureScreenshot"
        state.set_vault_filled_state("cell-01", epoch=1, unsubmitted=True)
        masked = {"type": "masked", "reason": "vault_filled_unsubmitted", "epoch": 1, "interactive": False}
        chrome.send(id=pending["id"], sessionId="attached", result={"data": "blocked"})
        assert viewer.receive() == masked
        chrome.send(method="Page.screencastFrame", sessionId="attached", params={"sessionId": 15, "data": "blocked"})
        assert chrome.command("Page.screencastFrameAck") == {"sessionId": 15}
        assert viewer.receive() == masked
        state.set_vault_filled_state("cell-01", epoch=1, unsubmitted=False)
        assert chrome.command("Page.captureScreenshot", data="cleared") == {"format": "jpeg", "quality": 75}
        assert viewer.receive()["data"] == "cleared"
        _close_viewer(viewer, chrome)


def test_screencast_open_while_masked_skips_capture_and_rejects_unmasked_client_frames():
    with _cdp_bridge() as (state, viewer, chrome):
        state.set_vault_filled_state("cell-01", epoch=1, unsubmitted=True)
        _attach_page(chrome, [{"type": "page", "targetId": "empty", "url": "about:blank"}], "empty")
        assert viewer.receive() == {
            "type": "masked", "reason": "vault_filled_unsubmitted", "interactive": False, "epoch": 1,
        }
        viewer.sock.sendall(_frame(b'{}', masked=False))
        assert viewer.receive_frame(opcode=8) == (1002).to_bytes(2, "big")
        assert chrome.command("Page.stopScreencast") == {}


def test_screencast_idle_page_receives_lease_changes_and_discards_late_snapshot():
    with _cdp_bridge() as (state, viewer, chrome):
        _attach_page(chrome, [{"type": "page", "targetId": "page", "url": "https://app.example/"}], "page")
        capture = chrome.receive()
        assert capture["method"] == "Page.captureScreenshot"
        chrome.send(method="Page.screencastFrame", sessionId="attached", params={"sessionId": 2, "data": "fresh"})
        assert chrome.command("Page.screencastFrameAck") == {"sessionId": 2}
        chrome.send(id=capture["id"], sessionId="attached", result={"data": "stale"})
        assert viewer.receive()["data"] == "fresh"
        state.takeover("cell-01")
        meta = viewer.receive()
        assert meta["type"] == "meta" and meta["interactive"] is True and meta["epoch"] == 2
        state.handback("cell-01")
        meta = viewer.receive()
        assert meta["type"] == "meta" and meta["interactive"] is False and meta["epoch"] == 3
        _close_viewer(viewer, chrome)


def test_open_cell_nav_failure_rollback_preserves_concurrent_human_takeover(tmp_path: Path) -> None:
    token = "+".join(["xmuse", "rollback", "9" * 16])
    state_holder: list[ArbiterState] = []

    class TakeoverThenFailNavHandler(BaseHTTPRequestHandler):
        def log_message(self, format: str, *args: Any) -> None:  # noqa: A002
            return

        def do_GET(self) -> None:  # noqa: N802
            body = b'{"status":"ok"}'
            self.send_response(200)
            self.send_header("Content-Type", "application/json")
            self.send_header("Content-Length", str(len(body)))
            self.end_headers()
            self.wfile.write(body)

        def do_PUT(self) -> None:  # noqa: N802
            # Simulate human taking over cell-01 concurrently while initial CDP navigation is in flight.
            state_holder[0].takeover("cell-01", viewer_id="owner-web")
            body = b"navigation failed"
            self.send_response(500)
            self.send_header("Content-Length", str(len(body)))
            self.end_headers()
            self.wfile.write(body)

    steel_srv = HTTPServer(("127.0.0.1", 0), TakeoverThenFailNavHandler)
    steel_port = steel_srv.server_address[1]
    threading.Thread(target=steel_srv.serve_forever, daemon=True).start()

    state = ArbiterState(
        state_file=tmp_path / "leases.json",
        cell_endpoints={
            "cell-01": {
                "api_url": f"http://127.0.0.1:{steel_port}",
                "cdp_url": f"http://127.0.0.1:{steel_port}",
            }
        },
    )
    state_holder.append(state)
    arbiter_srv = create_arbiter_server(
        host="127.0.0.1",
        port=0,
        state=state,
        auth_token=token,
        require_cell_probe=True,
    )
    arbiter_port = arbiter_srv.server_address[1]
    threading.Thread(target=arbiter_srv.serve_forever, daemon=True).start()
    try:
        status, err = _http_json(
            f"http://127.0.0.1:{arbiter_port}/cells",
            method="POST",
            body={"cell_id": "cell-01", "url": "https://example.com/landing"},
            token=token,
        )
        assert status == 502
        assert err["error"] == "NAVIGATION_FAILED"
        # Rollback must NOT close the lease that was taken over by HUMAN (epoch incremented 1 -> 2).
        live = state.get_cell("cell-01")
        assert live["holder"] == "HUMAN"
        assert live["epoch"] == 2
        assert state.list_cells()["active_count"] == 1
    finally:
        arbiter_srv.shutdown()
        arbiter_srv.server_close()
        steel_srv.shutdown()
        steel_srv.server_close()

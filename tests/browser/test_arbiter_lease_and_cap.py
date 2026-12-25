"""Behavioral tests for XMuse 5-Cell Arbiter: 5-window cap, monotonic epoch fencing,
vault_filled_unsubmitted screenshot block, live-view interactive enforcement, and Web proxy."""

from __future__ import annotations

import base64
import hashlib
import importlib.util
import json
import socket
import sys
import threading
import urllib.error
import urllib.request
from contextlib import nullcontext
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

    steel_srv = HTTPServer(("127.0.0.1", 0), FakeSteelHandler)
    steel_port = steel_srv.server_address[1]
    threading.Thread(target=steel_srv.serve_forever, daemon=True).start()

    arbiter_token = "+".join(["xmuse", "arb", "1" * 16])
    state = ArbiterState(
        cell_endpoints={
            "cell-01": {
                "api_url": f"http://127.0.0.1:{steel_port}",
                "cdp_url": f"http://127.0.0.1:{steel_port}",
            }
        }
    )
    arbiter_srv = create_arbiter_server(host="127.0.0.1", port=0, state=state, auth_token=arbiter_token)
    arbiter_port = arbiter_srv.server_address[1]
    threading.Thread(target=arbiter_srv.serve_forever, daemon=True).start()

    web_mod = _load_web_server_mod()
    web_srv = web_mod.create_server(
        host="127.0.0.1",
        port=0,
        arbiter_url=f"http://127.0.0.1:{arbiter_port}",
        arbiter_token=arbiter_token,
    )
    web_port = web_srv.server_address[1]
    threading.Thread(target=web_srv.serve_forever, daemon=True).start()

    try:
        # Open cell via Web proxy -> arbiter.
        status, opened = _http_json(
            f"http://127.0.0.1:{web_port}/api/browser/cells",
            method="POST",
            body={"cell_id": "cell-01", "url": "https://example.com"},
        )
        assert status == 201
        assert opened["interactive"] is False

        # Even if client tampers with ?interactive=true, arbiter forces interactive=false in Watch-Only,
        # AND rewrites Steel's absolute ws://localhost:3000/v1/sessions/cast to the public Web host!
        with urllib.request.urlopen(
            f"http://127.0.0.1:{web_port}/api/browser/cells/cell-01/live?interactive=true",
            timeout=5,
        ) as resp:
            assert resp.status == 200
            assert resp.headers.get("X-XMuse-Interactive") == "false"
            html = resp.read().decode("utf-8")
            assert "interactive=false" in html
            assert "ws://localhost:3000" not in html
            assert f"ws://127.0.0.1:{web_port}/api/browser/cells/cell-01/live/v1/sessions/cast?interactive=false" in html
        assert captured_paths[-1].endswith("interactive=false")

        # After takeover, live proxy switches to interactive=true.
        status, taken = _http_json(
            f"http://127.0.0.1:{web_port}/api/browser/cells/cell-01/takeover",
            method="POST",
            body={"viewer_id": "web-owner"},
        )
        assert status == 200 and taken["interactive"] is True

        with urllib.request.urlopen(
            f"http://127.0.0.1:{web_port}/api/browser/cells/cell-01/live?interactive=false",
            timeout=5,
        ) as resp:
            assert resp.status == 200
            assert resp.headers.get("X-XMuse-Interactive") == "true"
            html = resp.read().decode("utf-8")
            assert "interactive=true" in html
        assert captured_paths[-1].endswith("interactive=true")
    finally:
        web_srv.shutdown()
        web_srv.server_close()
        arbiter_srv.shutdown()
        arbiter_srv.server_close()
        steel_srv.shutdown()
        steel_srv.server_close()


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


def test_live_ws_real_loopback_upgrade_handshake_and_bidirectional_relay(tmp_path: Path) -> None:
    ws_guid = "258EAFA5-E914-47DA-95CA-C5AB0DC85B11"
    received_req_line: list[str] = []
    upstream_ready = threading.Event()

    upstream_sock = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
    upstream_sock.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
    upstream_sock.bind(("127.0.0.1", 0))
    upstream_port = upstream_sock.getsockname()[1]
    upstream_sock.listen(1)

    def _run_fake_ws_upstream() -> None:
        upstream_ready.set()
        conn, _ = upstream_sock.accept()
        with conn:
            req_buf = b""
            while b"\r\n\r\n" not in req_buf:
                chunk = conn.recv(4096)
                if not chunk:
                    return
                req_buf += chunk
            header_text = req_buf.decode("iso-8859-1")
            lines = header_text.split("\r\n")
            received_req_line.append(lines[0])
            ws_key = ""
            for line in lines[1:]:
                if line.lower().startswith("sec-websocket-key:"):
                    ws_key = line.split(":", 1)[1].strip()
            accept = base64.b64encode(hashlib.sha1((ws_key + ws_guid).encode("ascii")).digest()).decode("ascii")
            resp = (
                "HTTP/1.1 101 Switching Protocols\r\n"
                "Upgrade: websocket\r\n"
                "Connection: Upgrade\r\n"
                f"Sec-WebSocket-Accept: {accept}\r\n\r\n"
            ).encode("ascii")
            conn.sendall(resp)
            # Echo one client frame back with a server-side prefix to prove bidirectional relay.
            frame = conn.recv(4096)
            if frame:
                conn.sendall(b"echo:" + frame)

    t_up = threading.Thread(target=_run_fake_ws_upstream, daemon=True)
    t_up.start()
    upstream_ready.wait(timeout=2.0)

    token = "+".join(["xmuse", "wstun", "6" * 16])
    state = ArbiterState(
        state_file=tmp_path / "leases.json",
        cell_endpoints={
            "cell-01": {
                "api_url": f"http://127.0.0.1:{upstream_port}",
                "cdp_url": f"http://127.0.0.1:{upstream_port}",
            }
        },
    )
    arbiter_srv = create_arbiter_server(host="127.0.0.1", port=0, state=state, auth_token=token)
    arbiter_port = arbiter_srv.server_address[1]
    threading.Thread(target=arbiter_srv.serve_forever, daemon=True).start()
    try:
        status, _ = _http_json(
            f"http://127.0.0.1:{arbiter_port}/cells",
            method="POST",
            body={"cell_id": "cell-01", "url": "https://example.com"},
            token=token,
        )
        assert status == 201

        ws_key = base64.b64encode(b"0123456789abcdef").decode("ascii")
        expected_accept = base64.b64encode(hashlib.sha1((ws_key + ws_guid).encode("ascii")).digest()).decode("ascii")
        with socket.create_connection(("127.0.0.1", arbiter_port), timeout=5) as client:
            handshake = (
                "GET /cells/cell-01/live-ws?interactive=true HTTP/1.1\r\n"
                f"Host: 127.0.0.1:{arbiter_port}\r\n"
                f"Authorization: Bearer {token}\r\n"
                "Upgrade: websocket\r\n"
                "Connection: Upgrade\r\n"
                f"Sec-WebSocket-Key: {ws_key}\r\n"
                "Sec-WebSocket-Version: 13\r\n\r\n"
            ).encode("ascii")
            client.sendall(handshake)
            resp_buf = b""
            while b"\r\n\r\n" not in resp_buf:
                chunk = client.recv(4096)
                assert chunk
                resp_buf += chunk
            head = resp_buf.decode("iso-8859-1")
            assert "101 Switching Protocols" in head
            assert f"Sec-WebSocket-Accept: {expected_accept}" in head

            # Bidirectional frame relay through the live-ws tunnel.
            payload = b"\x81\x04ping"
            client.sendall(payload)
            echoed = client.recv(4096)
            assert echoed == b"echo:" + payload

        assert received_req_line == ["GET /v1/sessions/cast?interactive=false HTTP/1.1"]
    finally:
        t_up.join(timeout=2.0)
        upstream_sock.close()
        arbiter_srv.shutdown()
        arbiter_srv.server_close()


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

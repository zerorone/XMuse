"""Behavioral tests for XMuse 5-Cell Arbiter: 5-window cap, monotonic epoch fencing,
vault_filled_unsubmitted screenshot block, live-view interactive enforcement, and Web proxy."""

from __future__ import annotations

import importlib.util
import json
import sys
import threading
import urllib.error
import urllib.request
from http.server import BaseHTTPRequestHandler, HTTPServer
from pathlib import Path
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
    state.takeover("cell-01", viewer_id="owner-web")  # epoch -> 4
    state.mark_viewer_disconnected("cell-01")
    now[0] += 29.0
    with pytest.raises(HumanHasControlError):
        state.assert_agent_action("cell-01", epoch=4, action="click")
    now[0] += 2.0  # 31s elapsed >= 30s grace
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

    # Heartbeat expiry without explicit viewer-disconnect also auto-hands back after 30s.
    reloaded.takeover("cell-01", viewer_id="owner")  # epoch -> 5
    now[0] += 31.0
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

    # Clearing on submit or navigation re-enables screenshots.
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

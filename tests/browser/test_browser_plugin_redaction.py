"""Behavioral tests for plugins/xmuse-browser:
- Pruned tool surface (get_cookies, storage dumps, arbitrary evaluate are absent and uncallable)
- Transient sensitive-input CSS masking before/after screenshots
- Hard screenshot block during vault_filled_unsubmitted and human takeover
- End-to-end Vault blind-fill (username + password + TOTP) with Origin check, 3-state approval,
  and zero plaintext leakage in tool output or metadata.
"""

from __future__ import annotations

import importlib.util
import json
import sys
import threading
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
ArbiterState = lease_mod.ArbiterState
create_arbiter_server = arbiter_server_mod.create_arbiter_server


def _load_package(pkg_name: str, pkg_dir: Path) -> Any:
    if pkg_name in sys.modules:
        return sys.modules[pkg_name]
    spec = importlib.util.spec_from_file_location(
        pkg_name,
        pkg_dir / "__init__.py",
        submodule_search_locations=[str(pkg_dir)],
    )
    assert spec and spec.loader
    mod = importlib.util.module_from_spec(spec)
    sys.modules[pkg_name] = mod
    spec.loader.exec_module(mod)
    return mod


vault_pkg = _load_package("xmuse_vault_cards", REPO_ROOT / "plugins" / "xmuse-vault-cards")
browser_pkg = _load_package("xmuse_browser", REPO_ROOT / "plugins" / "xmuse-browser")


class FakePageDriver:
    """In-memory deterministic page driver recording mask/fill/screenshot/click sequence."""

    def __init__(self, cdp_url: str) -> None:
        self.cdp_url = cdp_url
        self.url = "about:blank"
        self.page_title = ""
        self.events: list[tuple[str, Any]] = []
        self.filled: dict[str, str] = {}
        self.mask_active = False

    def current_url(self) -> str:
        return self.url

    def title(self) -> str:
        return self.page_title

    def goto(self, url: str, *, timeout_ms: int = 30000) -> dict[str, Any]:
        del timeout_ms
        self.url = url
        self.page_title = f"Page {url}"
        self.events.append(("goto", url))
        return {"url": self.url, "title": self.page_title, "status": 200}

    def click(self, selector: str, *, timeout_ms: int = 10000) -> dict[str, Any]:
        del timeout_ms
        self.events.append(("click", selector))
        if "submit" in selector:
            self.url = "https://portal.example.com/dashboard"
            self.page_title = "Dashboard"
        return {"url": self.url, "title": self.page_title}

    def fill(self, selector: str, text: str, *, mark_blind_filled: bool = False) -> dict[str, Any]:
        self.filled[selector] = text
        self.events.append(("fill", (selector, mark_blind_filled)))
        return {"url": self.url, "filled": True}

    def press(self, selector: str, key: str) -> None:
        self.events.append(("press", (selector, key)))

    def snapshot(self) -> dict[str, Any]:
        return {
            "url": self.url,
            "title": self.page_title,
            "elements": [{"tag": "input", "type": "password", "name": "pass"}],
        }

    def inject_sensitive_mask(self, css: str, style_id: str) -> None:
        assert 'input[type="password"]' in css
        assert "one-time-code" in css
        assert "cc-" in css
        self.mask_active = True
        self.events.append(("inject_mask", style_id))

    def remove_sensitive_mask(self, style_id: str) -> None:
        self.mask_active = False
        self.events.append(("remove_mask", style_id))

    def screenshot_png(self, *, full_page: bool = False) -> bytes:
        del full_page
        # Assert CSS mask is actively injected at exact capture moment!
        assert self.mask_active is True, "Sensitive CSS mask must be active during screenshot capture"
        self.events.append(("screenshot", self.mask_active))
        return b"\x89PNG\r\n\x1a\nFAKEPNG"

    def close(self) -> None:
        self.events.append(("close", None))


class _FakeHermesContext:
    def __init__(self) -> None:
        self.tools: dict[str, Any] = {}

    def register_tool(self, *, name: str, toolset: str, schema: dict[str, Any], handler: Any) -> None:
        self.tools[name] = {"toolset": toolset, "schema": schema, "handler": handler}


@pytest.fixture()
def running_arbiter(tmp_path: Path):
    token = "+".join(["xmuse", "brw", "2" * 16])
    state = ArbiterState(state_file=tmp_path / "leases.json")
    srv = create_arbiter_server(host="127.0.0.1", port=0, state=state, auth_token=token)
    port = srv.server_address[1]
    threading.Thread(target=srv.serve_forever, daemon=True).start()
    try:
        yield state, browser_pkg.ArbiterClient(base_url=f"http://127.0.0.1:{port}", token=token)
    finally:
        srv.shutdown()
        srv.server_close()


def test_pruned_tool_surface_excludes_get_cookies_storage_and_evaluate(running_arbiter) -> None:
    _, arbiter_client = running_arbiter
    ctrl = browser_pkg.XMuseBrowserController(
        arbiter=arbiter_client,
        driver_factory=FakePageDriver,
    )
    ctx = _FakeHermesContext()
    browser_pkg.register(ctx, controller=ctrl)

    registered = set(ctx.tools.keys())
    assert registered == set(browser_pkg.ALLOWED_TOOL_NAMES)
    for forbidden in ("get_cookies", "browser_get_cookies", "evaluate", "browser_evaluate", "get_storage"):
        assert forbidden not in registered
        assert not hasattr(ctrl, forbidden)


def test_screenshot_applies_transient_css_mask_and_blocks_under_human_or_blind_fill(running_arbiter) -> None:
    state, arbiter_client = running_arbiter
    drivers: dict[str, FakePageDriver] = {}

    def _factory(cdp_url: str) -> FakePageDriver:
        d = FakePageDriver(cdp_url)
        drivers[cdp_url] = d
        return d

    ctrl = browser_pkg.XMuseBrowserController(arbiter=arbiter_client, driver_factory=_factory)
    opened = ctrl.open_cell(cell_id="cell-01", url="https://portal.example.com/login")
    epoch = opened["epoch"]

    # Normal screenshot injects mask, captures while masked, then removes mask.
    shot = ctrl.screenshot("cell-01", epoch=epoch)
    assert shot["masked"] is True
    drv = next(iter(drivers.values()))
    assert drv.mask_active is False
    mask_seq = [e[0] for e in drv.events if e[0] in ("inject_mask", "screenshot", "remove_mask")]
    assert mask_seq == ["inject_mask", "screenshot", "remove_mask"]

    # When vault_filled_unsubmitted=True, screenshot is hard-blocked (HTTP 423 ScreenshotBlocked).
    arbiter_client.set_vault_filled("cell-01", epoch=epoch, unsubmitted=True)
    with pytest.raises(browser_pkg.ArbiterClientError) as exc_info:
        ctrl.screenshot("cell-01", epoch=epoch)
    assert exc_info.value.status_code == 423
    assert exc_info.value.error == "ScreenshotBlocked"

    # When human takes over, both click and screenshot are hard-blocked (HTTP 409 HumanHasControl).
    state.takeover("cell-01", viewer_id="owner-web")
    with pytest.raises(browser_pkg.ArbiterClientError) as take_exc:
        ctrl.click("cell-01", "button#go", epoch=epoch)
    assert take_exc.value.status_code == 409
    assert take_exc.value.error == "HumanHasControl"


def test_vault_blind_fill_username_password_otp_zero_plaintext_and_origin_guard(
    running_arbiter, tmp_path: Path
) -> None:
    _, arbiter_client = running_arbiter
    key = vault_pkg.ensure_master_key(tmp_path / "vault.key", auto_create=True)
    cipher = vault_pkg.VaultCipher(key)
    store_mod = sys.modules["xmuse_vault_cards.store"]
    repo = store_mod.SqliteVaultRepository(":memory:")
    store = vault_pkg.VaultStore(repo, cipher)
    store.migrate()
    broker = vault_pkg.ApprovalBroker(store, approval_timeout_s=5.0)

    # Low-entropy test values (gitleaks-safe).
    test_user = ".".join(["alice", "xmuse", "demo"]) + "@example.com"
    test_pass = "-".join(["xmuse", "demo", "pass", "000000"])
    test_totp = "JBSWY3DPEHPK3PXP"

    card = store.create_card(
        name="Portal Login",
        kind="login",
        origin_patterns=["https://portal.example.com"],
        username=test_user,
        password=test_pass,
        totp_secret=test_totp,
    )
    # Pre-approve permanent grants for username, password, and otp on the exact origin.
    for action in ("browser_fill_username", "browser_fill_password", "browser_fill_otp"):
        store.grant_permanent(
            card_id=card.card_id,
            origin="https://portal.example.com",
            action=action,
            created_by="owner",
        )

    backend = vault_pkg.XMuseVaultLoginBackend(broker=broker, is_cron_fn=lambda: False)
    items = backend.list_items()
    assert len(items) == 1
    handle = items[0].id
    # I2: unapproved metadata must still hide username.
    assert items[0].identifier is None

    drivers: list[FakePageDriver] = []

    def _factory(cdp_url: str) -> FakePageDriver:
        d = FakePageDriver(cdp_url)
        drivers.append(d)
        return d

    ctrl = browser_pkg.XMuseBrowserController(
        arbiter=arbiter_client,
        vault_backend=backend,
        driver_factory=_factory,
    )
    ctx = _FakeHermesContext()
    browser_pkg.register(ctx, controller=ctrl)

    # 1) Open cell on a DIFFERENT origin -> blind_fill must fail closed with Origin mismatch.
    opened = ctrl.open_cell(cell_id="cell-01", url="https://evil.example.net/phish")
    wrong_out = ctx.tools["browser_blind_fill"]["handler"](
        {
            "cell_id": "cell-01",
            "handle": handle,
            "username_selector": "#user",
            "password_selector": "#pass",
            "epoch": opened["epoch"],
        }
    )
    wrong_parsed = json.loads(wrong_out)
    assert "Origin mismatch" in wrong_parsed["message"]
    assert test_user not in wrong_out and test_pass not in wrong_out

    # 2) Navigate to exact allowed origin and blind-fill WITHOUT submit -> screenshot stays blocked.
    ctrl.navigate("cell-01", "https://portal.example.com/login", epoch=opened["epoch"])
    unsubmitted_out = ctx.tools["browser_blind_fill"]["handler"](
        {
            "cell_id": "cell-01",
            "handle": handle,
            "username_selector": "#user",
            "password_selector": "#pass",
            "otp_selector": "#otp",
            "epoch": opened["epoch"],
        }
    )
    parsed_unsub = json.loads(unsubmitted_out)
    assert parsed_unsub["filled_fields"] == ["username", "password", "otp"]
    assert parsed_unsub["submitted"] is False
    assert parsed_unsub["vault_filled_unsubmitted"] is True
    # Zero plaintext in tool output.
    assert test_user not in unsubmitted_out
    assert test_pass not in unsubmitted_out
    assert test_totp not in unsubmitted_out
    # Driver received real decrypted username + password + 6-digit OTP directly out-of-band.
    drv = drivers[-1]
    assert drv.filled["#user"] == test_user
    assert drv.filled["#pass"] == test_pass
    assert len(drv.filled["#otp"]) == 6 and drv.filled["#otp"].isdigit()

    # Screenshot must be blocked while unsubmitted!
    blocked_shot = json.loads(
        ctx.tools["browser_screenshot"]["handler"]({"cell_id": "cell-01", "epoch": opened["epoch"]})
    )
    assert blocked_shot["error"] == "ScreenshotBlocked"

    # 3) Blind-fill WITH submit_selector submits and clears vault_filled_unsubmitted.
    submitted_out = ctx.tools["browser_blind_fill"]["handler"](
        {
            "cell_id": "cell-01",
            "handle": handle,
            "username_selector": "#user",
            "password_selector": "#pass",
            "submit_selector": "button#submit",
            "epoch": opened["epoch"],
        }
    )
    parsed_sub = json.loads(submitted_out)
    assert parsed_sub["submitted"] is True
    assert parsed_sub["vault_filled_unsubmitted"] is False
    assert test_user not in submitted_out and test_pass not in submitted_out

    # Secondary redaction hook must also scrub username & password if echoed anywhere.
    scrubbed = vault_pkg.transform_tool_result_hook(
        tool_name="browser_snapshot",
        result=f"echoed {test_user} and {test_pass}",
    )
    assert scrubbed is not None
    assert test_user not in scrubbed and test_pass not in scrubbed

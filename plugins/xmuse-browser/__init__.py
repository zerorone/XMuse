"""XMuse 5-Cell Steel Browser Hermes plugin (Patchright + Arbiter epoch fencing + Vault blind-fill).

Core guarantees:
- Pruned tool surface: exposes ONLY safe navigation/interaction/snapshot/masked-screenshot/blind-fill
  tools. `get_cookies`, storage dumps, and arbitrary `evaluate` are completely absent (I2/I3).
- Every CDP action and screenshot is fenced by `xmuse-arbiter` with `(cell_id, epoch)`.
- `browser_screenshot` is hard-blocked while `holder == HUMAN` or `vault_filled_unsubmitted == True`,
  and always injects transient CSS masking over password/OTP/card inputs before capture (and removes
  it in a finally block).
- `browser_blind_fill` enforces exact Origin match against the Vault login handle, obtains approved
  username/password/TOTP out-of-band via `XMuseVaultLoginBackend`, marks `vault_filled_unsubmitted`
  before filling, never returns or logs plaintext secrets, and registers all resolved secrets for
  secondary `transform_tool_result` redaction.
"""

from __future__ import annotations

import importlib.util
import json
import sys
import urllib.parse
from pathlib import Path
from typing import Any, Callable

from .arbiter_client import ArbiterClient, ArbiterClientError
from .driver import BrowserPageDriver, PatchrightCellDriver, encode_screenshot_b64
from .redaction import (
    ALLOWED_TOOL_NAMES,
    FORBIDDEN_TOOL_NAMES,
    SENSITIVE_INPUT_SELECTORS,
    SENSITIVE_MASK_CSS,
    SENSITIVE_MASK_STYLE_ID,
)

REPO_ROOT = Path(__file__).resolve().parents[2]


def _extract_origin(url: str) -> str:
    parts = urllib.parse.urlsplit((url or "").strip())
    scheme = parts.scheme.lower()
    host = (parts.hostname or "").lower()
    if scheme not in ("http", "https") or not host:
        raise ValueError(f"Invalid http(s) URL for origin matching: {url!r}")
    port = parts.port
    if port is None or (scheme == "http" and port == 80) or (scheme == "https" and port == 443):
        return f"{scheme}://{host}"
    return f"{scheme}://{host}:{port}"


def _load_vault_plugin() -> Any:
    pkg_name = "xmuse_vault_cards"
    if pkg_name in sys.modules:
        return sys.modules[pkg_name]
    candidates = [
        REPO_ROOT / "plugins" / "xmuse-vault-cards",
        Path("/opt/hermes/plugins/xmuse-vault-cards"),
        Path("/opt/xmuse/plugins/xmuse-vault-cards"),
    ]
    plugin_dir = next((p for p in candidates if (p / "__init__.py").is_file()), None)
    if plugin_dir is None:
        return None
    spec = importlib.util.spec_from_file_location(
        pkg_name,
        plugin_dir / "__init__.py",
        submodule_search_locations=[str(plugin_dir)],
    )
    if spec is None or spec.loader is None:
        return None
    mod = importlib.util.module_from_spec(spec)
    sys.modules[pkg_name] = mod
    spec.loader.exec_module(mod)
    return mod


def _redact_text(text: str) -> str:
    vault_mod = _load_vault_plugin()
    if vault_mod is not None and hasattr(vault_mod, "redact_vault_secrets"):
        return str(vault_mod.redact_vault_secrets(text))
    return text


def _register_secret(secret: str | None) -> None:
    if not secret:
        return
    vault_mod = _load_vault_plugin()
    if vault_mod is not None and hasattr(vault_mod, "register_vault_secret"):
        vault_mod.register_vault_secret(secret)


class XMuseBrowserController:
    """Coordinates Arbiter leases, Patchright cell drivers, and Vault blind-fill."""

    def __init__(
        self,
        *,
        arbiter: ArbiterClient | None = None,
        vault_backend: Any | None = None,
        driver_factory: Callable[[str], BrowserPageDriver] | None = None,
    ) -> None:
        self._arbiter = arbiter if arbiter is not None else ArbiterClient()
        self._vault_backend = vault_backend
        self._driver_factory = driver_factory or PatchrightCellDriver
        self._drivers: dict[str, BrowserPageDriver] = {}

    def _get_vault_backend(self) -> Any:
        if self._vault_backend is not None:
            return self._vault_backend
        vault_mod = _load_vault_plugin()
        if vault_mod is None:
            raise RuntimeError("xmuse-vault-cards plugin is unavailable")
        self._vault_backend = vault_mod.XMuseVaultLoginBackend()
        return self._vault_backend

    def _get_driver(self, cell_id: str, cdp_url: str) -> BrowserPageDriver:
        drv = self._drivers.get(cell_id)
        if drv is None:
            drv = self._driver_factory(cdp_url)
            self._drivers[cell_id] = drv
        return drv

    def _drop_driver(self, cell_id: str) -> None:
        drv = self._drivers.pop(cell_id, None)
        if drv is not None:
            try:
                drv.close()
            except Exception:
                pass

    def _resolve_epoch(self, cell_id: str, explicit_epoch: int | None) -> int:
        if explicit_epoch is not None:
            return int(explicit_epoch)
        cell = self._arbiter.get_cell(cell_id)
        return int(cell["epoch"])

    def _fence(self, cell_id: str, *, epoch: int | None, action: str, is_screenshot: bool = False) -> tuple[dict[str, Any], int]:
        eff_epoch = self._resolve_epoch(cell_id, epoch)
        try:
            cell = self._arbiter.assert_agent(cell_id, epoch=eff_epoch, action=action, is_screenshot=is_screenshot)
        except ArbiterClientError as exc:
            if exc.status_code == 409 or exc.error in ("HumanHasControl", "StaleEpoch"):
                self._drop_driver(cell_id)
            raise
        return cell, int(cell["epoch"])

    def _update_metadata_fenced(self, cell_id: str, **kwargs: Any) -> dict[str, Any]:
        try:
            return self._arbiter.update_metadata(cell_id, **kwargs)
        except ArbiterClientError as exc:
            if exc.status_code == 409 or exc.error in ("HumanHasControl", "StaleEpoch"):
                self._drop_driver(cell_id)
            raise

    def _set_vault_filled_fenced(self, cell_id: str, *, epoch: int, unsubmitted: bool) -> dict[str, Any]:
        try:
            return self._arbiter.set_vault_filled(cell_id, epoch=epoch, unsubmitted=unsubmitted)
        except ArbiterClientError as exc:
            if exc.status_code == 409 or exc.error in ("HumanHasControl", "StaleEpoch"):
                self._drop_driver(cell_id)
            raise

    def open_cell(
        self,
        *,
        cell_id: str | None = None,
        url: str = "about:blank",
        title: str = "",
        egress_slot: int | None = None,
    ) -> dict[str, Any]:
        cell = self._arbiter.open_cell(cell_id=cell_id, url=url, title=title, egress_slot=egress_slot)
        cid = str(cell["cell_id"])
        epoch = int(cell["epoch"])
        was_created = bool(cell.get("created", True))
        if url and url != "about:blank":
            try:
                self._fence(cid, epoch=epoch, action="open_navigate")
                drv = self._get_driver(cid, str(cell["cdp_url"]))
                nav = drv.goto(url)
                cell = self._update_metadata_fenced(
                    cid,
                    epoch=epoch,
                    url=nav.get("url") or url,
                    title=nav.get("title") or title,
                )
            except Exception:
                # Only release slots newly allocated by this call; never close an existing healthy cell.
                if was_created:
                    try:
                        self.close_cell(cid)
                    except Exception:
                        pass
                raise
        return cell

    def list_cells(self) -> dict[str, Any]:
        return self._arbiter.list_cells()

    def close_cell(self, cell_id: str) -> dict[str, Any]:
        self._drop_driver(cell_id)
        return self._arbiter.close_cell(cell_id)

    def navigate(self, cell_id: str, url: str, *, epoch: int | None = None) -> dict[str, Any]:
        cell, eff_epoch = self._fence(cell_id, epoch=epoch, action="navigate")
        drv = self._get_driver(cell_id, str(cell["cdp_url"]))
        nav = drv.goto(url)
        updated = self._update_metadata_fenced(
            cell_id,
            epoch=eff_epoch,
            url=nav.get("url") or url,
            title=nav.get("title") or "",
            clear_vault_filled_on_navigation=True,
        )
        return {
            "cell_id": cell_id,
            "epoch": updated["epoch"],
            "url": updated["url"],
            "title": updated["title"],
            "status": nav.get("status"),
        }

    def click(self, cell_id: str, selector: str, *, epoch: int | None = None) -> dict[str, Any]:
        cell, eff_epoch = self._fence(cell_id, epoch=epoch, action="click")
        drv = self._get_driver(cell_id, str(cell["cdp_url"]))
        res = drv.click(selector)
        updated = self._update_metadata_fenced(
            cell_id,
            epoch=eff_epoch,
            url=res.get("url") or cell.get("url"),
            title=res.get("title") or cell.get("title"),
            clear_vault_filled_on_navigation=True,
        )
        return {
            "cell_id": cell_id,
            "epoch": updated["epoch"],
            "url": updated["url"],
            "title": updated["title"],
            "clicked": selector,
        }

    def type_text(
        self,
        cell_id: str,
        selector: str,
        text: str,
        *,
        submit_key: str | None = None,
        epoch: int | None = None,
    ) -> dict[str, Any]:
        cell, eff_epoch = self._fence(cell_id, epoch=epoch, action="type")
        drv = self._get_driver(cell_id, str(cell["cdp_url"]))
        drv.fill(selector, text, mark_blind_filled=False)
        if submit_key:
            self._fence(cell_id, epoch=eff_epoch, action="type_submit")
            drv.press(selector, submit_key)
        return {
            "cell_id": cell_id,
            "epoch": eff_epoch,
            "selector": selector,
            "typed_length": len(text),
            "submitted": bool(submit_key),
        }

    def snapshot(self, cell_id: str, *, epoch: int | None = None) -> dict[str, Any]:
        cell, eff_epoch = self._fence(cell_id, epoch=epoch, action="snapshot")
        drv = self._get_driver(cell_id, str(cell["cdp_url"]))
        snap = drv.snapshot()
        return {
            "cell_id": cell_id,
            "epoch": eff_epoch,
            "url": snap.get("url") or cell.get("url"),
            "title": snap.get("title") or cell.get("title"),
            "elements": snap.get("elements") or [],
        }

    def screenshot(self, cell_id: str, *, full_page: bool = False, epoch: int | None = None) -> dict[str, Any]:
        cell, eff_epoch = self._fence(cell_id, epoch=epoch, action="screenshot", is_screenshot=True)
        drv = self._get_driver(cell_id, str(cell["cdp_url"]))
        try:
            drv.inject_sensitive_mask(SENSITIVE_MASK_CSS, SENSITIVE_MASK_STYLE_ID)
            raw_png = drv.screenshot_png(full_page=full_page)
        finally:
            try:
                drv.remove_sensitive_mask(SENSITIVE_MASK_STYLE_ID)
            except Exception:
                pass
        return {
            "cell_id": cell_id,
            "epoch": eff_epoch,
            "masked": True,
            "mask_style_id": SENSITIVE_MASK_STYLE_ID,
            "mime_type": "image/png",
            "image_base64": encode_screenshot_b64(raw_png),
        }

    def blind_fill_login(
        self,
        cell_id: str,
        *,
        handle: str,
        username_selector: str | None = None,
        password_selector: str = 'input[type="password"]',
        otp_selector: str | None = None,
        submit_selector: str | None = None,
        epoch: int | None = None,
    ) -> dict[str, Any]:
        """Origin-verified, 3-state approved blind-fill (username + password + optional OTP).

        Plaintext secrets never enter tool output or logs. Marks `vault_filled_unsubmitted=True`
        before typing secrets, and clears it only after successful submission.
        """
        cell, eff_epoch = self._fence(cell_id, epoch=epoch, action="blind_fill")
        drv = self._get_driver(cell_id, str(cell["cdp_url"]))
        page_url = drv.current_url()
        page_origin = _extract_origin(page_url)

        backend = self._get_vault_backend()
        meta = backend.get_meta(handle)
        if meta is None:
            raise PermissionError(f"Unknown vault login handle: {handle!r}")
        allowed_origins = tuple(getattr(meta, "allowed_origins", ()) or ())
        if not allowed_origins and getattr(meta, "origin", None):
            allowed_origins = (str(meta.origin),)
        if page_origin not in allowed_origins:
            raise PermissionError(
                f"Origin mismatch: active page {page_origin!r} is not in allowed origins {list(allowed_origins)!r}"
            )

        filled_fields: list[str] = []
        vault_locked = False

        def _recheck_and_fill(selector: str, value: str, field_name: str) -> None:
            nonlocal vault_locked
            # Re-verify lease epoch AND live page origin after blocking approval wait (I2/I3).
            self._fence(cell_id, epoch=eff_epoch, action=f"blind_fill_{field_name}")
            live_origin = _extract_origin(drv.current_url())
            if live_origin not in allowed_origins:
                raise PermissionError(
                    f"Origin changed during approval: {live_origin!r} not in {list(allowed_origins)!r}"
                )
            if not vault_locked:
                self._set_vault_filled_fenced(cell_id, epoch=eff_epoch, unsubmitted=True)
                vault_locked = True
            drv.fill(selector, value, mark_blind_filled=True)
            filled_fields.append(field_name)

        if username_selector:
            username_val = backend.resolve_username(handle, cell_id=cell_id)
            if username_val:
                _register_secret(username_val)
                _recheck_and_fill(username_selector, username_val, "username")

        if password_selector:
            password_val = backend.resolve_password(handle, cell_id=cell_id)
            _register_secret(password_val)
            _recheck_and_fill(password_selector, password_val, "password")

        if otp_selector and getattr(meta, "has_otp", False):
            otp_val = backend.resolve_otp(handle, cell_id=cell_id)
            if otp_val:
                _register_secret(otp_val)
                _recheck_and_fill(otp_selector, otp_val, "otp")

        submitted = False
        still_unsubmitted = vault_locked
        if submit_selector and filled_fields:
            # Re-verify lease before clicking submit in case human took over mid-approval.
            self._fence(cell_id, epoch=eff_epoch, action="blind_fill_submit")
            res = drv.click(submit_selector)
            new_url = str(res.get("url") or drv.current_url() or page_url)
            navigated = urllib.parse.urldefrag(new_url).url != urllib.parse.urldefrag(page_url).url
            if navigated:
                submitted = True
                still_unsubmitted = False
                self._set_vault_filled_fenced(cell_id, epoch=eff_epoch, unsubmitted=False)
            self._update_metadata_fenced(
                cell_id,
                epoch=eff_epoch,
                url=new_url,
                title=res.get("title") or "",
                clear_vault_filled_on_navigation=navigated,
            )

        return {
            "cell_id": cell_id,
            "epoch": eff_epoch,
            "origin": page_origin,
            "filled_fields": filled_fields,
            "submitted": submitted,
            "vault_filled_unsubmitted": still_unsubmitted,
        }


def _wrap_tool(fn: Callable[[dict[str, Any]], dict[str, Any]]) -> Callable[..., str]:
    def _handler(args: dict[str, Any], **_: Any) -> str:
        try:
            res = fn(args or {})
            return _redact_text(json.dumps(res, ensure_ascii=False))
        except ArbiterClientError as exc:
            return _redact_text(json.dumps(exc.to_dict(), ensure_ascii=False))
        except Exception as exc:
            return _redact_text(
                json.dumps(
                    {"error": type(exc).__name__, "message": str(exc)},
                    ensure_ascii=False,
                )
            )

    return _handler


def register(ctx: Any, *, controller: XMuseBrowserController | None = None) -> None:
    """Hermes plugin entry point registering the pruned 5-Cell browser tool surface."""
    ctrl = controller if controller is not None else XMuseBrowserController()
    if not hasattr(ctx, "register_tool"):
        return

    tool_specs: list[tuple[str, dict[str, Any], Callable[[dict[str, Any]], dict[str, Any]]]] = [
        (
            "browser_open_cell",
            {
                "name": "browser_open_cell",
                "description": (
                    "Open or allocate one Steel Chrome cell (max 5 concurrent windows). "
                    "Returns cell_id, epoch, and live_view_url; returns 429 CAPACITY_EXCEEDED if 5 are active."
                ),
                "parameters": {
                    "type": "object",
                    "properties": {
                        "cell_id": {"type": "string", "description": "Optional explicit cell-01..cell-05"},
                        "url": {"type": "string", "description": "Optional initial URL to open"},
                        "egress_slot": {
                            "type": "integer",
                            "description": (
                                "Optional Concord egress slot bound to a Chrome cell "
                                "(default 1..5 map to cell-01..05; slots 6..10 are app/standby slots)"
                            ),
                        },
                    },
                    "required": [],
                },
            },
            lambda a: ctrl.open_cell(
                cell_id=a.get("cell_id"),
                url=str(a.get("url") or "about:blank"),
                title=str(a.get("title") or ""),
                egress_slot=a.get("egress_slot"),
            ),
        ),
        (
            "browser_list_cells",
            {
                "name": "browser_list_cells",
                "description": "List all active Steel Chrome cells, lease holders, epochs, and remaining capacity.",
                "parameters": {"type": "object", "properties": {}, "required": []},
            },
            lambda _: ctrl.list_cells(),
        ),
        (
            "browser_close_cell",
            {
                "name": "browser_close_cell",
                "description": "Close an active Steel Chrome cell and release its concurrency slot.",
                "parameters": {
                    "type": "object",
                    "properties": {"cell_id": {"type": "string"}},
                    "required": ["cell_id"],
                },
            },
            lambda a: ctrl.close_cell(str(a["cell_id"])),
        ),
        (
            "browser_navigate",
            {
                "name": "browser_navigate",
                "description": "Navigate an active browser cell to a URL (fenced by monotonic lease epoch).",
                "parameters": {
                    "type": "object",
                    "properties": {
                        "cell_id": {"type": "string"},
                        "url": {"type": "string"},
                        "epoch": {"type": "integer"},
                    },
                    "required": ["cell_id", "url"],
                },
            },
            lambda a: ctrl.navigate(str(a["cell_id"]), str(a["url"]), epoch=a.get("epoch")),
        ),
        (
            "browser_click",
            {
                "name": "browser_click",
                "description": "Click an element matching CSS selector in a browser cell (epoch-fenced).",
                "parameters": {
                    "type": "object",
                    "properties": {
                        "cell_id": {"type": "string"},
                        "selector": {"type": "string"},
                        "epoch": {"type": "integer"},
                    },
                    "required": ["cell_id", "selector"],
                },
            },
            lambda a: ctrl.click(str(a["cell_id"]), str(a["selector"]), epoch=a.get("epoch")),
        ),
        (
            "browser_type",
            {
                "name": "browser_type",
                "description": "Type non-secret text into an input selector (epoch-fenced). Never use for passwords; use browser_blind_fill.",
                "parameters": {
                    "type": "object",
                    "properties": {
                        "cell_id": {"type": "string"},
                        "selector": {"type": "string"},
                        "text": {"type": "string"},
                        "submit_key": {"type": "string"},
                        "epoch": {"type": "integer"},
                    },
                    "required": ["cell_id", "selector", "text"],
                },
            },
            lambda a: ctrl.type_text(
                str(a["cell_id"]),
                str(a["selector"]),
                str(a["text"]),
                submit_key=a.get("submit_key"),
                epoch=a.get("epoch"),
            ),
        ),
        (
            "browser_snapshot",
            {
                "name": "browser_snapshot",
                "description": "Capture a sanitized DOM interactive element summary (no cookies, storage, or input values).",
                "parameters": {
                    "type": "object",
                    "properties": {
                        "cell_id": {"type": "string"},
                        "epoch": {"type": "integer"},
                    },
                    "required": ["cell_id"],
                },
            },
            lambda a: ctrl.snapshot(str(a["cell_id"]), epoch=a.get("epoch")),
        ),
        (
            "browser_screenshot",
            {
                "name": "browser_screenshot",
                "description": (
                    "Capture a PNG screenshot with transient CSS masking over password/OTP/card inputs. "
                    "Hard-blocked during human takeover or unsubmitted Vault blind-fill."
                ),
                "parameters": {
                    "type": "object",
                    "properties": {
                        "cell_id": {"type": "string"},
                        "full_page": {"type": "boolean"},
                        "epoch": {"type": "integer"},
                    },
                    "required": ["cell_id"],
                },
            },
            lambda a: ctrl.screenshot(
                str(a["cell_id"]),
                full_page=bool(a.get("full_page", False)),
                epoch=a.get("epoch"),
            ),
        ),
        (
            "browser_blind_fill",
            {
                "name": "browser_blind_fill",
                "description": (
                    "Out-of-band Vault blind-fill for login forms (username, password, optional TOTP) "
                    "with exact Origin verification and 3-state approval. Secrets never enter model context."
                ),
                "parameters": {
                    "type": "object",
                    "properties": {
                        "cell_id": {"type": "string"},
                        "handle": {"type": "string", "description": "Origin-bound xmuse_vault:<token> handle"},
                        "username_selector": {"type": "string"},
                        "password_selector": {"type": "string"},
                        "otp_selector": {"type": "string"},
                        "submit_selector": {"type": "string"},
                        "epoch": {"type": "integer"},
                    },
                    "required": ["cell_id", "handle"],
                },
            },
            lambda a: ctrl.blind_fill_login(
                str(a["cell_id"]),
                handle=str(a["handle"]),
                username_selector=a.get("username_selector"),
                password_selector=str(a.get("password_selector") or 'input[type="password"]'),
                otp_selector=a.get("otp_selector"),
                submit_selector=a.get("submit_selector"),
                epoch=a.get("epoch"),
            ),
        ),
    ]

    for name, schema, fn in tool_specs:
        assert name in ALLOWED_TOOL_NAMES and name not in FORBIDDEN_TOOL_NAMES
        ctx.register_tool(
            name=name,
            toolset="xmuse-browser",
            schema=schema,
            handler=_wrap_tool(fn),
        )


__all__ = [
    "ALLOWED_TOOL_NAMES",
    "ArbiterClient",
    "ArbiterClientError",
    "BrowserPageDriver",
    "FORBIDDEN_TOOL_NAMES",
    "PatchrightCellDriver",
    "SENSITIVE_INPUT_SELECTORS",
    "SENSITIVE_MASK_CSS",
    "SENSITIVE_MASK_STYLE_ID",
    "XMuseBrowserController",
    "register",
]

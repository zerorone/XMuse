"""Patchright CDP driver adapter for Steel Browser 5-Cell pool.

Exposes only pruned, safe page operations (navigate, click, type, snapshot, masked screenshot,
and blind-fill). Never exposes get_cookies, full storage reads, or arbitrary evaluate.
"""

from __future__ import annotations

import base64
from typing import Any, Protocol

from .redaction import SENSITIVE_MASK_CSS, SENSITIVE_MASK_STYLE_ID


class BrowserPageDriver(Protocol):
    """Minimal page protocol implemented by PatchrightCellDriver and test doubles."""

    def current_url(self) -> str: ...
    def title(self) -> str: ...
    def goto(self, url: str, *, timeout_ms: int = 30000) -> dict[str, Any]: ...
    def click(self, selector: str, *, timeout_ms: int = 10000) -> dict[str, Any]: ...
    def fill(self, selector: str, text: str, *, mark_blind_filled: bool = False) -> dict[str, Any]: ...
    def press(self, selector: str, key: str) -> None: ...
    def snapshot(self) -> dict[str, Any]: ...
    def inject_sensitive_mask(self, css: str, style_id: str) -> None: ...
    def remove_sensitive_mask(self, style_id: str) -> None: ...
    def screenshot_png(self, *, full_page: bool = False) -> bytes: ...
    def close(self) -> None: ...


class PatchrightCellDriver:
    """Connects to a single Steel Browser Cell over CDP using `patchright.sync_api`."""

    def __init__(self, cdp_url: str) -> None:
        self._cdp_url = cdp_url
        self._pw_cm: Any = None
        self._pw: Any = None
        self._browser: Any = None
        self._page: Any = None

    def _ensure_page(self) -> Any:
        if self._page is not None:
            return self._page
        try:
            from patchright.sync_api import sync_playwright  # type: ignore[import-not-found]
        except ImportError as exc:
            raise RuntimeError(
                "patchright is required to drive Steel Browser cells over CDP"
            ) from exc
        self._pw_cm = sync_playwright()
        self._pw = self._pw_cm.__enter__()
        self._browser = self._pw.chromium.connect_over_cdp(self._cdp_url)
        contexts = self._browser.contexts
        context = contexts[0] if contexts else self._browser.new_context()
        pages = context.pages
        self._page = pages[0] if pages else context.new_page()
        return self._page

    def current_url(self) -> str:
        page = self._ensure_page()
        return str(page.url or "about:blank")

    def title(self) -> str:
        page = self._ensure_page()
        try:
            return str(page.title() or "")
        except Exception:
            return ""

    def goto(self, url: str, *, timeout_ms: int = 30000) -> dict[str, Any]:
        page = self._ensure_page()
        resp = page.goto(url, wait_until="domcontentloaded", timeout=timeout_ms)
        return {
            "url": str(page.url or url),
            "title": self.title(),
            "status": getattr(resp, "status", None),
        }

    def click(self, selector: str, *, timeout_ms: int = 10000) -> dict[str, Any]:
        page = self._ensure_page()
        page.locator(selector).first.click(timeout=timeout_ms)
        return {"url": self.current_url(), "title": self.title()}

    def fill(self, selector: str, text: str, *, mark_blind_filled: bool = False) -> dict[str, Any]:
        page = self._ensure_page()
        locator = page.locator(selector).first
        locator.fill(text)
        if mark_blind_filled:
            try:
                locator.evaluate("(el) => el.setAttribute('data-xmuse-blind-filled', 'true')")
            except Exception:
                pass
        return {"url": self.current_url(), "filled": True}

    def press(self, selector: str, key: str) -> None:
        page = self._ensure_page()
        page.locator(selector).first.press(key)

    def snapshot(self) -> dict[str, Any]:
        page = self._ensure_page()
        # Safe read-only DOM summary: omits input values and never reads cookies/storage.
        elements = page.evaluate(
            """() => {
                const nodes = Array.from(document.querySelectorAll('a,button,input,textarea,select,[role="button"]'));
                return nodes.slice(0, 120).map((el, idx) => ({
                    index: idx,
                    tag: el.tagName.toLowerCase(),
                    type: el.getAttribute('type') || '',
                    name: el.getAttribute('name') || '',
                    id: el.id || '',
                    role: el.getAttribute('role') || '',
                    aria_label: el.getAttribute('aria-label') || '',
                    placeholder: el.getAttribute('placeholder') || '',
                    text: (el.innerText || '').trim().slice(0, 80)
                }));
            }"""
        )
        return {
            "url": self.current_url(),
            "title": self.title(),
            "elements": elements if isinstance(elements, list) else [],
        }

    def inject_sensitive_mask(self, css: str = SENSITIVE_MASK_CSS, style_id: str = SENSITIVE_MASK_STYLE_ID) -> None:
        page = self._ensure_page()
        frames = list(getattr(page, "frames", None) or [page])
        for frame in frames:
            try:
                frame.add_style_tag(content=css)
                frame.evaluate(
                    """(sid) => {
                        const tags = document.querySelectorAll('style');
                        const last = tags[tags.length - 1];
                        if (last && !last.id) last.id = sid;
                    }""",
                    style_id,
                )
            except Exception:
                continue

    def remove_sensitive_mask(self, style_id: str = SENSITIVE_MASK_STYLE_ID) -> None:
        page = self._ensure_page()
        frames = list(getattr(page, "frames", None) or [page])
        for frame in frames:
            try:
                frame.evaluate(
                    "(sid) => { const el = document.getElementById(sid); if (el) el.remove(); }",
                    style_id,
                )
            except Exception:
                continue

    def screenshot_png(self, *, full_page: bool = False) -> bytes:
        page = self._ensure_page()
        return bytes(page.screenshot(type="png", full_page=full_page))

    def close(self) -> None:
        try:
            if self._browser is not None:
                self._browser.close()
        except Exception:
            pass
        try:
            if self._pw_cm is not None:
                self._pw_cm.__exit__(None, None, None)
        except Exception:
            pass
        self._page = None
        self._browser = None
        self._pw = None
        self._pw_cm = None


def encode_screenshot_b64(raw_png: bytes) -> str:
    return base64.b64encode(raw_png).decode("ascii")

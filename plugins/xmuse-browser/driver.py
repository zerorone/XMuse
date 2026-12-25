"""Patchright CDP driver adapter for Steel Browser 5-Cell pool.

Exposes only pruned, safe page operations (navigate, click, type, snapshot, masked screenshot,
and blind-fill). Never exposes get_cookies, full storage reads, or arbitrary evaluate.
"""

from __future__ import annotations

import base64
import threading
from concurrent.futures import ThreadPoolExecutor
from contextlib import suppress
from typing import Any, Callable, Protocol, TypeVar

from .redaction import SENSITIVE_MASK_CSS, SENSITIVE_MASK_STYLE_ID

_T = TypeVar("_T")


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
    """Connects to a single Steel Browser Cell over CDP using `patchright.sync_api`.

    All sync Patchright operations execute on a dedicated single-thread executor so
    cross-thread Hermes tool calls always preserve Playwright/Patchright thread affinity.
    """

    def __init__(self, cdp_url: str) -> None:
        self._cdp_url = cdp_url
        self._pw_cm: Any = None
        self._pw: Any = None
        self._browser: Any = None
        self._page: Any = None
        self._executor: ThreadPoolExecutor | None = ThreadPoolExecutor(
            max_workers=1,
            thread_name_prefix="xmuse-patchright",
        )
        self._close_lock = threading.Lock()
        self._closed = False

    def _run_on_worker(self, fn: Callable[[], _T]) -> _T:
        with self._close_lock:
            if self._closed or self._executor is None:
                raise RuntimeError("PatchrightCellDriver is closed")
            fut = self._executor.submit(fn)
        return fut.result()

    def _ensure_page_locked(self) -> Any:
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
        try:
            self._browser = self._pw.chromium.connect_over_cdp(self._cdp_url)
            contexts = self._browser.contexts
            context = contexts[0] if contexts else self._browser.new_context()
            pages = context.pages
            self._page = pages[0] if pages else context.new_page()
            return self._page
        except BaseException:
            # Exit the sync context on its worker before the next connection attempt.
            self._release_page_locked()
            raise

    def _release_page_locked(self) -> None:
        if self._browser is not None:
            with suppress(Exception):
                self._browser.close()
        if self._pw_cm is not None:
            with suppress(Exception):
                self._pw_cm.__exit__(None, None, None)
        self._page = self._browser = self._pw = self._pw_cm = None

    def _ensure_page(self) -> Any:
        return self._run_on_worker(self._ensure_page_locked)

    def _current_url_locked(self) -> str:
        page = self._ensure_page_locked()
        return str(page.url or "about:blank")

    def _title_locked(self) -> str:
        page = self._ensure_page_locked()
        try:
            return str(page.title() or "")
        except Exception:
            return ""

    def current_url(self) -> str:
        return self._run_on_worker(self._current_url_locked)

    def title(self) -> str:
        return self._run_on_worker(self._title_locked)

    def goto(self, url: str, *, timeout_ms: int = 30000) -> dict[str, Any]:
        def _op() -> dict[str, Any]:
            page = self._ensure_page_locked()
            resp = page.goto(url, wait_until="domcontentloaded", timeout=timeout_ms)
            return {
                "url": str(page.url or url),
                "title": self._title_locked(),
                "status": getattr(resp, "status", None),
            }

        return self._run_on_worker(_op)

    def click(self, selector: str, *, timeout_ms: int = 10000) -> dict[str, Any]:
        def _op() -> dict[str, Any]:
            page = self._ensure_page_locked()
            page.locator(selector).first.click(timeout=timeout_ms)
            return {"url": self._current_url_locked(), "title": self._title_locked()}

        return self._run_on_worker(_op)

    def fill(self, selector: str, text: str, *, mark_blind_filled: bool = False) -> dict[str, Any]:
        def _op() -> dict[str, Any]:
            page = self._ensure_page_locked()
            locator = page.locator(selector).first
            locator.fill(text)
            if mark_blind_filled:
                try:
                    locator.evaluate("(el) => el.setAttribute('data-xmuse-blind-filled', 'true')")
                except Exception:
                    pass
            return {"url": self._current_url_locked(), "filled": True}

        return self._run_on_worker(_op)

    def press(self, selector: str, key: str) -> None:
        def _op() -> None:
            page = self._ensure_page_locked()
            page.locator(selector).first.press(key)

        self._run_on_worker(_op)

    def snapshot(self) -> dict[str, Any]:
        def _op() -> dict[str, Any]:
            page = self._ensure_page_locked()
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
                "url": self._current_url_locked(),
                "title": self._title_locked(),
                "elements": elements if isinstance(elements, list) else [],
            }

        return self._run_on_worker(_op)

    def inject_sensitive_mask(self, css: str = SENSITIVE_MASK_CSS, style_id: str = SENSITIVE_MASK_STYLE_ID) -> None:
        def _op() -> None:
            page = self._ensure_page_locked()
            frames = list(getattr(page, "frames", None) or [page])
            main_frame = getattr(page, "main_frame", None) or (frames[0] if frames else page)
            for idx, frame in enumerate(frames):
                is_main = frame is main_frame or idx == 0
                is_detached_fn = getattr(frame, "is_detached", None)
                if not is_main and callable(is_detached_fn):
                    try:
                        if is_detached_fn():
                            continue
                    except Exception:
                        pass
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
                except Exception as exc:
                    if not is_main and callable(is_detached_fn):
                        try:
                            if is_detached_fn():
                                continue
                        except Exception:
                            pass
                    raise RuntimeError(f"sensitive_mask_failed: {exc}") from exc

        self._run_on_worker(_op)

    def remove_sensitive_mask(self, style_id: str = SENSITIVE_MASK_STYLE_ID) -> None:
        def _op() -> None:
            page = self._ensure_page_locked()
            frames = list(getattr(page, "frames", None) or [page])
            for frame in frames:
                try:
                    frame.evaluate(
                        "(sid) => { const el = document.getElementById(sid); if (el) el.remove(); }",
                        style_id,
                    )
                except Exception:
                    continue

        self._run_on_worker(_op)

    def screenshot_png(self, *, full_page: bool = False) -> bytes:
        def _op() -> bytes:
            page = self._ensure_page_locked()
            return bytes(page.screenshot(type="png", full_page=full_page))

        return self._run_on_worker(_op)

    def close(self) -> None:
        with self._close_lock:
            if self._closed:
                return
            self._closed = True
            executor = self._executor
            self._executor = None
            fut = executor.submit(self._release_page_locked) if executor is not None else None

        try:
            if fut is not None:
                fut.result()
        finally:
            if executor is not None:
                executor.shutdown(wait=True)


def encode_screenshot_b64(raw_png: bytes) -> str:
    return base64.b64encode(raw_png).decode("ascii")

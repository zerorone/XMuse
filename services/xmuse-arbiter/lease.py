"""XMuse Chrome 5-Cell Lease Arbiter (monotonic epoch fencing, 5-window cap, blind-fill guard).

Enforces core invariant I3:
- Hard cap MAX_CONCURRENT_WINDOWS = 5 (cell-01..cell-05). Exceeding cap raises CapacityExceededError
  (HTTP 429 CAPACITY_EXCEEDED) listing all currently active cells.
- Monotonic `epoch` lease state machine per cell:
  - Default holder is `AGENT` with `interactive=False` (Watch-Only).
  - `takeover(cell_id, viewer_id)` increments `epoch += 1`, switches holder to `HUMAN`,
    and sets `interactive=True`. Any subsequent Agent CDP action or screenshot carrying a stale
    `epoch` (or any request while `holder == HUMAN`) is hard-rejected with `HumanHasControlError`.
  - `handback(cell_id)` (or viewer disconnect after 30s grace) increments `epoch += 1`, switches
    holder back to `AGENT`, and sets `interactive=False`.
- Blind-fill screenshot gate: while `vault_filled_unsubmitted == True` (or `holder == HUMAN`),
  all raw screenshot requests are hard-rejected with `ScreenshotBlockedError`.
"""

from __future__ import annotations

import json
import os
import threading
import time
import urllib.parse
from dataclasses import dataclass
from datetime import datetime, timezone
from pathlib import Path
from typing import Any, Callable, Literal

MAX_CONCURRENT_WINDOWS = 5
MAX_EGRESS_SLOTS = 10
EGRESS_SLOT_PORT_BASE = 18000
VALID_CELL_IDS: tuple[str, ...] = tuple(f"cell-0{i}" for i in range(1, MAX_CONCURRENT_WINDOWS + 1))
DEFAULT_VIEWER_GRACE_SECONDS = 30.0
DEFAULT_VIEWER_HEARTBEAT_TIMEOUT_SECONDS = 45.0

Holder = Literal["AGENT", "HUMAN"]


def default_egress_slot_for_cell(cell_id: str) -> int:
    """Default cell-01..cell-05 -> Concord egress_slot 1..5."""
    try:
        idx = VALID_CELL_IDS.index(cell_id) + 1
    except ValueError:
        return 1
    return idx


def bound_egress_slot_for_cell(cell_id: str) -> int:
    """Resolve the real Concord egress slot (1..10) bound to a Chrome Cell via env or default 1..5."""
    default_slot = default_egress_slot_for_cell(cell_id)
    proxy_raw = os.environ.get(f"XMUSE_CHROME_0{default_slot}_PROXY_URL", "").strip()
    if proxy_raw:
        parsed = urllib.parse.urlsplit(proxy_raw if "://" in proxy_raw else f"http://{proxy_raw}")
        try:
            port = parsed.port
        except ValueError:
            port = None
        if port is not None and (EGRESS_SLOT_PORT_BASE + 1) <= port <= (EGRESS_SLOT_PORT_BASE + MAX_EGRESS_SLOTS):
            return port - EGRESS_SLOT_PORT_BASE
    return default_slot


def validate_egress_slot(raw_slot: Any) -> int:
    if isinstance(raw_slot, bool):
        raise ArbiterError(f"Invalid egress_slot {raw_slot!r}; expected integer 1..{MAX_EGRESS_SLOTS}.")
    try:
        slot = int(raw_slot)
    except (TypeError, ValueError) as exc:
        raise ArbiterError(
            f"Invalid egress_slot {raw_slot!r}; expected integer 1..{MAX_EGRESS_SLOTS}."
        ) from exc
    if slot < 1 or slot > MAX_EGRESS_SLOTS:
        raise ArbiterError(
            f"Invalid egress_slot {slot}; expected integer between 1 and {MAX_EGRESS_SLOTS}."
        )
    return slot


def _utc_now_iso(now_ts: float | None = None) -> str:
    ts = time.time() if now_ts is None else now_ts
    return datetime.fromtimestamp(ts, tz=timezone.utc).isoformat()


class ArbiterError(RuntimeError):
    status_code: int = 400
    error_code: str = "arbiter_error"

    def __init__(self, message: str, *, details: dict[str, Any] | None = None) -> None:
        super().__init__(message)
        self.message = message
        self.details = details or {}

    def to_dict(self) -> dict[str, Any]:
        out: dict[str, Any] = {"error": self.error_code, "message": self.message}
        if self.details:
            out.update(self.details)
        return out


class CapacityExceededError(ArbiterError):
    status_code = 429
    error_code = "CAPACITY_EXCEEDED"


class CellNotFoundError(ArbiterError):
    status_code = 404
    error_code = "CELL_NOT_FOUND"


class HumanHasControlError(ArbiterError):
    status_code = 409
    error_code = "HumanHasControl"


class StaleEpochError(ArbiterError):
    status_code = 409
    error_code = "StaleEpoch"


class ScreenshotBlockedError(ArbiterError):
    status_code = 423
    error_code = "ScreenshotBlocked"


class CellUnavailableError(ArbiterError):
    status_code = 503
    error_code = "CELL_UNAVAILABLE"


class NavigationFailedError(ArbiterError):
    status_code = 502
    error_code = "NAVIGATION_FAILED"


@dataclass
class CellLease:
    cell_id: str
    holder: Holder = "AGENT"
    viewer_id: str | None = None
    epoch: int = 1
    vault_filled_unsubmitted: bool = False
    url: str = "about:blank"
    title: str = ""
    egress_slot: int | None = None
    active: bool = True
    opened_at: str = ""
    updated_at: str = ""
    viewer_disconnected_at: float | None = None
    viewer_last_seen_at: float | None = None

    @property
    def interactive(self) -> bool:
        return self.holder == "HUMAN"

    @property
    def egress_port(self) -> int | None:
        if self.egress_slot is None:
            return None
        return EGRESS_SLOT_PORT_BASE + int(self.egress_slot)

    def to_dict(self, *, cdp_url: str | None = None, live_view_url: str | None = None) -> dict[str, Any]:
        payload: dict[str, Any] = {
            "cell_id": self.cell_id,
            "holder": self.holder,
            "interactive": self.interactive,
            "viewer_id": self.viewer_id,
            "epoch": self.epoch,
            "vault_filled_unsubmitted": self.vault_filled_unsubmitted,
            "url": self.url,
            "title": self.title,
            "egress_slot": self.egress_slot,
            "egress_port": self.egress_port,
            "active": self.active,
            "opened_at": self.opened_at,
            "updated_at": self.updated_at,
        }
        if cdp_url is not None:
            payload["cdp_url"] = cdp_url
        if live_view_url is not None:
            payload["live_view_url"] = live_view_url
        return payload


def default_cell_endpoints() -> dict[str, dict[str, str]]:
    """Map cell-01..cell-05 to their internal-only Steel Browser API & CDP endpoints."""
    endpoints: dict[str, dict[str, str]] = {}
    for idx, cell_id in enumerate(VALID_CELL_IDS, start=1):
        host = os.environ.get(f"XMUSE_CHROME_0{idx}_HOST", f"xmuse-chrome-0{idx}").strip()
        api_port = os.environ.get(f"XMUSE_CHROME_0{idx}_API_PORT", "3000").strip()
        cdp_port = os.environ.get(f"XMUSE_CHROME_0{idx}_CDP_PORT", "9223").strip()
        cdp_url = os.environ.get(f"XMUSE_CHROME_0{idx}_CDP_URL", "").strip()
        endpoints[cell_id] = {
            "api_url": f"http://{host}:{api_port}",
            "cdp_url": cdp_url or f"ws://{host}:{api_port}/",
            "devtools_http_url": f"http://{host}:{cdp_port}",
        }
    return endpoints


def devtools_http_url_from_cdp(cdp_url: str) -> str:
    """Older cell definitions only supplied a CDP endpoint."""
    parts = urllib.parse.urlsplit(cdp_url)
    if parts.scheme in ("http", "https"):
        return cdp_url
    host = parts.hostname
    if parts.scheme not in ("ws", "wss") or not host:
        raise NavigationFailedError("Invalid Steel CDP endpoint.")
    if ":" in host:
        host = f"[{host}]"
    return f"http://{host}:9223"


class ArbiterState:
    """Thread-safe 5-Cell lease registry with optional JSON file persistence."""

    def __init__(
        self,
        *,
        max_windows: int = MAX_CONCURRENT_WINDOWS,
        viewer_grace_seconds: float = DEFAULT_VIEWER_GRACE_SECONDS,
        viewer_heartbeat_timeout_seconds: float | None = None,
        state_file: Path | None = None,
        clock: Callable[[], float] | None = None,
        cell_endpoints: dict[str, dict[str, str]] | None = None,
    ) -> None:
        if max_windows < 1 or max_windows > MAX_CONCURRENT_WINDOWS:
            raise ValueError(f"max_windows must be between 1 and {MAX_CONCURRENT_WINDOWS}")
        self._max_windows = max_windows
        self._valid_ids = tuple(f"cell-0{i}" for i in range(1, max_windows + 1))
        self._grace_s = max(1.0, float(viewer_grace_seconds))
        default_hb = max(self._grace_s + 15.0, DEFAULT_VIEWER_HEARTBEAT_TIMEOUT_SECONDS)
        self._heartbeat_timeout_s = (
            max(1.0, float(viewer_heartbeat_timeout_seconds))
            if viewer_heartbeat_timeout_seconds is not None
            else default_hb
        )
        self._state_file = state_file
        self._clock = clock or time.monotonic
        self._wall_clock = time.time
        self._endpoints = default_cell_endpoints()
        self._endpoints.update(cell_endpoints or {})
        self._lock = threading.RLock()
        self._cells: dict[str, CellLease] = {}
        self._high_water_epochs: dict[str, int] = {}
        self._load_persisted()

    @property
    def max_windows(self) -> int:
        return self._max_windows

    def _load_persisted(self) -> None:
        if self._state_file is None or not self._state_file.is_file():
            return
        try:
            raw = json.loads(self._state_file.read_text(encoding="utf-8"))
        except (OSError, json.JSONDecodeError):
            return
        if not isinstance(raw, dict):
            return
        for cid, ep in (raw.get("high_water_epochs") or {}).items():
            if cid in self._valid_ids:
                try:
                    self._high_water_epochs[cid] = max(0, int(ep))
                except (TypeError, ValueError):
                    pass
        now_mono = self._clock()
        for cid, entry in (raw.get("cells") or {}).items():
            if cid not in self._valid_ids or not isinstance(entry, dict):
                continue
            if not entry.get("active", True):
                continue
            holder: Holder = "HUMAN" if entry.get("holder") == "HUMAN" else "AGENT"
            epoch = max(1, int(entry.get("epoch", 1)))
            self._high_water_epochs[cid] = max(self._high_water_epochs.get(cid, 0), epoch)
            loaded_slot = bound_egress_slot_for_cell(cid)
            self._cells[cid] = CellLease(
                cell_id=cid,
                holder=holder,
                viewer_id=entry.get("viewer_id"),
                epoch=epoch,
                vault_filled_unsubmitted=bool(entry.get("vault_filled_unsubmitted", False)),
                url=str(entry.get("url") or "about:blank"),
                title=str(entry.get("title") or ""),
                egress_slot=loaded_slot,
                active=True,
                opened_at=str(entry.get("opened_at") or _utc_now_iso(self._wall_clock())),
                updated_at=str(entry.get("updated_at") or _utc_now_iso(self._wall_clock())),
                viewer_last_seen_at=now_mono if holder == "HUMAN" else None,
            )

    def _persist_locked(self) -> None:
        if self._state_file is None:
            return
        self._state_file.parent.mkdir(parents=True, exist_ok=True)
        snapshot = {
            "max_windows": self._max_windows,
            "high_water_epochs": dict(self._high_water_epochs),
            "cells": {cid: cell.to_dict() for cid, cell in self._cells.items()},
        }
        tmp = self._state_file.with_suffix(".tmp")
        tmp.write_text(json.dumps(snapshot, ensure_ascii=False, indent=2), encoding="utf-8")
        os.replace(tmp, self._state_file)

    def _reap_disconnected_viewers_locked(self) -> None:
        now_mono = self._clock()
        changed = False
        for cell in self._cells.values():
            if cell.holder != "HUMAN":
                continue
            disconnect_expired = (
                cell.viewer_disconnected_at is not None
                and (now_mono - cell.viewer_disconnected_at) >= self._grace_s
            )
            heartbeat_expired = (
                cell.viewer_last_seen_at is not None
                and (now_mono - cell.viewer_last_seen_at) >= self._heartbeat_timeout_s
            )
            if disconnect_expired or heartbeat_expired:
                cell.holder = "AGENT"
                cell.viewer_id = None
                cell.viewer_disconnected_at = None
                cell.viewer_last_seen_at = None
                cell.epoch += 1
                self._high_water_epochs[cell.cell_id] = max(
                    self._high_water_epochs.get(cell.cell_id, 0), cell.epoch
                )
                cell.updated_at = _utc_now_iso(self._wall_clock())
                changed = True
        if changed:
            self._persist_locked()

    def _endpoint_for(self, cell_id: str) -> dict[str, str]:
        if cell_id not in self._cells:
            raise CellNotFoundError(f"Browser cell {cell_id!r} is not active.")
        return self._endpoints[cell_id]

    def _format_cell(self, cell: CellLease) -> dict[str, Any]:
        ep = self._endpoint_for(cell.cell_id)
        interactive_flag = "true" if cell.interactive else "false"
        live_url = f"/api/browser/cells/{cell.cell_id}/live?interactive={interactive_flag}&epoch={cell.epoch}"
        return cell.to_dict(cdp_url=ep["cdp_url"], live_view_url=live_url)

    def list_cells(self) -> dict[str, Any]:
        with self._lock:
            self._reap_disconnected_viewers_locked()
            ordered = [self._format_cell(self._cells[cid]) for cid in self._valid_ids if cid in self._cells]
            return {
                "max_concurrent_windows": self._max_windows,
                "active_count": len(ordered),
                "available_slots": [cid for cid in self._valid_ids if cid not in self._cells],
                "cells": ordered,
            }

    def get_cell(self, cell_id: str) -> dict[str, Any]:
        with self._lock:
            self._reap_disconnected_viewers_locked()
            cell = self._cells.get(cell_id)
            if cell is None:
                raise CellNotFoundError(f"Browser cell {cell_id!r} is not active.")
            return self._format_cell(cell)

    def get_upstream_api_url(self, cell_id: str) -> str:
        with self._lock:
            return self._endpoint_for(cell_id)["api_url"]

    def get_upstream_devtools_http_url(self, cell_id: str) -> str:
        with self._lock:
            endpoint = self._endpoint_for(cell_id)
            return endpoint.get("devtools_http_url") or devtools_http_url_from_cdp(endpoint["cdp_url"])

    def open_cell(
        self,
        *,
        cell_id: str | None = None,
        url: str = "about:blank",
        title: str = "",
        egress_slot: int | None = None,
    ) -> dict[str, Any]:
        validated_slot = validate_egress_slot(egress_slot) if egress_slot is not None else None
        with self._lock:
            self._reap_disconnected_viewers_locked()
            target_id: str | None = None

            if cell_id is not None:
                cell_id = cell_id.strip()
                if cell_id not in self._valid_ids:
                    raise ArbiterError(
                        f"Invalid cell_id {cell_id!r}; expected one of {', '.join(self._valid_ids)}."
                    )
                bound_slot = bound_egress_slot_for_cell(cell_id)
                if validated_slot is not None and validated_slot != bound_slot:
                    raise ArbiterError(
                        f"Cell {cell_id} is bound to egress slot {bound_slot} "
                        f"(:{EGRESS_SLOT_PORT_BASE + bound_slot}), not slot {validated_slot}. "
                        f"To switch this window's outbound node, call egress_select_slot(slot={bound_slot}, ...).",
                        details={
                            "error": "EGRESS_SLOT_MISMATCH",
                            "cell_id": cell_id,
                            "requested_slot": validated_slot,
                            "bound_slot": bound_slot,
                        },
                    )
                target_id = cell_id
            elif validated_slot is not None:
                matching = [
                    cid for cid in self._valid_ids if bound_egress_slot_for_cell(cid) == validated_slot
                ]
                if not matching:
                    raise ArbiterError(
                        f"No Chrome cell is bound to egress slot {validated_slot} "
                        f"(slots 6..{MAX_EGRESS_SLOTS} are reserved for app/standby egress).",
                        details={
                            "error": "EGRESS_SLOT_UNBOUND",
                            "requested_slot": validated_slot,
                        },
                    )
                target_id = next((cid for cid in matching if cid not in self._cells), matching[0])

            if target_id is not None and target_id in self._cells:
                cell = self._cells[target_id]
                if url and url != "about:blank":
                    cell.url = url
                if title:
                    cell.title = title
                cell.egress_slot = bound_egress_slot_for_cell(target_id)
                cell.updated_at = _utc_now_iso(self._wall_clock())
                self._persist_locked()
                out = self._format_cell(cell)
                out["created"] = False
                return out

            if len(self._cells) >= self._max_windows:
                active = [self._format_cell(self._cells[cid]) for cid in self._valid_ids if cid in self._cells]
                raise CapacityExceededError(
                    f"Maximum concurrent browser windows ({self._max_windows}) reached; close one before opening another.",
                    details={
                        "max_concurrent_windows": self._max_windows,
                        "active_count": len(active),
                        "active_cells": active,
                    },
                )

            if target_id is None:
                target_id = next(cid for cid in self._valid_ids if cid not in self._cells)
            effective_slot = bound_egress_slot_for_cell(target_id)
            next_epoch = self._high_water_epochs.get(target_id, 0) + 1
            self._high_water_epochs[target_id] = next_epoch
            now_iso = _utc_now_iso(self._wall_clock())
            cell = CellLease(
                cell_id=target_id,
                holder="AGENT",
                viewer_id=None,
                epoch=next_epoch,
                vault_filled_unsubmitted=False,
                url=url or "about:blank",
                title=title or "",
                egress_slot=effective_slot,
                active=True,
                opened_at=now_iso,
                updated_at=now_iso,
            )
            self._cells[target_id] = cell
            self._persist_locked()
            out = self._format_cell(cell)
            out["created"] = True
            return out

    def close_cell(
        self,
        cell_id: str,
        *,
        force: bool = False,
        expected_epoch: int | None = None,
    ) -> dict[str, Any]:
        with self._lock:
            self._reap_disconnected_viewers_locked()
            cell = self._cells.get(cell_id)
            if cell is None:
                raise CellNotFoundError(f"Browser cell {cell_id!r} is not active.")
            if expected_epoch is not None and cell.epoch != int(expected_epoch):
                raise StaleEpochError(
                    f"Stale epoch {expected_epoch} for close_cell on {cell_id}; current epoch is {cell.epoch}.",
                    details={"cell_id": cell_id, "expected_epoch": int(expected_epoch), "current_epoch": cell.epoch},
                )
            if cell.holder == "HUMAN" and not force:
                raise HumanHasControlError(
                    f"Human currently controls {cell_id} (epoch={cell.epoch}); agent cannot close cell without force.",
                    details={"cell_id": cell_id, "holder": cell.holder, "epoch": cell.epoch},
                )
            self._cells.pop(cell_id, None)
            self._high_water_epochs[cell_id] = max(self._high_water_epochs.get(cell_id, 0), cell.epoch)
            self._persist_locked()
            return {"closed": True, "cell_id": cell_id, "epoch": cell.epoch}

    def takeover(self, cell_id: str, *, viewer_id: str = "web-owner") -> dict[str, Any]:
        with self._lock:
            self._reap_disconnected_viewers_locked()
            cell = self._cells.get(cell_id)
            if cell is None:
                raise CellNotFoundError(f"Browser cell {cell_id!r} is not active.")
            cell.epoch += 1
            self._high_water_epochs[cell_id] = max(self._high_water_epochs.get(cell_id, 0), cell.epoch)
            cell.holder = "HUMAN"
            cell.viewer_id = (viewer_id or "web-owner").strip() or "web-owner"
            cell.viewer_disconnected_at = None
            cell.viewer_last_seen_at = self._clock()
            cell.updated_at = _utc_now_iso(self._wall_clock())
            self._persist_locked()
            return self._format_cell(cell)

    def handback(self, cell_id: str) -> dict[str, Any]:
        with self._lock:
            self._reap_disconnected_viewers_locked()
            cell = self._cells.get(cell_id)
            if cell is None:
                raise CellNotFoundError(f"Browser cell {cell_id!r} is not active.")
            cell.epoch += 1
            self._high_water_epochs[cell_id] = max(self._high_water_epochs.get(cell_id, 0), cell.epoch)
            cell.holder = "AGENT"
            cell.viewer_id = None
            cell.viewer_disconnected_at = None
            cell.viewer_last_seen_at = None
            cell.updated_at = _utc_now_iso(self._wall_clock())
            self._persist_locked()
            return self._format_cell(cell)

    def mark_viewer_disconnected(self, cell_id: str) -> dict[str, Any]:
        with self._lock:
            cell = self._cells.get(cell_id)
            if cell is None:
                raise CellNotFoundError(f"Browser cell {cell_id!r} is not active.")
            if cell.holder == "HUMAN" and cell.viewer_disconnected_at is None:
                cell.viewer_disconnected_at = self._clock()
            return self._format_cell(cell)

    def mark_viewer_heartbeat(self, cell_id: str) -> dict[str, Any]:
        with self._lock:
            self._reap_disconnected_viewers_locked()
            cell = self._cells.get(cell_id)
            if cell is None:
                raise CellNotFoundError(f"Browser cell {cell_id!r} is not active.")
            cell.viewer_disconnected_at = None
            if cell.holder == "HUMAN":
                cell.viewer_last_seen_at = self._clock()
            return self._format_cell(cell)

    def assert_agent_action(
        self,
        cell_id: str,
        *,
        epoch: int,
        action: str = "cdp",
        is_screenshot: bool = False,
    ) -> dict[str, Any]:
        """Fence every Agent CDP action and screenshot against holder, epoch, and blind-fill lock."""
        with self._lock:
            self._reap_disconnected_viewers_locked()
            cell = self._cells.get(cell_id)
            if cell is None:
                raise CellNotFoundError(f"Browser cell {cell_id!r} is not active.")
            if cell.holder == "HUMAN":
                raise HumanHasControlError(
                    f"Human currently controls {cell_id} (epoch={cell.epoch}); agent action {action!r} blocked.",
                    details={"cell_id": cell_id, "holder": cell.holder, "epoch": cell.epoch},
                )
            if int(epoch) != cell.epoch:
                raise StaleEpochError(
                    f"Stale lease epoch {epoch} for {cell_id}; current epoch is {cell.epoch}.",
                    details={"cell_id": cell_id, "expected_epoch": cell.epoch, "presented_epoch": int(epoch)},
                )
            if is_screenshot and cell.vault_filled_unsubmitted:
                raise ScreenshotBlockedError(
                    f"Raw screenshot blocked on {cell_id} while vault_filled_unsubmitted is true.",
                    details={"cell_id": cell_id, "vault_filled_unsubmitted": True, "epoch": cell.epoch},
                )
            return self._format_cell(cell)

    def set_vault_filled_state(self, cell_id: str, *, epoch: int, unsubmitted: bool) -> dict[str, Any]:
        with self._lock:
            self._reap_disconnected_viewers_locked()
            cell = self._cells.get(cell_id)
            if cell is None:
                raise CellNotFoundError(f"Browser cell {cell_id!r} is not active.")
            if cell.holder == "HUMAN":
                raise HumanHasControlError(
                    f"Human currently controls {cell_id}; cannot mutate blind-fill state.",
                    details={"cell_id": cell_id, "holder": cell.holder, "epoch": cell.epoch},
                )
            if int(epoch) != cell.epoch:
                raise StaleEpochError(
                    f"Stale lease epoch {epoch} for {cell_id}; current epoch is {cell.epoch}.",
                    details={"cell_id": cell_id, "expected_epoch": cell.epoch, "presented_epoch": int(epoch)},
                )
            cell.vault_filled_unsubmitted = bool(unsubmitted)
            cell.updated_at = _utc_now_iso(self._wall_clock())
            self._persist_locked()
            return self._format_cell(cell)

    def update_page_metadata(
        self,
        cell_id: str,
        *,
        epoch: int,
        url: str | None = None,
        title: str | None = None,
        clear_vault_filled_on_navigation: bool = True,
    ) -> dict[str, Any]:
        with self._lock:
            self._reap_disconnected_viewers_locked()
            cell = self._cells.get(cell_id)
            if cell is None:
                raise CellNotFoundError(f"Browser cell {cell_id!r} is not active.")
            if cell.holder == "HUMAN":
                raise HumanHasControlError(
                    f"Human currently controls {cell_id}; agent metadata update rejected.",
                    details={"cell_id": cell_id, "holder": cell.holder, "epoch": cell.epoch},
                )
            if int(epoch) != cell.epoch:
                raise StaleEpochError(
                    f"Stale lease epoch {epoch} for {cell_id}; current epoch is {cell.epoch}.",
                    details={"cell_id": cell_id, "expected_epoch": cell.epoch, "presented_epoch": int(epoch)},
                )
            if url is not None:
                new_url = str(url).strip() or "about:blank"
                if (
                    clear_vault_filled_on_navigation
                    and urllib.parse.urldefrag(new_url).url != urllib.parse.urldefrag(cell.url).url
                ):
                    cell.vault_filled_unsubmitted = False
                cell.url = new_url
            if title is not None:
                cell.title = str(title)
            cell.updated_at = _utc_now_iso(self._wall_clock())
            self._persist_locked()
            return self._format_cell(cell)

    def enforce_live_query_interactive(self, cell_id: str, raw_query: str) -> str:
        """Rewrite Steel Browser live-view query string so interactive matches authoritative lease."""
        with self._lock:
            self._reap_disconnected_viewers_locked()
            cell = self._cells.get(cell_id)
            if cell is None:
                raise CellNotFoundError(f"Browser cell {cell_id!r} is not active.")
            params = urllib.parse.parse_qsl(raw_query, keep_blank_values=True)
            filtered = [(k, v) for k, v in params if k.lower() not in ("interactive", "epoch")]
            filtered.append(("interactive", "true" if cell.interactive else "false"))
            return urllib.parse.urlencode(filtered)

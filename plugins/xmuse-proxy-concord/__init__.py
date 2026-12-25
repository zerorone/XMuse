"""XMuse Concord 10-slot Fail-Closed Egress Hermes plugin (stdlib-only JSON-RPC 2.0)."""

from __future__ import annotations

import json
from typing import Any, Callable

from .rpc_client import (
    DEFAULT_EGRESS_PORT,
    FORBIDDEN_SLOT_NODES,
    MAX_EGRESS_SLOTS,
    SLOT_PORT_BASE,
    ConcordRpcClient,
    ConcordRpcError,
    resolve_concord_rpc_secret,
    resolve_concord_rpc_url,
)

ALLOWED_TOOL_NAMES = frozenset(
    {
        "egress_list_slots",
        "egress_select_slot",
        "egress_probe_ip",
    }
)


class XMuseEgressController:
    """High-level controller exposing safe 10-slot egress inspection, switching, and probing."""

    def __init__(self, *, rpc_client: ConcordRpcClient | None = None) -> None:
        self._rpc = rpc_client if rpc_client is not None else ConcordRpcClient()

    def list_slots(self) -> dict[str, Any]:
        return self._rpc.list_groups()

    def select_slot(self, slot: int, node: str, *, probe: bool = True) -> dict[str, Any]:
        return self._rpc.switch_slot(int(slot), str(node), probe=bool(probe))

    def probe_ip(self, slot: int = 0) -> dict[str, Any]:
        return self._rpc.probe_outbound_ip(int(slot))


def _wrap_tool(fn: Callable[[dict[str, Any]], dict[str, Any]]) -> Callable[..., str]:
    def _handler(args: dict[str, Any], **_: Any) -> str:
        try:
            res = fn(args or {})
            return json.dumps(res, ensure_ascii=False)
        except ConcordRpcError as exc:
            return json.dumps(exc.to_dict(), ensure_ascii=False)
        except Exception as exc:
            return json.dumps(
                {"error": type(exc).__name__, "message": str(exc)},
                ensure_ascii=False,
            )

    return _handler


def register(ctx: Any, *, controller: XMuseEgressController | None = None) -> None:
    """Hermes plugin entry point registering Concord egress status/switch/probe tools."""
    ctrl = controller if controller is not None else XMuseEgressController()
    if not hasattr(ctx, "register_tool"):
        return

    tool_specs: list[tuple[str, dict[str, Any], Callable[[dict[str, Any]], dict[str, Any]]]] = [
        (
            "egress_list_slots",
            {
                "name": "egress_list_slots",
                "description": (
                    "List Concord default DIRECT egress (17890) and all 10 Fail-Closed proxy slots "
                    "(18001..18010), their active nodes, bound Chrome cells, and available subscription nodes."
                ),
                "parameters": {"type": "object", "properties": {}, "required": []},
            },
            lambda _: ctrl.list_slots(),
        ),
        (
            "egress_select_slot",
            {
                "name": "egress_select_slot",
                "description": (
                    "Switch one Concord egress slot (1..10) to a subscription node or REJECT without "
                    "reloading the gateway, close only stale connections on that slot, and probe its new IP. "
                    "DIRECT and PASS are strictly forbidden on slots."
                ),
                "parameters": {
                    "type": "object",
                    "properties": {
                        "slot": {
                            "type": "integer",
                            "minimum": 1,
                            "maximum": MAX_EGRESS_SLOTS,
                            "description": "Target egress slot 1..10 (1..5 map to Chrome cell-01..05)",
                        },
                        "node": {
                            "type": "string",
                            "description": "Exact subscription node name, or 'REJECT' to block the slot",
                        },
                        "probe": {
                            "type": "boolean",
                            "description": "Whether to probe outbound IP after switching (default true)",
                        },
                    },
                    "required": ["slot", "node"],
                },
            },
            lambda a: ctrl.select_slot(
                int(a["slot"]),
                str(a["node"]),
                probe=bool(a.get("probe", True)),
            ),
        ),
        (
            "egress_probe_ip",
            {
                "name": "egress_probe_ip",
                "description": (
                    "Probe live outbound IP and latency (ms) through default-egress (slot=0, port 17890) "
                    "or a specific Fail-Closed egress slot (slot=1..10, ports 18001..18010)."
                ),
                "parameters": {
                    "type": "object",
                    "properties": {
                        "slot": {
                            "type": "integer",
                            "minimum": 0,
                            "maximum": MAX_EGRESS_SLOTS,
                            "description": "0 for default DIRECT (17890), or 1..10 for win-slot-01..10",
                        }
                    },
                    "required": [],
                },
            },
            lambda a: ctrl.probe_ip(int(a.get("slot", 0))),
        ),
    ]

    for name, schema, fn in tool_specs:
        assert name in ALLOWED_TOOL_NAMES
        ctx.register_tool(
            name=name,
            toolset="xmuse-proxy-concord",
            schema=schema,
            handler=_wrap_tool(fn),
        )


__all__ = [
    "ALLOWED_TOOL_NAMES",
    "ConcordRpcClient",
    "ConcordRpcError",
    "DEFAULT_EGRESS_PORT",
    "FORBIDDEN_SLOT_NODES",
    "MAX_EGRESS_SLOTS",
    "SLOT_PORT_BASE",
    "XMuseEgressController",
    "register",
    "resolve_concord_rpc_secret",
    "resolve_concord_rpc_url",
]

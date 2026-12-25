"""Transient CSS masking and pruned-tool surface guards for XMuse 5-Cell browser plugin."""

from __future__ import annotations

SENSITIVE_MASK_STYLE_ID = "xmuse-sensitive-mask-style"

# Covers password inputs, OTP/2FA one-time-code fields, and payment card fields before any screenshot.
SENSITIVE_INPUT_SELECTORS: tuple[str, ...] = (
    'input[type="password"]',
    'input[autocomplete*="one-time-code" i]',
    'input[autocomplete*="cc-" i]',
    'input[name*="otp" i]',
    'input[name*="totp" i]',
    'input[name*="card" i][name*="number" i]',
    'input[name*="cvv" i]',
    'input[name*="cvc" i]',
    'input[data-xmuse-blind-filled="true"]',
)

SENSITIVE_MASK_CSS = (
    ",\n".join(SENSITIVE_INPUT_SELECTORS)
    + " {\n"
    + "  color: transparent !important;\n"
    + "  text-shadow: 0 0 12px rgba(24, 29, 25, 0.95) !important;\n"
    + "  -webkit-text-security: disc !important;\n"
    + "  background-color: #181D19 !important;\n"
    + "  caret-color: transparent !important;\n"
    + "}\n"
)

# Forbidden raw browser primitives that must NEVER be exposed on the Agent tool surface (I2/I3).
FORBIDDEN_TOOL_NAMES: frozenset[str] = frozenset(
    {
        "get_cookies",
        "browser_get_cookies",
        "get_storage",
        "get_local_storage",
        "get_session_storage",
        "evaluate",
        "browser_evaluate",
        "eval_js",
    }
)

ALLOWED_TOOL_NAMES: frozenset[str] = frozenset(
    {
        "browser_open_cell",
        "browser_list_cells",
        "browser_close_cell",
        "browser_navigate",
        "browser_click",
        "browser_type",
        "browser_snapshot",
        "browser_screenshot",
        "browser_blind_fill",
    }
)

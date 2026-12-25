"""Total-function 3-state approval FSM for XMuse Credential Card Vault (spec.md §2.3)."""

from __future__ import annotations

from enum import Enum


class VaultApprovalState(str, Enum):
    REQUESTED = "REQUESTED"
    AWAITING_USER = "AWAITING_USER"
    APPROVED_ONCE = "APPROVED_ONCE"
    APPROVED_PERMANENT = "APPROVED_PERMANENT"
    DENIED = "DENIED"


class VaultApprovalEvent(str, Enum):
    MATCHED_ACTIVE_PERMANENT_GRANT = "matched_active_permanent_grant"
    UNATTENDED_CRON_WITHOUT_GRANT = "unattended_cron_without_grant"
    NO_GRANT_AND_INTERACTIVE = "no_grant_and_interactive"
    USER_CLICK_ONCE = "user_click_once"
    USER_CLICK_PERMANENT = "user_click_permanent"
    USER_CLICK_DENY = "user_click_deny"
    TIMEOUT_OR_TRANSPORT_ERROR = "timeout_or_transport_error"


class InvalidVaultTransitionError(ValueError):
    """Raised whenever an illegal `(state, event)` pair is attempted."""


# Single source of truth transition table (spec.md §2.3).
TRANSITIONS: dict[tuple[VaultApprovalState, VaultApprovalEvent], VaultApprovalState] = {
    (
        VaultApprovalState.REQUESTED,
        VaultApprovalEvent.MATCHED_ACTIVE_PERMANENT_GRANT,
    ): VaultApprovalState.APPROVED_PERMANENT,
    (
        VaultApprovalState.REQUESTED,
        VaultApprovalEvent.UNATTENDED_CRON_WITHOUT_GRANT,
    ): VaultApprovalState.DENIED,
    (
        VaultApprovalState.REQUESTED,
        VaultApprovalEvent.NO_GRANT_AND_INTERACTIVE,
    ): VaultApprovalState.AWAITING_USER,
    (
        VaultApprovalState.AWAITING_USER,
        VaultApprovalEvent.USER_CLICK_ONCE,
    ): VaultApprovalState.APPROVED_ONCE,
    (
        VaultApprovalState.AWAITING_USER,
        VaultApprovalEvent.USER_CLICK_PERMANENT,
    ): VaultApprovalState.APPROVED_PERMANENT,
    (
        VaultApprovalState.AWAITING_USER,
        VaultApprovalEvent.USER_CLICK_DENY,
    ): VaultApprovalState.DENIED,
    (
        VaultApprovalState.AWAITING_USER,
        VaultApprovalEvent.TIMEOUT_OR_TRANSPORT_ERROR,
    ): VaultApprovalState.DENIED,
}

USER_DECISION_TO_EVENT: dict[str, VaultApprovalEvent] = {
    "once": VaultApprovalEvent.USER_CLICK_ONCE,
    "permanent": VaultApprovalEvent.USER_CLICK_PERMANENT,
    "deny": VaultApprovalEvent.USER_CLICK_DENY,
}

STATE_TO_AUDIT_DECISION: dict[tuple[VaultApprovalState, VaultApprovalEvent], str] = {
    (
        VaultApprovalState.APPROVED_PERMANENT,
        VaultApprovalEvent.MATCHED_ACTIVE_PERMANENT_GRANT,
    ): "auto_permanent",
    (
        VaultApprovalState.DENIED,
        VaultApprovalEvent.UNATTENDED_CRON_WITHOUT_GRANT,
    ): "cron_denied",
    (
        VaultApprovalState.APPROVED_ONCE,
        VaultApprovalEvent.USER_CLICK_ONCE,
    ): "once",
    (
        VaultApprovalState.APPROVED_PERMANENT,
        VaultApprovalEvent.USER_CLICK_PERMANENT,
    ): "permanent",
    (
        VaultApprovalState.DENIED,
        VaultApprovalEvent.USER_CLICK_DENY,
    ): "deny",
    (
        VaultApprovalState.DENIED,
        VaultApprovalEvent.TIMEOUT_OR_TRANSPORT_ERROR,
    ): "timeout",
}


def transition(
    state: VaultApprovalState, event: VaultApprovalEvent
) -> VaultApprovalState:
    """Apply one total-function state transition; any unlisted pair raises InvalidVaultTransitionError."""
    if not isinstance(state, VaultApprovalState) or not isinstance(event, VaultApprovalEvent):
        raise InvalidVaultTransitionError(f"invalid state/event types: {state!r}, {event!r}")
    next_state = TRANSITIONS.get((state, event))
    if next_state is None:
        raise InvalidVaultTransitionError(
            f"illegal vault approval transition: ({state.value}, {event.value})"
        )
    return next_state


def audit_decision_for(next_state: VaultApprovalState, event: VaultApprovalEvent) -> str:
    decision = STATE_TO_AUDIT_DECISION.get((next_state, event))
    if decision is None:
        raise InvalidVaultTransitionError(
            f"no audit decision for non-terminal transition: ({next_state.value}, {event.value})"
        )
    return decision

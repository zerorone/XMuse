"""Out-of-band 3-state approval broker with 120s timeout, 60s single-use lease, and audit logging."""

from __future__ import annotations

import secrets
import threading
import time
from dataclasses import dataclass
from datetime import datetime, timezone
from typing import Any, Callable

from .crypto import extract_origin, url_matches_any_pattern
from .fsm import (
    USER_DECISION_TO_EVENT,
    InvalidVaultTransitionError,
    VaultApprovalEvent,
    VaultApprovalState,
    audit_decision_for,
    transition,
)
from .store import CredentialCardMeta, VaultStore

DEFAULT_APPROVAL_TIMEOUT_S = 120.0
DEFAULT_LEASE_TTL_S = 60.0

# Exact 3-state user-facing choices (spec.md §2.3).
APPROVAL_BUTTONS: tuple[dict[str, str], ...] = (
    {"decision": "once", "label": "授权（本次）"},
    {"decision": "permanent", "label": "一次点击永久授权"},
    {"decision": "deny", "label": "拒绝"},
)


class VaultApprovalDeniedError(PermissionError):
    """Structured fail-closed denial returned to callers; Agent MUST NOT retry blindly."""

    def __init__(self, reason: str, message: str, *, card_id: str = "", origin: str = "") -> None:
        super().__init__(message)
        self.reason = reason
        self.card_id = card_id
        self.origin = origin

    def to_dict(self) -> dict[str, Any]:
        return {
            "error": "vault_approval_denied",
            "reason": self.reason,
            "message": str(self),
            "retryable": False,
        }


class VaultLeaseError(PermissionError):
    """Raised when a short-lived execution lease is expired, missing, mismatched, or already consumed."""


@dataclass
class ExecutionLease:
    lease_id: str
    card_id: str
    origin: str
    action: str
    grant_mode: str  # "once" | "permanent"
    expires_at_mono: float
    consumed: bool = False


@dataclass
class PendingApproval:
    approval_id: str
    card_id: str
    card_name: str
    card_kind: str
    origin: str
    action: str
    cell_id: str | None
    state: VaultApprovalState
    created_at_iso: str
    created_at_mono: float
    expires_at_mono: float
    timeout_s: float
    event: threading.Event
    final_decision: str | None = None
    final_event: VaultApprovalEvent | None = None
    final_outcome: str | None = None
    lease: ExecutionLease | None = None

    def to_public_dict(self) -> dict[str, Any]:
        remaining = max(0.0, self.expires_at_mono - time.monotonic())
        return {
            "approval_id": self.approval_id,
            "card_id": self.card_id,
            "card_name": self.card_name,
            "card_kind": self.card_kind,
            "origin": self.origin,
            "action": self.action,
            "cell_id": self.cell_id,
            "state": self.state.value,
            "created_at": self.created_at_iso,
            "remaining_seconds": round(remaining, 1),
            "buttons": list(APPROVAL_BUTTONS),
        }


class ApprovalBroker:
    """Single-writer out-of-band 3-state approval coordinator."""

    def __init__(
        self,
        store: VaultStore,
        *,
        approval_timeout_s: float = DEFAULT_APPROVAL_TIMEOUT_S,
        lease_ttl_s: float = DEFAULT_LEASE_TTL_S,
        on_pending: Callable[[dict[str, Any]], None] | None = None,
        on_cron_denied: Callable[[dict[str, Any]], None] | None = None,
    ) -> None:
        self.store = store
        self.approval_timeout_s = max(0.05, float(approval_timeout_s))
        self.lease_ttl_s = max(0.05, float(lease_ttl_s))
        self._on_pending = on_pending
        self._on_cron_denied = on_cron_denied
        self._lock = threading.Lock()
        self._pending: dict[str, PendingApproval] = {}
        self._leases: dict[str, ExecutionLease] = {}

    def request_lease(
        self,
        *,
        card_id: str,
        target_url: str,
        action: str,
        is_cron: bool = False,
        cell_id: str | None = None,
        timeout_s: float | None = None,
    ) -> ExecutionLease:
        """Run the full 3-state approval FSM and return a 60s execution lease or fail closed."""
        started = time.monotonic()
        card = self.store.get_card_meta(card_id)
        if card is None:
            raise VaultApprovalDeniedError(
                "card_not_found",
                f"Credential card {card_id!r} does not exist.",
                card_id=card_id,
            )

        origin = extract_origin(target_url)
        if not url_matches_any_pattern(target_url, card.origin_patterns):
            self.store.record_audit(
                card_id=card_id,
                origin=origin,
                action=action,
                cell_id=cell_id,
                decision="deny",
                outcome="origin_mismatch",
                latency_ms=int((time.monotonic() - started) * 1000),
            )
            raise VaultApprovalDeniedError(
                "origin_mismatch",
                f"Target origin {origin!r} is not allowed by card {card.name!r}. Do not retry.",
                card_id=card_id,
                origin=origin,
            )

        state = VaultApprovalState.REQUESTED

        # Fast-path 1: active permanent grant bound strictly to (card_id, origin, action).
        if self.store.find_active_grant(card_id, origin, action) is not None:
            evt = VaultApprovalEvent.MATCHED_ACTIVE_PERMANENT_GRANT
            next_state = transition(state, evt)
            lease = self._issue_lease(
                card_id=card_id, origin=origin, action=action, grant_mode="permanent"
            )
            self.store.record_audit(
                card_id=card_id,
                origin=origin,
                action=action,
                cell_id=cell_id,
                decision=audit_decision_for(next_state, evt),
                outcome="approved_permanent_grant",
                latency_ms=int((time.monotonic() - started) * 1000),
            )
            return lease

        # Fast-path 2: unattended Cron without permanent grant MUST fail closed immediately.
        if is_cron:
            evt = VaultApprovalEvent.UNATTENDED_CRON_WITHOUT_GRANT
            next_state = transition(state, evt)
            self.store.record_audit(
                card_id=card_id,
                origin=origin,
                action=action,
                cell_id=cell_id,
                decision=audit_decision_for(next_state, evt),
                outcome="cron_denied_fail_closed",
                latency_ms=int((time.monotonic() - started) * 1000),
            )
            if self._on_cron_denied is not None:
                try:
                    self._on_cron_denied(
                        {
                            "card_id": card_id,
                            "card_name": card.name,
                            "origin": origin,
                            "action": action,
                            "reason": "cron_denied",
                        }
                    )
                except Exception:
                    pass
            raise VaultApprovalDeniedError(
                "cron_denied",
                f"Unattended Cron task denied for card {card.name!r} on {origin} (no active permanent grant).",
                card_id=card_id,
                origin=origin,
            )

        # Interactive path: REQUESTED -> AWAITING_USER.
        effective_timeout = self.approval_timeout_s if timeout_s is None else max(0.05, float(timeout_s))
        pending = self._register_pending(
            card=card,
            origin=origin,
            action=action,
            cell_id=cell_id,
            timeout_s=effective_timeout,
        )

        # Notify out-of-band surfaces (e.g. optional QQ reminder); transport errors must fail closed.
        if self._on_pending is not None:
            try:
                self._on_pending(pending.to_public_dict())
            except Exception:
                self._resolve_timeout_or_error(pending, outcome="transport_error")
                return self._finalize_waiter_result(pending, card_name=card.name, card_id=card_id, origin=origin, timeout_s=effective_timeout)

        # Wait up to 120s for owner click in Web console.
        signaled = pending.event.wait(timeout=effective_timeout)
        if not signaled:
            self._resolve_timeout_or_error(pending, outcome="timeout")

        return self._finalize_waiter_result(
            pending, card_name=card.name, card_id=card_id, origin=origin, timeout_s=effective_timeout
        )

    def _finalize_waiter_result(
        self,
        pending: PendingApproval,
        *,
        card_name: str,
        card_id: str,
        origin: str,
        timeout_s: float,
    ) -> ExecutionLease:
        """Single source of truth for waiter return/error so waiter, DB, and UI never diverge."""
        with self._lock:
            final_state = pending.state
            lease = pending.lease
            outcome = pending.final_outcome or "user_denied"

        if final_state in (VaultApprovalState.APPROVED_ONCE, VaultApprovalState.APPROVED_PERMANENT) and lease is not None:
            return lease

        if outcome == "transport_error":
            raise VaultApprovalDeniedError(
                "transport_error",
                f"Approval notification failed for card {card_name!r}; failing closed.",
                card_id=card_id,
                origin=origin,
            )
        if outcome == "timeout":
            raise VaultApprovalDeniedError(
                "timeout",
                f"Approval timed out after {timeout_s:.0f}s for card {card_name!r}; failing closed.",
                card_id=card_id,
                origin=origin,
            )
        raise VaultApprovalDeniedError(
            "user_denied",
            f"Owner denied credential access for card {card_name!r} on {origin}. Do not retry.",
            card_id=card_id,
            origin=origin,
        )

    def list_pending(self) -> list[dict[str, Any]]:
        now = time.monotonic()
        with self._lock:
            items = [
                p.to_public_dict()
                for p in self._pending.values()
                if p.state == VaultApprovalState.AWAITING_USER and p.expires_at_mono > now
            ]
        return items

    def decide(self, approval_id: str, decision: str, *, actor: str = "owner") -> dict[str, Any]:
        """Apply owner's 3-state decision (`once` | `permanent` | `deny`) atomically."""
        evt = USER_DECISION_TO_EVENT.get(decision)
        if evt is None:
            raise InvalidVaultTransitionError(
                f"invalid decision {decision!r}; must be one of ('once', 'permanent', 'deny')"
            )

        with self._lock:
            pending = self._pending.get(approval_id)
            if pending is None:
                raise KeyError(f"approval request {approval_id!r} not found or already closed")
            if time.monotonic() > pending.expires_at_mono and pending.state == VaultApprovalState.AWAITING_USER:
                self._finalize_locked(
                    pending,
                    VaultApprovalEvent.TIMEOUT_OR_TRANSPORT_ERROR,
                    outcome="timeout",
                )
                raise InvalidVaultTransitionError(f"approval request {approval_id!r} already expired")

            next_state = transition(pending.state, evt)
            latency_ms = int((time.monotonic() - pending.created_at_mono) * 1000)
            audit_decision = audit_decision_for(next_state, evt)

            lease: ExecutionLease | None = None
            grant_id: str | None = None
            if next_state == VaultApprovalState.APPROVED_PERMANENT:
                grant, _ = self.store.grant_permanent_with_audit(
                    card_id=pending.card_id,
                    origin=pending.origin,
                    action=pending.action,
                    created_by=actor,
                    decision=audit_decision,
                    outcome="approved_permanent",
                    latency_ms=latency_ms,
                    cell_id=pending.cell_id,
                )
                grant_id = grant.grant_id
                lease = self._issue_lease_locked(
                    card_id=pending.card_id,
                    origin=pending.origin,
                    action=pending.action,
                    grant_mode="permanent",
                )
            elif next_state == VaultApprovalState.APPROVED_ONCE:
                self.store.record_audit(
                    card_id=pending.card_id,
                    origin=pending.origin,
                    action=pending.action,
                    cell_id=pending.cell_id,
                    decision=audit_decision,
                    outcome="approved_once",
                    latency_ms=latency_ms,
                )
                lease = self._issue_lease_locked(
                    card_id=pending.card_id,
                    origin=pending.origin,
                    action=pending.action,
                    grant_mode="once",
                )
            else:
                self.store.record_audit(
                    card_id=pending.card_id,
                    origin=pending.origin,
                    action=pending.action,
                    cell_id=pending.cell_id,
                    decision=audit_decision,
                    outcome="user_denied",
                    latency_ms=latency_ms,
                )

            # Mutate in-memory state and wake waiting caller only after DB persistence succeeds.
            pending.state = next_state
            pending.final_decision = decision
            pending.final_event = evt
            pending.final_outcome = (
                "approved_permanent"
                if next_state == VaultApprovalState.APPROVED_PERMANENT
                else ("approved_once" if next_state == VaultApprovalState.APPROVED_ONCE else "user_denied")
            )
            pending.lease = lease
            self._pending.pop(approval_id, None)
            pending.event.set()
            return {
                "approval_id": approval_id,
                "state": next_state.value,
                "decision": decision,
                "grant_id": grant_id,
            }

    def consume_lease(
        self,
        lease_id: str,
        *,
        card_id: str,
        origin: str,
        action: str,
    ) -> ExecutionLease:
        """Atomically verify and consume a 60s execution lease (`once` leases burn on first use)."""
        now = time.monotonic()
        with self._lock:
            self._purge_expired_leases_locked(now)
            lease = self._leases.get(lease_id)
            if lease is None:
                raise VaultLeaseError("execution lease missing, expired, or already consumed")
            if lease.consumed or now > lease.expires_at_mono:
                self._leases.pop(lease_id, None)
                raise VaultLeaseError("execution lease expired or already consumed")
            if lease.card_id != card_id or lease.origin != origin or lease.action != action:
                raise VaultLeaseError("execution lease scope mismatch")
            # Atomic single-use burn for `once` (and destroy immediately after use per spec.md §2.3).
            lease.consumed = True
            self._leases.pop(lease_id, None)
            return lease

    def _register_pending(
        self,
        *,
        card: CredentialCardMeta,
        origin: str,
        action: str,
        cell_id: str | None,
        timeout_s: float,
    ) -> PendingApproval:
        next_state = transition(
            VaultApprovalState.REQUESTED,
            VaultApprovalEvent.NO_GRANT_AND_INTERACTIVE,
        )
        now_mono = time.monotonic()
        approval_id = f"apr_{secrets.token_hex(12)}"
        pending = PendingApproval(
            approval_id=approval_id,
            card_id=card.card_id,
            card_name=card.name,
            card_kind=card.kind,
            origin=origin,
            action=action,
            cell_id=cell_id,
            state=next_state,
            created_at_iso=datetime.now(timezone.utc).isoformat(),
            created_at_mono=now_mono,
            expires_at_mono=now_mono + timeout_s,
            timeout_s=timeout_s,
            event=threading.Event(),
        )
        with self._lock:
            self._pending[approval_id] = pending
        return pending

    def _resolve_timeout_or_error(self, pending: PendingApproval, *, outcome: str) -> None:
        with self._lock:
            if pending.state == VaultApprovalState.AWAITING_USER:
                self._finalize_locked(
                    pending,
                    VaultApprovalEvent.TIMEOUT_OR_TRANSPORT_ERROR,
                    outcome=outcome,
                )

    def _finalize_locked(
        self, pending: PendingApproval, evt: VaultApprovalEvent, *, outcome: str
    ) -> None:
        next_state = transition(pending.state, evt)
        pending.state = next_state
        pending.final_event = evt
        pending.final_outcome = outcome
        pending.lease = None
        self._pending.pop(pending.approval_id, None)
        latency_ms = int((time.monotonic() - pending.created_at_mono) * 1000)
        self.store.record_audit(
            card_id=pending.card_id,
            origin=pending.origin,
            action=pending.action,
            cell_id=pending.cell_id,
            decision=audit_decision_for(next_state, evt),
            outcome=outcome,
            latency_ms=latency_ms,
        )
        pending.event.set()

    def _issue_lease(
        self, *, card_id: str, origin: str, action: str, grant_mode: str
    ) -> ExecutionLease:
        with self._lock:
            return self._issue_lease_locked(
                card_id=card_id, origin=origin, action=action, grant_mode=grant_mode
            )

    def _issue_lease_locked(
        self, *, card_id: str, origin: str, action: str, grant_mode: str
    ) -> ExecutionLease:
        now = time.monotonic()
        self._purge_expired_leases_locked(now)
        lease = ExecutionLease(
            lease_id=f"lease_{secrets.token_hex(12)}",
            card_id=card_id,
            origin=origin,
            action=action,
            grant_mode=grant_mode,
            expires_at_mono=now + self.lease_ttl_s,
        )
        self._leases[lease.lease_id] = lease
        return lease

    def _purge_expired_leases_locked(self, now: float) -> None:
        expired = [lid for lid, ls in self._leases.items() if ls.consumed or now > ls.expires_at_mono]
        for lid in expired:
            self._leases.pop(lid, None)

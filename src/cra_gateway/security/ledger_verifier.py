from __future__ import annotations

from pydantic import BaseModel

from cra_gateway.db import GENESIS_HASH, compute_entry_hash
from cra_gateway.schemas import AuditLedgerEntry


class ChainVerificationReport(BaseModel):
    valid: bool
    checked_entries: int
    head_hash: str
    broken_at_seq: int | None = None
    reason: str = ""


def verify_audit_chain(entries: list[tuple[int, AuditLedgerEntry]]) -> ChainVerificationReport:
    expected_prev = GENESIS_HASH
    head_hash = GENESIS_HASH

    for seq, entry in entries:
        if entry.prev_hash != expected_prev:
            return ChainVerificationReport(
                valid=False,
                checked_entries=seq,
                head_hash=head_hash,
                broken_at_seq=seq,
                reason=(
                    f"Broken prev_hash link at seq={seq}: "
                    f"expected {expected_prev[:12]}..., got {entry.prev_hash[:12]}..."
                ),
            )

        recomputed = compute_entry_hash(
            prev_hash=entry.prev_hash,
            entry_id=entry.id,
            task_id=entry.task_id,
            agent_sub=entry.agent_sub,
            route_path=entry.route_path,
            decision=entry.decision,
            tokens_used=entry.tokens_used,
            cost_usd=entry.cost_usd,
            created_at=entry.created_at,
        )
        if entry.entry_hash != recomputed:
            return ChainVerificationReport(
                valid=False,
                checked_entries=seq,
                head_hash=head_hash,
                broken_at_seq=seq,
                reason=f"Payload digest mismatch at seq={seq}: record modified after insertion.",
            )

        expected_prev = entry.entry_hash
        head_hash = entry.entry_hash

    return ChainVerificationReport(
        valid=True,
        checked_entries=len(entries),
        head_hash=head_hash,
    )
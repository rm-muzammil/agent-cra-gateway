from __future__ import annotations

import hashlib
import json
from datetime import UTC, datetime
from typing import Protocol
from uuid import UUID, uuid4

import asyncpg

from cra_gateway.schemas import (
    ApprovalStatus,
    AuditLedgerEntry,
    GatewayDecision,
    HitlApprovalRecord,
)

GENESIS_HASH = "0" * 64


def compute_entry_hash(
    prev_hash: str,
    entry_id: UUID,
    task_id: str,
    agent_sub: str,
    route_path: str,
    decision: GatewayDecision,
    tokens_used: int,
    cost_usd: float,
    created_at: datetime,
) -> str:
    canonical = json.dumps(
        {
            "prev_hash": prev_hash,
            "id": str(entry_id),
            "task_id": task_id,
            "agent_sub": agent_sub,
            "route_path": route_path,
            "decision": decision.value,
            "tokens_used": tokens_used,
            "cost_usd": round(cost_usd, 8),
            "created_at": created_at.astimezone(UTC).isoformat(),
        },
        sort_keys=True,
        separators=(",", ":"),
    ).encode("utf-8")
    return hashlib.sha256(canonical).hexdigest()


async def create_db_pool(database_url: str, min_size: int = 2, max_size: int = 10) -> asyncpg.Pool:
    return await asyncpg.create_pool(dsn=database_url, min_size=min_size, max_size=max_size)


class GatewayStore(Protocol):
    async def create_approval(self, record: HitlApprovalRecord) -> HitlApprovalRecord: ...
    async def get_approval(self, approval_id: UUID) -> HitlApprovalRecord | None: ...
    async def decide_approval(
        self,
        approval_id: UUID,
        status: ApprovalStatus,
        reviewer: str,
        reason: str,
    ) -> HitlApprovalRecord | None: ...
    async def mark_approval_consumed(self, approval_id: UUID) -> None: ...
    async def append_audit(
        self,
        task_id: str,
        agent_sub: str,
        route_path: str,
        decision: GatewayDecision,
        redacted_categories: list[str],
        tokens_used: int,
        cost_usd: float,
        latency_ms: float,
    ) -> AuditLedgerEntry: ...
    async def fetch_audit_chain(self, limit: int = 5000) -> list[tuple[int, AuditLedgerEntry]]: ...


class PostgresGatewayStore:
    def __init__(self, pool: asyncpg.Pool) -> None:
        self._pool = pool

    async def create_approval(self, record: HitlApprovalRecord) -> HitlApprovalRecord:
        async with self._pool.acquire() as conn:
            await conn.execute(
                """
                INSERT INTO hitl_approvals (
                    id, task_id, agent_sub, method, route_path,
                    redacted_payload, payload_sha256, status, created_at
                )
                VALUES ($1, $2, $3, $4, $5, $6::jsonb, $7, $8, $9)
                """,
                record.id,
                record.task_id,
                record.agent_sub,
                record.method,
                record.route_path,
                json.dumps(record.redacted_payload, default=str),
                record.payload_sha256,
                record.status.value,
                record.created_at,
            )
        return record

    async def get_approval(self, approval_id: UUID) -> HitlApprovalRecord | None:
        async with self._pool.acquire() as conn:
            row = await conn.fetchrow(
                """
                SELECT id, task_id, agent_sub, method, route_path,
                       redacted_payload, payload_sha256, status,
                       reviewer, decision_reason, created_at, decided_at
                FROM hitl_approvals
                WHERE id = $1
                """,
                approval_id,
            )
        if row is None:
            return None
        raw_payload = (
            json.loads(row["redacted_payload"])
            if isinstance(row["redacted_payload"], str)
            else dict(row["redacted_payload"])
        )
        return HitlApprovalRecord(
            id=row["id"],
            task_id=row["task_id"],
            agent_sub=row["agent_sub"],
            method=row["method"],
            route_path=row["route_path"],
            redacted_payload=raw_payload,
            payload_sha256=row["payload_sha256"],
            status=ApprovalStatus(row["status"]),
            reviewer=row["reviewer"],
            decision_reason=row["decision_reason"],
            created_at=row["created_at"],
            decided_at=row["decided_at"],
        )

    async def decide_approval(
        self,
        approval_id: UUID,
        status: ApprovalStatus,
        reviewer: str,
        reason: str,
    ) -> HitlApprovalRecord | None:
        now = datetime.now(UTC)
        async with self._pool.acquire() as conn:
            await conn.execute(
                """
                UPDATE hitl_approvals
                SET status = $2, reviewer = $3, decision_reason = $4, decided_at = $5
                WHERE id = $1 AND status = 'pending'
                """,
                approval_id,
                status.value,
                reviewer,
                reason,
                now,
            )
        return await self.get_approval(approval_id)

    async def mark_approval_consumed(self, approval_id: UUID) -> None:
        async with self._pool.acquire() as conn:
            await conn.execute(
                "UPDATE hitl_approvals SET status = 'consumed' WHERE id = $1",
                approval_id,
            )

    async def append_audit(
        self,
        task_id: str,
        agent_sub: str,
        route_path: str,
        decision: GatewayDecision,
        redacted_categories: list[str],
        tokens_used: int,
        cost_usd: float,
        latency_ms: float,
    ) -> AuditLedgerEntry:
        entry_id = uuid4()
        now = datetime.now(UTC)

        async with self._pool.acquire() as conn, conn.transaction():
            await conn.execute("LOCK TABLE cra_audit_ledger IN EXCLUSIVE MODE")
            prev_row = await conn.fetchrow(
                "SELECT entry_hash FROM cra_audit_ledger ORDER BY seq DESC LIMIT 1"
            )
            prev_hash = str(prev_row["entry_hash"]) if prev_row else GENESIS_HASH
            entry_hash = compute_entry_hash(
                prev_hash=prev_hash,
                entry_id=entry_id,
                task_id=task_id,
                agent_sub=agent_sub,
                route_path=route_path,
                decision=decision,
                tokens_used=tokens_used,
                cost_usd=cost_usd,
                created_at=now,
            )
            await conn.execute(
                """
                INSERT INTO cra_audit_ledger (
                    id, task_id, agent_sub, route_path, decision,
                    redacted_categories, tokens_used, cost_usd, latency_ms,
                    prev_hash, entry_hash, created_at
                )
                VALUES ($1, $2, $3, $4, $5, $6, $7, $8, $9, $10, $11, $12)
                """,
                entry_id,
                task_id,
                agent_sub,
                route_path,
                decision.value,
                redacted_categories,
                tokens_used,
                cost_usd,
                latency_ms,
                prev_hash,
                entry_hash,
                now,
            )

        return AuditLedgerEntry(
            id=entry_id,
            task_id=task_id,
            agent_sub=agent_sub,
            route_path=route_path,
            decision=decision,
            redacted_categories=redacted_categories,
            tokens_used=tokens_used,
            cost_usd=cost_usd,
            latency_ms=latency_ms,
            prev_hash=prev_hash,
            entry_hash=entry_hash,
            created_at=now,
        )

    async def fetch_audit_chain(self, limit: int = 5000) -> list[tuple[int, AuditLedgerEntry]]:
        async with self._pool.acquire() as conn:
            rows = await conn.fetch(
                """
                SELECT seq, id, task_id, agent_sub, route_path, decision,
                       redacted_categories, tokens_used, cost_usd, latency_ms,
                       prev_hash, entry_hash, created_at
                FROM cra_audit_ledger
                ORDER BY seq ASC
                LIMIT $1
                """,
                limit,
            )

        chain: list[tuple[int, AuditLedgerEntry]] = []
        for r in rows:
            entry = AuditLedgerEntry(
                id=r["id"],
                task_id=r["task_id"],
                agent_sub=r["agent_sub"],
                route_path=r["route_path"],
                decision=GatewayDecision(r["decision"]),
                redacted_categories=list(r["redacted_categories"] or []),
                tokens_used=r["tokens_used"],
                cost_usd=float(r["cost_usd"]),
                latency_ms=float(r["latency_ms"]),
                prev_hash=r["prev_hash"],
                entry_hash=r["entry_hash"],
                created_at=r["created_at"],
            )
            chain.append((int(r["seq"]), entry))
        return chain
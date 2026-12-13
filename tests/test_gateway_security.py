import json
from datetime import UTC, datetime
from typing import Any
from uuid import UUID

import httpx
import pytest
from httpx import ASGITransport, AsyncClient

from cra_gateway.api.main import app
from cra_gateway.config import get_settings
from cra_gateway.db import GENESIS_HASH, compute_entry_hash
from cra_gateway.proxy.gateway import AgentGatewayEngine
from cra_gateway.schemas import (
    ApprovalStatus,
    AuditLedgerEntry,
    GatewayDecision,
    HitlApprovalRecord,
    TokenIssueRequest,
)
from cra_gateway.security.budget import BudgetExceededError
from cra_gateway.security.tokens import ScopedTokenService


class InMemoryGatewayStore:
    def __init__(self) -> None:
        self.approvals: dict[UUID, HitlApprovalRecord] = {}
        self.audits: list[AuditLedgerEntry] = []

    async def create_approval(self, record: HitlApprovalRecord) -> HitlApprovalRecord:
        self.approvals[record.id] = record
        return record

    async def get_approval(self, approval_id: UUID) -> HitlApprovalRecord | None:
        return self.approvals.get(approval_id)

    async def decide_approval(
        self,
        approval_id: UUID,
        status: ApprovalStatus,
        reviewer: str,
        reason: str,
    ) -> HitlApprovalRecord | None:
        rec = self.approvals.get(approval_id)
        if rec is None:
            return None
        if rec.status == ApprovalStatus.PENDING:
            rec.status = status
            rec.reviewer = reviewer
            rec.decision_reason = reason
            rec.decided_at = datetime.now(UTC)
        return rec

    async def mark_approval_consumed(self, approval_id: UUID) -> None:
        if approval_id in self.approvals:
            self.approvals[approval_id].status = ApprovalStatus.CONSUMED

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
        from uuid import uuid4

        entry_id = uuid4()
        now = datetime.now(UTC)
        prev_hash = self.audits[-1].entry_hash if self.audits else GENESIS_HASH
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
        entry = AuditLedgerEntry(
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
        self.audits.append(entry)
        return entry

    async def fetch_audit_chain(self, limit: int = 5000) -> list[tuple[int, AuditLedgerEntry]]:
        return list(enumerate(self.audits[:limit], start=1))


class InMemoryBudgetTracker:
    def __init__(self) -> None:
        self.tokens: dict[str, int] = {}
        self.costs: dict[str, float] = {}

    async def check_within_budget(
        self,
        task_id: str,
        max_tokens: int,
        max_cost_usd: float,
    ) -> None:
        if self.tokens.get(task_id, 0) >= max_tokens or self.costs.get(task_id, 0.0) >= max_cost_usd:
            raise BudgetExceededError(f"Task '{task_id}' budget exceeded.")

    async def record_usage(
        self,
        task_id: str,
        tokens_delta: int,
        cost_delta_usd: float,
        max_tokens: int,
        max_cost_usd: float,
        ttl_seconds: int = 3600,
    ) -> tuple[int, float]:
        new_tok = self.tokens.get(task_id, 0) + tokens_delta
        new_cost = self.costs.get(task_id, 0.0) + cost_delta_usd
        self.tokens[task_id] = new_tok
        self.costs[task_id] = new_cost
        if new_tok > max_tokens or new_cost > max_cost_usd:
            raise BudgetExceededError(f"Task '{task_id}' exceeded budget ceiling.")
        return new_tok, new_cost


@pytest.mark.asyncio
async def test_proxy_redaction_scope_budget_and_hitl_lifecycle() -> None:
    captured_upstream_bodies: list[dict[str, Any]] = []

    def _mock_upstream_handler(request: httpx.Request) -> httpx.Response:
        body = json.loads(request.content.decode("utf-8"))
        captured_upstream_bodies.append(body)
        return httpx.Response(
            200,
            json={
                "ok": True,
                "echo_prompt": body.get("prompt", ""),
                "usage": {"total_tokens": 400, "cost_usd": 0.02},
            },
        )

    store = InMemoryGatewayStore()
    token_svc = ScopedTokenService("super-secret-signing-key-2027")
    upstream_client = httpx.AsyncClient(
        base_url="http://upstream.internal",
        transport=httpx.MockTransport(_mock_upstream_handler),
    )

    app.state.store = store
    app.state.token_service = token_svc
    app.state.engine = AgentGatewayEngine(
        token_service=token_svc,
        budget_tracker=InMemoryBudgetTracker(),
        store=store,
        upstream_client=upstream_client,
    )

    admin_headers = {"X-Admin-Key": get_settings().admin_api_key}
    transport = ASGITransport(app=app)

    try:
        async with AsyncClient(transport=transport, base_url="http://test") as client:
            # 1. Mint scoped short-lived token
            tok_resp = await client.post(
                "/admin/v1/tokens",
                headers=admin_headers,
                json={
                    "agent_sub": "procurement-agent-01",
                    "task_id": "task-rfq-900",
                    "allowed_routes": ["llm/*", "tools/db_write"],
                    "hitl_routes": ["tools/db_write"],
                    "max_tokens": 500,
                    "max_cost_usd": 0.50,
                    "ttl_seconds": 300,
                },
            )
            assert tok_resp.status_code == 201
            agent_token = tok_resp.json()["access_token"]
            agent_headers = {"Authorization": f"Bearer {agent_token}"}

            # 2. Inbound PII & API key must be scrubbed before reaching upstream
            llm_resp = await client.post(
                "/proxy/llm/chat",
                headers=agent_headers,
                json={
                    "prompt": "Email alice@example.com with key sk-1234567890abcdefghijklmno"
                },
            )
            assert llm_resp.status_code == 200
            assert "alice@example.com" not in captured_upstream_bodies[0]["prompt"]
            assert "[REDACTED:EMAIL]" in captured_upstream_bodies[0]["prompt"]
            assert "[REDACTED:API_KEY]" in captured_upstream_bodies[0]["prompt"]
            assert "PII_EMAIL" in llm_resp.headers["X-CRA-Redactions"]

            # 3. Second call pushes total_tokens to 800 > 500 -> blocked with HTTP 402
            over_budget = await client.post(
                "/proxy/llm/chat",
                headers=agent_headers,
                json={"prompt": "Second expensive turn"},
            )
            assert over_budget.status_code == 402

            # 4. Out-of-scope route blocked with HTTP 403
            tok2 = token_svc.issue_token(
                TokenIssueRequest(
                    agent_sub="procurement-agent-01",
                    task_id="task-hitl-901",
                    allowed_routes=["tools/*"],
                    hitl_routes=["tools/db_write"],
                )
            )[0]
            h2 = {"Authorization": f"Bearer {tok2}"}

            oob = await client.post("/proxy/admin/drop", headers=h2, json={})
            assert oob.status_code == 403

            # 5. Sensitive HITL route pauses with HTTP 202 until approved by human operator
            paused = await client.post(
                "/proxy/tools/db_write",
                headers=h2,
                json={"table": "purchase_orders", "amount": 9500},
            )
            assert paused.status_code == 202
            approval_id = paused.json()["approval_id"]

            decide = await client.post(
                f"/admin/v1/approvals/{approval_id}/decision",
                headers=admin_headers,
                json={"approve": True, "reviewer": "rm-muzammil", "reason": "Verified PO"},
            )
            assert decide.status_code == 200

            resumed = await client.post(
                "/proxy/tools/db_write",
                headers={**h2, "X-HITL-Approval-Id": approval_id},
                json={"table": "purchase_orders", "amount": 9500},
            )
            assert resumed.status_code == 200
            assert len(store.audits) >= 5
    finally:
        await upstream_client.aclose()
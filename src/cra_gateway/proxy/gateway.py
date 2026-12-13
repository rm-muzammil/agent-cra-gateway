from __future__ import annotations

import hashlib
import json
import time
from dataclasses import dataclass
from typing import Any
from uuid import UUID

import httpx

from cra_gateway.db import GatewayStore
from cra_gateway.observability import GatewayMetrics
from cra_gateway.schemas import (
    AgentTokenClaims,
    ApprovalStatus,
    GatewayDecision,
    HitlApprovalRecord,
)
from cra_gateway.security.budget import BudgetExceededError, BudgetTracker
from cra_gateway.security.redactor import redact_payload
from cra_gateway.security.tokens import ScopedTokenService, TokenAuthError, route_matches_any


@dataclass(frozen=True, slots=True)
class ProxyOutcome:
    status_code: int
    body: dict[str, Any]
    headers: dict[str, str]


def _payload_digest(payload: dict[str, Any]) -> str:
    canonical = json.dumps(payload, sort_keys=True, separators=(",", ":"), default=str).encode("utf-8")
    return hashlib.sha256(canonical).hexdigest()


class AgentGatewayEngine:
    def __init__(
        self,
        token_service: ScopedTokenService,
        budget_tracker: BudgetTracker,
        store: GatewayStore,
        upstream_client: httpx.AsyncClient,
        metrics: GatewayMetrics | None = None,
    ) -> None:
        self._tokens = token_service
        self._budget = budget_tracker
        self._store = store
        self._upstream = upstream_client
        self._metrics = metrics or GatewayMetrics()

    async def _finalize(
        self,
        *,
        status_code: int,
        body: dict[str, Any],
        headers: dict[str, str],
        task_id: str,
        agent_sub: str,
        route_path: str,
        decision: GatewayDecision,
        redacted_categories: list[str],
        tokens_used: int,
        cost_usd: float,
        started: float,
        attach_audit_hash: bool = False,
    ) -> ProxyOutcome:
        latency_ms = round((time.perf_counter() - started) * 1000.0, 2)
        entry = await self._store.append_audit(
            task_id=task_id,
            agent_sub=agent_sub,
            route_path=route_path,
            decision=decision,
            redacted_categories=redacted_categories,
            tokens_used=tokens_used,
            cost_usd=cost_usd,
            latency_ms=latency_ms,
        )
        self._metrics.record(
            decision=decision.value,
            redacted_categories=redacted_categories,
            latency_ms=latency_ms,
        )
        out_headers = dict(headers)
        if attach_audit_hash:
            out_headers["X-CRA-Audit-Hash"] = entry.entry_hash
            out_headers["X-CRA-Redactions"] = ",".join(redacted_categories)
        return ProxyOutcome(status_code=status_code, body=body, headers=out_headers)

    async def handle_proxy_request(
        self,
        method: str,
        route_path: str,
        authorization_header: str | None,
        raw_body: dict[str, Any],
        approval_id_header: str | None = None,
    ) -> ProxyOutcome:
        started = time.perf_counter()

        # 1. Verify scoped short-lived token
        if not authorization_header or not authorization_header.startswith("Bearer "):
            return await self._finalize(
                status_code=401,
                body={"error": "Missing or malformed Bearer scoped token."},
                headers={},
                task_id="unknown",
                agent_sub="unauthenticated",
                route_path=route_path,
                decision=GatewayDecision.BLOCKED_AUTH,
                redacted_categories=[],
                tokens_used=0,
                cost_usd=0.0,
                started=started,
            )

        raw_token = authorization_header.removeprefix("Bearer ").strip()
        try:
            claims: AgentTokenClaims = self._tokens.verify_token(raw_token)
        except TokenAuthError as exc:
            return await self._finalize(
                status_code=401,
                body={"error": str(exc)},
                headers={},
                task_id="unknown",
                agent_sub="invalid-token",
                route_path=route_path,
                decision=GatewayDecision.BLOCKED_AUTH,
                redacted_categories=[],
                tokens_used=0,
                cost_usd=0.0,
                started=started,
            )

        # 2. Enforce route/tool allowlist
        if not route_matches_any(route_path, claims.allowed_routes):
            return await self._finalize(
                status_code=403,
                body={"error": f"Route '{route_path}' is outside token scope."},
                headers={},
                task_id=claims.task_id,
                agent_sub=claims.agent_sub,
                route_path=route_path,
                decision=GatewayDecision.BLOCKED_SCOPE,
                redacted_categories=[],
                tokens_used=0,
                cost_usd=0.0,
                started=started,
            )

        # 3. Scrub inbound PII & secrets before persistence or forwarding
        sanitized_req, req_redactions = redact_payload(raw_body)
        req_digest = _payload_digest(sanitized_req)

        # 4. Pre-flight per-task token & USD budget verification
        try:
            await self._budget.check_within_budget(
                task_id=claims.task_id,
                max_tokens=claims.max_tokens,
                max_cost_usd=claims.max_cost_usd,
            )
        except BudgetExceededError as exc:
            return await self._finalize(
                status_code=402,
                body={"error": str(exc)},
                headers={},
                task_id=claims.task_id,
                agent_sub=claims.agent_sub,
                route_path=route_path,
                decision=GatewayDecision.BLOCKED_BUDGET,
                redacted_categories=req_redactions,
                tokens_used=0,
                cost_usd=0.0,
                started=started,
            )

        # 5. Human-in-the-Loop (HITL) approval pause gate
        if route_matches_any(route_path, claims.hitl_routes):
            hitl_outcome = await self._enforce_hitl_gate(
                claims=claims,
                method=method,
                route_path=route_path,
                sanitized_req=sanitized_req,
                req_digest=req_digest,
                req_redactions=req_redactions,
                approval_id_header=approval_id_header,
                started=started,
            )
            if hitl_outcome is not None:
                return hitl_outcome

        # 6. Forward scrubbed payload upstream
        target_url = f"/{route_path.lstrip('/')}"
        upstream_resp = await self._upstream.request(
            method=method.upper(),
            url=target_url,
            json=sanitized_req,
            headers={"X-CRA-Task-Id": claims.task_id, "X-CRA-Agent-Sub": claims.agent_sub},
        )

        resp_json: dict[str, Any] = upstream_resp.json() if upstream_resp.content else {}
        sanitized_resp, resp_redactions = redact_payload(resp_json)
        all_redactions = sorted(set(req_redactions) | set(resp_redactions))

        usage_obj = sanitized_resp.get("usage") if isinstance(sanitized_resp, dict) else None
        tokens_used = int(usage_obj.get("total_tokens", 0)) if isinstance(usage_obj, dict) else 0
        cost_usd = float(usage_obj.get("cost_usd", 0.0)) if isinstance(usage_obj, dict) else 0.0

        try:
            await self._budget.record_usage(
                task_id=claims.task_id,
                tokens_delta=tokens_used,
                cost_delta_usd=cost_usd,
                max_tokens=claims.max_tokens,
                max_cost_usd=claims.max_cost_usd,
            )
        except BudgetExceededError as exc:
            return await self._finalize(
                status_code=402,
                body={"error": str(exc)},
                headers={},
                task_id=claims.task_id,
                agent_sub=claims.agent_sub,
                route_path=route_path,
                decision=GatewayDecision.BLOCKED_BUDGET,
                redacted_categories=all_redactions,
                tokens_used=tokens_used,
                cost_usd=cost_usd,
                started=started,
            )

        decision = (
            GatewayDecision.REDACTED_AND_ALLOWED
            if all_redactions
            else GatewayDecision.ALLOWED
        )
        return await self._finalize(
            status_code=upstream_resp.status_code,
            body=sanitized_resp,
            headers={},
            task_id=claims.task_id,
            agent_sub=claims.agent_sub,
            route_path=route_path,
            decision=decision,
            redacted_categories=all_redactions,
            tokens_used=tokens_used,
            cost_usd=cost_usd,
            started=started,
            attach_audit_hash=True,
        )

    async def _enforce_hitl_gate(
        self,
        claims: AgentTokenClaims,
        method: str,
        route_path: str,
        sanitized_req: dict[str, Any],
        req_digest: str,
        req_redactions: list[str],
        approval_id_header: str | None,
        started: float,
    ) -> ProxyOutcome | None:
        if not approval_id_header:
            pending = await self._store.create_approval(
                HitlApprovalRecord(
                    task_id=claims.task_id,
                    agent_sub=claims.agent_sub,
                    method=method.upper(),
                    route_path=route_path,
                    redacted_payload=sanitized_req,
                    payload_sha256=req_digest,
                )
            )
            return await self._finalize(
                status_code=202,
                body={
                    "status": "paused_for_human_approval",
                    "approval_id": str(pending.id),
                    "poll_url": f"/admin/v1/approvals/{pending.id}",
                },
                headers={"X-HITL-Approval-Id": str(pending.id)},
                task_id=claims.task_id,
                agent_sub=claims.agent_sub,
                route_path=route_path,
                decision=GatewayDecision.PAUSED_HITL,
                redacted_categories=req_redactions,
                tokens_used=0,
                cost_usd=0.0,
                started=started,
            )

        try:
            approval_uuid = UUID(approval_id_header)
        except ValueError:
            return ProxyOutcome(
                status_code=400,
                body={"error": "Malformed X-HITL-Approval-Id UUID header."},
                headers={},
            )

        record = await self._store.get_approval(approval_uuid)
        if record is None or record.task_id != claims.task_id or record.payload_sha256 != req_digest:
            return ProxyOutcome(
                status_code=403,
                body={"error": "HITL approval record missing, task-mismatched, or payload altered."},
                headers={},
            )

        if record.status == ApprovalStatus.PENDING:
            return ProxyOutcome(
                status_code=202,
                body={"status": "pending", "approval_id": str(record.id)},
                headers={},
            )

        if record.status != ApprovalStatus.APPROVED:
            return await self._finalize(
                status_code=403,
                body={"error": f"HITL approval status is '{record.status.value}'."},
                headers={},
                task_id=claims.task_id,
                agent_sub=claims.agent_sub,
                route_path=route_path,
                decision=GatewayDecision.REJECTED_HITL,
                redacted_categories=req_redactions,
                tokens_used=0,
                cost_usd=0.0,
                started=started,
            )

        await self._store.mark_approval_consumed(record.id)
        return None
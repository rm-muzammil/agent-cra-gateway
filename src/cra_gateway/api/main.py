from __future__ import annotations

from collections.abc import AsyncIterator
from contextlib import asynccontextmanager
from typing import Annotated, Any, cast
from uuid import UUID

import httpx
from fastapi import Depends, FastAPI, Header, HTTPException, Request, status
from fastapi.responses import JSONResponse, PlainTextResponse
from redis.asyncio import Redis

from cra_gateway.config import get_settings
from cra_gateway.db import GatewayStore, PostgresGatewayStore, create_db_pool
from cra_gateway.observability import GatewayMetrics
from cra_gateway.proxy.gateway import AgentGatewayEngine
from cra_gateway.schemas import (
    ApprovalStatus,
    HitlApprovalRecord,
    HitlDecisionRequest,
    TokenIssueRequest,
    TokenIssueResponse,
)
from cra_gateway.security.budget import RedisBudgetTracker
from cra_gateway.security.cra_sbom import generate_cyclonedx_cra_sbom
from cra_gateway.security.ledger_verifier import ChainVerificationReport, verify_audit_chain
from cra_gateway.security.tokens import ScopedTokenService


@asynccontextmanager
async def lifespan(app: FastAPI) -> AsyncIterator[None]:
    settings = get_settings()
    if not hasattr(app.state, "engine"):
        pool = await create_db_pool(settings.database_url)
        redis_client = Redis.from_url(settings.redis_url, decode_responses=True)
        upstream_client = httpx.AsyncClient(base_url=settings.upstream_base_url, timeout=30.0)
        store = PostgresGatewayStore(pool)
        token_service = ScopedTokenService(settings.gateway_signing_secret)
        metrics = GatewayMetrics()

        app.state.pool = pool
        app.state.redis = redis_client
        app.state.upstream = upstream_client
        app.state.store = store
        app.state.token_service = token_service
        app.state.metrics = metrics
        app.state.engine = AgentGatewayEngine(
            token_service=token_service,
            budget_tracker=RedisBudgetTracker(redis_client),
            store=store,
            upstream_client=upstream_client,
            metrics=metrics,
        )
    yield
    if hasattr(app.state, "upstream"):
        await app.state.upstream.aclose()
    if hasattr(app.state, "redis"):
        await app.state.redis.aclose()
    if hasattr(app.state, "pool"):
        await app.state.pool.close()


app = FastAPI(
    title="AI Agent Permission Gateway & EU CRA Proxy",
    version="0.2.0",
    lifespan=lifespan,
)


def _require_admin(x_admin_key: Annotated[str | None, Header()] = None) -> None:
    settings = get_settings()
    if x_admin_key != settings.admin_api_key:
        raise HTTPException(
            status_code=status.HTTP_401_UNAUTHORIZED,
            detail="Invalid or missing X-Admin-Key header.",
        )


@app.get("/health")
async def health_check() -> dict[str, str]:
    return {"status": "ok", "service": "agent-cra-gateway"}


@app.get("/metrics", response_class=PlainTextResponse)
async def prometheus_metrics(request: Request) -> str:
    metrics = cast(GatewayMetrics, request.app.state.metrics)
    return metrics.render_prometheus()


@app.get(
    "/admin/v1/cra/sbom",
    dependencies=[Depends(_require_admin)],
)
async def get_cra_cyclonedx_sbom() -> dict[str, Any]:
    return generate_cyclonedx_cra_sbom()


@app.get(
    "/admin/v1/audit/verify",
    response_model=ChainVerificationReport,
    dependencies=[Depends(_require_admin)],
)
async def verify_audit_ledger_integrity(request: Request) -> ChainVerificationReport:
    store = cast(GatewayStore, request.app.state.store)
    chain = await store.fetch_audit_chain()
    return verify_audit_chain(chain)


@app.post(
    "/admin/v1/tokens",
    response_model=TokenIssueResponse,
    status_code=status.HTTP_201_CREATED,
    dependencies=[Depends(_require_admin)],
)
async def issue_scoped_token(
    payload: TokenIssueRequest,
    request: Request,
) -> TokenIssueResponse:
    token_svc = cast(ScopedTokenService, request.app.state.token_service)
    token, claims = token_svc.issue_token(payload)
    return TokenIssueResponse(access_token=token, claims=claims)


@app.get(
    "/admin/v1/approvals/{approval_id}",
    response_model=HitlApprovalRecord,
    dependencies=[Depends(_require_admin)],
)
async def get_hitl_approval(approval_id: UUID, request: Request) -> HitlApprovalRecord:
    store = cast(GatewayStore, request.app.state.store)
    record = await store.get_approval(approval_id)
    if record is None:
        raise HTTPException(status_code=status.HTTP_404_NOT_FOUND, detail="Approval ID not found.")
    return record


@app.post(
    "/admin/v1/approvals/{approval_id}/decision",
    response_model=HitlApprovalRecord,
    dependencies=[Depends(_require_admin)],
)
async def decide_hitl_approval(
    approval_id: UUID,
    decision: HitlDecisionRequest,
    request: Request,
) -> HitlApprovalRecord:
    store = cast(GatewayStore, request.app.state.store)
    target_status = ApprovalStatus.APPROVED if decision.approve else ApprovalStatus.REJECTED
    record = await store.decide_approval(
        approval_id=approval_id,
        status=target_status,
        reviewer=decision.reviewer,
        reason=decision.reason,
    )
    if record is None:
        raise HTTPException(status_code=status.HTTP_404_NOT_FOUND, detail="Approval ID not found.")
    return record


@app.api_route("/proxy/{route_path:path}", methods=["POST", "PUT", "PATCH"])
async def proxy_agent_request(
    route_path: str,
    request: Request,
    authorization: Annotated[str | None, Header()] = None,
    x_hitl_approval_id: Annotated[str | None, Header()] = None,
) -> JSONResponse:
    raw_bytes = await request.body()
    body_obj: dict[str, Any] = await request.json() if raw_bytes else {}
    engine = cast(AgentGatewayEngine, request.app.state.engine)
    outcome = await engine.handle_proxy_request(
        method=request.method,
        route_path=route_path,
        authorization_header=authorization,
        raw_body=body_obj,
        approval_id_header=x_hitl_approval_id,
    )
    return JSONResponse(
        status_code=outcome.status_code,
        content=outcome.body,
        headers=outcome.headers,
    )
# tests/test_cra_ledger_and_live_infra.py
import os
from uuid import uuid4

import asyncpg
import httpx
import pytest
from httpx import ASGITransport, AsyncClient
from redis.asyncio import Redis
from redis.exceptions import RedisError

from cra_gateway.api.main import app
from cra_gateway.config import get_settings
from cra_gateway.db import PostgresGatewayStore, create_db_pool
from cra_gateway.observability import GatewayMetrics
from cra_gateway.proxy.gateway import AgentGatewayEngine
from cra_gateway.security.budget import RedisBudgetTracker
from cra_gateway.security.tokens import ScopedTokenService

TEST_DB_URL = os.getenv(
    "DATABASE_URL",
    "postgresql://cra_user:cra_secret@localhost:5435/cra_gateway",
)
TEST_REDIS_URL = os.getenv("REDIS_URL", "redis://localhost:6380/0")


@pytest.mark.asyncio
async def test_live_postgres_redis_tamper_detection_and_sbom() -> None:
    try:
        pool = await create_db_pool(TEST_DB_URL, min_size=1, max_size=2)
    except (OSError, asyncpg.PostgresError):
        pytest.skip("PostgreSQL 16 container not reachable on localhost:5435")

    redis_client = Redis.from_url(TEST_REDIS_URL, decode_responses=True)
    try:
        await redis_client.ping()
    except (OSError, RedisError):
        await pool.close()
        pytest.skip("Redis 7 container not reachable on localhost:6380")

    def _upstream_ok(request: httpx.Request) -> httpx.Response:
        return httpx.Response(
            200,
            json={"answer": "Approved", "usage": {"total_tokens": 150, "cost_usd": 0.015}},
        )

    store = PostgresGatewayStore(pool)
    token_svc = ScopedTokenService("live-infra-signing-secret-2027")
    metrics = GatewayMetrics()
    upstream_client = httpx.AsyncClient(
        base_url="http://upstream.internal",
        transport=httpx.MockTransport(_upstream_ok),
    )

    app.state.store = store
    app.state.token_service = token_svc
    app.state.metrics = metrics
    app.state.engine = AgentGatewayEngine(
        token_service=token_svc,
        budget_tracker=RedisBudgetTracker(redis_client),
        store=store,
        upstream_client=upstream_client,
        metrics=metrics,
    )

    task_id = f"live-task-{uuid4().hex[:8]}"
    admin_headers = {"X-Admin-Key": get_settings().admin_api_key}
    transport = ASGITransport(app=app)

    try:
        async with AsyncClient(transport=transport, base_url="http://test") as client:
            # 1. Verify CycloneDX 1.5 SBOM & EU CRA Annex I manifest
            sbom_resp = await client.get("/admin/v1/cra/sbom", headers=admin_headers)
            assert sbom_resp.status_code == 200
            sbom_data = sbom_resp.json()
            assert sbom_data["bomFormat"] == "CycloneDX"
            assert sbom_data["specVersion"] == "1.5"
            assert len(sbom_data["components"]) >= 5

            # 2. Mint token & execute 2 proxied calls against live Redis + Postgres
            tok_resp = await client.post(
                "/admin/v1/tokens",
                headers=admin_headers,
                json={
                    "agent_sub": "eu-compliance-agent",
                    "task_id": task_id,
                    "allowed_routes": ["llm/*"],
                    "max_tokens": 250,
                    "max_cost_usd": 1.0,
                },
            )
            token = tok_resp.json()["access_token"]
            h = {"Authorization": f"Bearer {token}"}

            r1 = await client.post("/proxy/llm/complete", headers=h, json={"q": "DE89370400440532013000"})
            assert r1.status_code == 200
            assert r1.headers["X-CRA-Redactions"] == "PII_IBAN"

            # 2nd call hits 300 > 250 tokens -> blocked by live Redis atomic budget counter
            r2 = await client.post("/proxy/llm/complete", headers=h, json={"q": "Second turn"})
            assert r2.status_code == 402

            # 3. Verify hash chain is intact before tampering
            verify_ok = await client.get("/admin/v1/audit/verify", headers=admin_headers)
            assert verify_ok.status_code == 200
            assert verify_ok.json()["valid"] is True

            # 4. Simulate database tampering on the task's audit row -> verifier must catch it
            async with pool.acquire() as conn:
                await conn.execute(
                    "UPDATE cra_audit_ledger SET cost_usd = 0.0001 WHERE task_id = $1 AND decision = 'redacted_and_allowed'",
                    task_id,
                )

            verify_tampered = await client.get("/admin/v1/audit/verify", headers=admin_headers)
            assert verify_tampered.json()["valid"] is False
            assert verify_tampered.json()["broken_at_seq"] is not None

            # 5. Verify Prometheus /metrics output
            m_resp = await client.get("/metrics")
            assert 'cra_redactions_total{category="PII_IBAN"} 1' in m_resp.text
    finally:
        async with pool.acquire() as conn:
            await conn.execute("DELETE FROM cra_audit_ledger WHERE task_id = $1", task_id)
        await redis_client.delete(f"cra:budget:{task_id}:tokens", f"cra:budget:{task_id}:cost")
        await upstream_client.aclose()
        await redis_client.aclose()
        await pool.close()
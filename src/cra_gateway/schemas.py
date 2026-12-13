from datetime import UTC, datetime
from enum import Enum
from typing import Any, Literal
from uuid import UUID, uuid4

from pydantic import BaseModel, ConfigDict, Field


class GatewayDecision(str, Enum):
    ALLOWED = "allowed"
    REDACTED_AND_ALLOWED = "redacted_and_allowed"
    BLOCKED_AUTH = "blocked_auth"
    BLOCKED_SCOPE = "blocked_scope"
    BLOCKED_BUDGET = "blocked_budget"
    PAUSED_HITL = "paused_hitl"
    REJECTED_HITL = "rejected_hitl"


class ApprovalStatus(str, Enum):
    PENDING = "pending"
    APPROVED = "approved"
    REJECTED = "rejected"
    CONSUMED = "consumed"


class TokenIssueRequest(BaseModel):
    model_config = ConfigDict(extra="forbid")

    agent_sub: str = Field(min_length=2, max_length=120)
    task_id: str = Field(min_length=2, max_length=120)
    allowed_routes: list[str] = Field(min_length=1)
    hitl_routes: list[str] = Field(default_factory=list)
    max_tokens: int = Field(default=50_000, ge=100, le=10_000_000)
    max_cost_usd: float = Field(default=1.0, gt=0.0, le=1000.0)
    ttl_seconds: int = Field(default=900, ge=30, le=86400)


class AgentTokenClaims(BaseModel):
    jti: str = Field(default_factory=lambda: uuid4().hex)
    agent_sub: str
    task_id: str
    allowed_routes: list[str]
    hitl_routes: list[str] = Field(default_factory=list)
    max_tokens: int
    max_cost_usd: float
    iat: int
    exp: int


class TokenIssueResponse(BaseModel):
    access_token: str
    token_type: Literal["Bearer"] = "Bearer"
    claims: AgentTokenClaims


class HitlApprovalRecord(BaseModel):
    id: UUID = Field(default_factory=uuid4)
    task_id: str
    agent_sub: str
    method: str
    route_path: str
    redacted_payload: dict[str, Any] = Field(default_factory=dict)
    payload_sha256: str
    status: ApprovalStatus = ApprovalStatus.PENDING
    reviewer: str | None = None
    decision_reason: str = ""
    created_at: datetime = Field(default_factory=lambda: datetime.now(UTC))
    decided_at: datetime | None = None


class HitlDecisionRequest(BaseModel):
    model_config = ConfigDict(extra="forbid")

    approve: bool
    reviewer: str = Field(min_length=2, max_length=120)
    reason: str = Field(default="", max_length=500)


class AuditLedgerEntry(BaseModel):
    id: UUID = Field(default_factory=uuid4)
    task_id: str
    agent_sub: str
    route_path: str
    decision: GatewayDecision
    redacted_categories: list[str] = Field(default_factory=list)
    tokens_used: int = 0
    cost_usd: float = 0.0
    latency_ms: float = 0.0
    prev_hash: str
    entry_hash: str
    created_at: datetime = Field(default_factory=lambda: datetime.now(UTC))
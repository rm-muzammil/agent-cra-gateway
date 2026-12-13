from __future__ import annotations

from typing import Protocol

from redis.asyncio import Redis


class BudgetExceededError(RuntimeError):
    """Raised when a task exceeds its allocated token or USD cost ceiling."""


class BudgetTracker(Protocol):
    async def check_within_budget(
        self,
        task_id: str,
        max_tokens: int,
        max_cost_usd: float,
    ) -> None: ...

    async def record_usage(
        self,
        task_id: str,
        tokens_delta: int,
        cost_delta_usd: float,
        max_tokens: int,
        max_cost_usd: float,
        ttl_seconds: int = 3600,
    ) -> tuple[int, float]: ...


class RedisBudgetTracker:
    def __init__(self, redis_client: Redis) -> None:
        self._redis = redis_client

    @staticmethod
    def _keys(task_id: str) -> tuple[str, str]:
        return f"cra:budget:{task_id}:tokens", f"cra:budget:{task_id}:cost"

    async def check_within_budget(
        self,
        task_id: str,
        max_tokens: int,
        max_cost_usd: float,
    ) -> None:
        tok_key, cost_key = self._keys(task_id)
        raw_tok, raw_cost = await self._redis.mget(tok_key, cost_key)
        used_tokens = int(raw_tok) if raw_tok is not None else 0
        used_cost = float(raw_cost) if raw_cost is not None else 0.0

        if used_tokens >= max_tokens:
            raise BudgetExceededError(
                f"Task '{task_id}' exhausted token budget ({used_tokens}/{max_tokens})."
            )
        if used_cost >= max_cost_usd:
            raise BudgetExceededError(
                f"Task '{task_id}' exhausted USD budget (${used_cost:.4f}/${max_cost_usd:.4f})."
            )

    async def record_usage(
        self,
        task_id: str,
        tokens_delta: int,
        cost_delta_usd: float,
        max_tokens: int,
        max_cost_usd: float,
        ttl_seconds: int = 3600,
    ) -> tuple[int, float]:
        tok_key, cost_key = self._keys(task_id)
        async with self._redis.pipeline(transaction=True) as pipe:
            pipe.incrby(tok_key, max(0, tokens_delta))
            pipe.incrbyfloat(cost_key, max(0.0, cost_delta_usd))
            pipe.expire(tok_key, ttl_seconds)
            pipe.expire(cost_key, ttl_seconds)
            res = await pipe.execute()

        total_tokens = int(res[0])
        total_cost = round(float(res[1]), 8)
        if total_tokens > max_tokens or total_cost > max_cost_usd:
            raise BudgetExceededError(
                f"Task '{task_id}' exceeded budget after call "
                f"(tokens={total_tokens}/{max_tokens}, cost=${total_cost:.4f}/${max_cost_usd:.4f})."
            )
        return total_tokens, total_cost
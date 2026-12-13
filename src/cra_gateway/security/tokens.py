from __future__ import annotations

import base64
import binascii
import hashlib
import hmac
import time
from fnmatch import fnmatch

from pydantic import ValidationError

from cra_gateway.schemas import AgentTokenClaims, TokenIssueRequest


class TokenAuthError(ValueError):
    """Raised when a scoped agent capability token is invalid, tampered, or expired."""


def _b64url_encode(raw: bytes) -> str:
    return base64.urlsafe_b64encode(raw).rstrip(b"=").decode("ascii")


def _b64url_decode(encoded: str) -> bytes:
    padding = "=" * (-len(encoded) % 4)
    return base64.urlsafe_b64decode((encoded + padding).encode("ascii"))


class ScopedTokenService:
    def __init__(self, signing_secret: str) -> None:
        if len(signing_secret) < 16:
            raise ValueError("signing_secret must be at least 16 characters.")
        self._secret = signing_secret.encode("utf-8")

    def issue_token(
        self,
        req: TokenIssueRequest,
        now_ts: int | None = None,
    ) -> tuple[str, AgentTokenClaims]:
        issued_at = now_ts if now_ts is not None else int(time.time())
        claims = AgentTokenClaims(
            agent_sub=req.agent_sub,
            task_id=req.task_id,
            allowed_routes=req.allowed_routes,
            hitl_routes=req.hitl_routes,
            max_tokens=req.max_tokens,
            max_cost_usd=req.max_cost_usd,
            iat=issued_at,
            exp=issued_at + req.ttl_seconds,
        )
        payload_b64 = _b64url_encode(claims.model_dump_json().encode("utf-8"))
        sig = hmac.new(self._secret, payload_b64.encode("ascii"), hashlib.sha256).digest()
        token = f"cra1.{payload_b64}.{_b64url_encode(sig)}"
        return token, claims

    def verify_token(self, token: str, now_ts: int | None = None) -> AgentTokenClaims:
        parts = token.split(".")
        if len(parts) != 3 or parts[0] != "cra1":
            raise TokenAuthError("Malformed scoped capability token format.")

        _, payload_b64, sig_b64 = parts
        expected_sig = hmac.new(
            self._secret, payload_b64.encode("ascii"), hashlib.sha256
        ).digest()
        try:
            provided_sig = _b64url_decode(sig_b64)
        except (binascii.Error, ValueError) as exc:
            raise TokenAuthError("Invalid base64 signature encoding.") from exc

        if not hmac.compare_digest(expected_sig, provided_sig):
            raise TokenAuthError("Token signature verification failed.")

        try:
            claims = AgentTokenClaims.model_validate_json(_b64url_decode(payload_b64))
        except (ValidationError, ValueError) as exc:
            raise TokenAuthError("Corrupted token claims payload.") from exc

        current_time = now_ts if now_ts is not None else int(time.time())
        if current_time >= claims.exp:
            raise TokenAuthError("Scoped capability token has expired.")

        return claims


def route_matches_any(route_path: str, patterns: list[str]) -> bool:
    normalized = route_path.lstrip("/")
    return any(fnmatch(normalized, pat.lstrip("/")) for pat in patterns)

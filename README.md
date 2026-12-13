# AI Agent Permission Gateway & EU CRA Proxy (`agent-cra-gateway`)

Zero-trust FastAPI reverse proxy placed between autonomous AI agents and downstream LLM APIs or MCP tool servers, engineered around **EU Cyber Resilience Act (Regulation (EU) 2024/2847, Annex I)** security requirements.

## Architecture

```mermaid
flowchart LR
    Agent[Autonomous Agent / MCP Client] -->|Bearer Scoped Token| Proxy[FastAPI CRA Reverse Proxy]
    Proxy -->|1. Verify HMAC Scope & Route| Auth[Scoped Token Engine]
    Proxy -->|2. Recursive Scrub| Redact[PII & Secret Redactor]
    Proxy -->|3. Atomic Token/USD Cap| Redis[(Redis 7)]
    Proxy -->|4. Sensitive Route Pause| HITL[(PostgreSQL hitl_approvals)]
    Proxy -->|5. Forward Scrubbed Request| Upstream[LLM / Tool API]
    Proxy -->|6. Hash-Chained Record| Ledger[(PostgreSQL cra_audit_ledger)]
```

## EU Cyber Resilience Act (Annex I) Control Mapping

| CRA Requirement | Implementation | Endpoint / Module |
|---|---|---|
| **Secure-by-Default Access Control** | Short-lived HMAC-SHA256 scoped tokens (`cra1.*`) binding `task_id` and route allowlists | `POST /admin/v1/tokens`, `security/tokens.py` |
| **Data Confidentiality & Scrubbing** | Recursive JSON redaction for API keys, JWTs, PEM keys, IBANs, SSNs, and emails | `security/redactor.py` |
| **Resource Exhaustion Protection** | Atomic Redis `INCRBY` / `INCRBYFLOAT` per-task token and USD cost caps (`HTTP 402`) | `security/budget.py` |
| **High-Risk Action Governance** | Human-in-the-Loop (HITL) pause (`HTTP 202`) bound to canonical SHA-256 payload digests | `POST /admin/v1/approvals/{id}/decision` |
| **Tamper-Evident Security Logging** | Append-only PostgreSQL ledger chained via `SHA256(prev_hash || canonical_entry)` | `GET /admin/v1/audit/verify` |
| **Machine-Readable SBOM** | Live CycloneDX 1.5 dependency inventory (`pkg:pypi/*`) and Annex I control manifest | `GET /admin/v1/cra/sbom` |

## Quickstart (WSL2 / Linux)

```bash
cd /mnt/d/projects/agent-cra-gateway
cp .env.example .env
python3 -m venv .venv && source .venv/bin/activate
pip install -e ".[dev]"
docker compose up -d --build --wait
ruff check src tests && mypy src tests && pytest -v
```

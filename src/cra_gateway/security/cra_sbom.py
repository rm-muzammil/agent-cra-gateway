from __future__ import annotations

from datetime import UTC, datetime
from importlib import metadata
from typing import Any
from uuid import uuid4


def generate_cyclonedx_cra_sbom() -> dict[str, Any]:
    components: list[dict[str, Any]] = []
    seen: set[str] = set()

    for dist in metadata.distributions():
        raw_name = dist.metadata.get("Name")
        version = dist.version
        if not raw_name or not version:
            continue
        norm_name = raw_name.strip().lower().replace("_", "-")
        if norm_name in seen:
            continue
        seen.add(norm_name)
        components.append(
            {
                "type": "library",
                "name": norm_name,
                "version": version,
                "purl": f"pkg:pypi/{norm_name}@{version}",
            }
        )

    components.sort(key=lambda item: item["name"])

    return {
        "bomFormat": "CycloneDX",
        "specVersion": "1.5",
        "serialNumber": f"urn:uuid:{uuid4()}",
        "version": 1,
        "metadata": {
            "timestamp": datetime.now(UTC).isoformat(),
            "component": {
                "type": "application",
                "name": "agent-cra-gateway",
                "version": "0.2.0",
                "description": (
                    "Zero-Trust AI Agent Permission Gateway & EU Cyber Resilience Act "
                    "(Regulation (EU) 2024/2847) Reverse Proxy"
                ),
            },
        },
        "components": components,
        "craAnnexICompliance": {
            "regulation": "Regulation (EU) 2024/2847 (Cyber Resilience Act)",
            "controls": {
                "secure_by_default_auth": "Short-lived HMAC-SHA256 scoped capability tokens",
                "data_confidentiality": "Recursive inbound/outbound PII & credential redaction",
                "resource_exhaustion_protection": "Atomic Redis per-task token and USD budget caps",
                "high_risk_action_governance": "Human-in-the-Loop (HITL) pause & payload-hash binding",
                "security_event_logging": "Append-only SHA-256 hash-chained PostgreSQL audit ledger",
                "sbom_transparency": "Machine-readable CycloneDX 1.5 dependency inventory",
            },
        },
    }
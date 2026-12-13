from __future__ import annotations

from dataclasses import dataclass, field


@dataclass
class GatewayMetrics:
    decisions_total: dict[str, int] = field(default_factory=dict)
    redactions_total: dict[str, int] = field(default_factory=dict)
    proxy_latency_ms_sum: float = 0.0

    def record(self, decision: str, redacted_categories: list[str], latency_ms: float) -> None:
        self.decisions_total[decision] = self.decisions_total.get(decision, 0) + 1
        self.proxy_latency_ms_sum += latency_ms
        for cat in redacted_categories:
            self.redactions_total[cat] = self.redactions_total.get(cat, 0) + 1

    def render_prometheus(self) -> str:
        lines = [
            "# HELP cra_proxy_requests_total Total agent proxy requests by enforcement decision",
            "# TYPE cra_proxy_requests_total counter",
        ]
        for decision, count in sorted(self.decisions_total.items()):
            lines.append(f'cra_proxy_requests_total{{decision="{decision}"}} {count}')

        lines.extend(
            [
                "# HELP cra_redactions_total Total scrubbed PII/secret occurrences by category",
                "# TYPE cra_redactions_total counter",
            ]
        )
        for cat, count in sorted(self.redactions_total.items()):
            lines.append(f'cra_redactions_total{{category="{cat}"}} {count}')

        lines.extend(
            [
                "# HELP cra_proxy_latency_ms_sum Cumulative proxy enforcement latency in ms",
                "# TYPE cra_proxy_latency_ms_sum counter",
                f"cra_proxy_latency_ms_sum {self.proxy_latency_ms_sum:.2f}",
            ]
        )
        return "\n".join(lines) + "\n"
"""Report rendering for terminal and JSON modes."""

from __future__ import annotations

from typing import Any

from incident_aggregator import Incident
from utils import to_pretty_json

SEPARATOR = "=" * 50


def render_terminal_report(incidents: list[Incident]) -> str:
    """Render local rule-based report for terminal display."""
    if not incidents:
        return (
            f"{SEPARATOR}\n"
            "SOC INCIDENT REPORT\n"
            f"{SEPARATOR}\n"
            "No suspicious incidents detected.\n"
            f"{SEPARATOR}"
        )

    blocks: list[str] = [SEPARATOR, "SOC INCIDENT REPORT", SEPARATOR]

    for incident in incidents:
        block = [
            f"Incident Type: {incident.incident_type}",
            f"Severity: {incident.severity}",
            "",
            "Summary:",
            incident.summary,
            "",
            "Evidence:",
            f"- Source IP: {incident.source_ip}",
            f"- Matched events: {incident.event_count}",
            f"- Time range: {incident.time_range}",
        ]

        for line in incident.evidence_lines:
            block.append(f"- {line}")

        block.extend(
            [
                "",
                "Possible Technique:",
                incident.technique,
                "",
                "Recommendations:",
                incident.recommendations,
                SEPARATOR,
            ]
        )
        blocks.extend(block)

    return "\n".join(blocks)


def render_json_report(incidents: list[Incident], llm_report: str | None = None) -> str:
    """Render JSON representation of incidents and optional LLM narrative."""
    payload: dict[str, Any] = {
        "incident_count": len(incidents),
        "incidents": [
            {
                "incident_type": inc.incident_type,
                "severity": inc.severity,
                "source_ip": inc.source_ip,
                "event_count": inc.event_count,
                "time_range": inc.time_range,
                "summary": inc.summary,
                "technique": inc.technique,
                "recommendations": inc.recommendations,
                "evidence_lines": inc.evidence_lines,
            }
            for inc in incidents
        ],
    }
    if llm_report:
        payload["llm_report"] = llm_report
    return to_pretty_json(payload)

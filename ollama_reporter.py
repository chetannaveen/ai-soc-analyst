"""Ollama integration for local LLM-generated SOC incident reporting."""

from __future__ import annotations

import json
import subprocess
from typing import Any

from config import AnalyzerConfig
from incident_aggregator import Incident


def is_ollama_available() -> bool:
    """Return True if Ollama binary appears available and responsive."""
    try:
        probe = subprocess.run(
            ["ollama", "list"],
            capture_output=True,
            text=True,
            timeout=6,
            check=False,
        )
        return probe.returncode == 0
    except (FileNotFoundError, subprocess.SubprocessError):
        return False


def generate_llm_report(
    incidents: list[Incident], model: str, config: AnalyzerConfig
) -> tuple[bool, str]:
    """Generate report via local Ollama model. Returns (success, report_text)."""
    prompt = _build_prompt(incidents)
    try:
        result = subprocess.run(
            ["ollama", "run", model],
            input=prompt,
            text=True,
            capture_output=True,
            timeout=config.ollama_timeout_seconds,
            check=False,
        )
    except (FileNotFoundError, subprocess.SubprocessError) as exc:
        return False, f"Ollama execution error: {exc}"

    if result.returncode != 0:
        stderr = result.stderr.strip() or "Unknown Ollama error"
        return False, f"Ollama returned non-zero exit status: {stderr}"

    report = result.stdout.strip()
    if not report:
        return False, "Ollama returned an empty response"

    return True, report


def build_llm_json_payload(incidents: list[Incident]) -> dict[str, Any]:
    """Serialize incidents for optional JSON output."""
    return {
        "incidents": [
            {
                "incident_type": incident.incident_type,
                "source_ip": incident.source_ip,
                "severity": incident.severity,
                "event_count": incident.event_count,
                "time_range": incident.time_range,
                "evidence_lines": incident.evidence_lines,
                "summary": incident.summary,
                "technique": incident.technique,
                "recommendations": incident.recommendations,
            }
            for incident in incidents
        ]
    }


def _build_prompt(incidents: list[Incident]) -> str:
    incidents_json = json.dumps(build_llm_json_payload(incidents), indent=2)
    return (
        "You are a cybersecurity SOC analyst. Analyze the following suspicious "
        "log events and generate a concise incident report with:\n"
        "1. Incident Type\n"
        "2. Severity (Low, Medium, High)\n"
        "3. Summary\n"
        "4. Evidence\n"
        "5. Possible ATT&CK-style technique description\n"
        "6. Recommended remediation steps\n\n"
        "Be precise, professional, and do not invent evidence beyond the provided events.\n\n"
        f"Suspicious incidents:\n{incidents_json}\n"
    )

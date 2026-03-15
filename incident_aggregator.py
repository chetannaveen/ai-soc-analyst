"""Incident aggregation from suspicious detection records."""

from __future__ import annotations

from dataclasses import dataclass
from datetime import datetime

from config import DetectionThresholds
from detectors import DetectionRecord
from utils import format_time_range


@dataclass
class Incident:
    """Aggregated incident unit for reporting."""

    incident_type: str
    source_ip: str
    severity: str
    event_count: int
    start_time: datetime | None
    end_time: datetime | None
    evidence_lines: list[str]
    summary: str
    technique: str
    recommendations: str

    @property
    def time_range(self) -> str:
        return format_time_range(self.start_time, self.end_time)


def aggregate_incidents(
    detections: list[DetectionRecord], thresholds: DetectionThresholds
) -> list[Incident]:
    """Aggregate records into incident objects."""
    incidents: list[Incident] = []
    for record in detections:
        sorted_events = sorted(record.events, key=lambda e: e.timestamp or datetime.min)
        incident = Incident(
            incident_type=record.incident_type,
            source_ip=record.source_ip,
            severity=record.severity_hint,
            event_count=len(record.events),
            start_time=sorted_events[0].timestamp if sorted_events else None,
            end_time=sorted_events[-1].timestamp if sorted_events else None,
            evidence_lines=[
                ev.raw_line for ev in sorted_events[: thresholds.max_evidence_lines]
            ],
            summary=_build_summary(record.incident_type, record.source_ip, len(record.events)),
            technique=record.technique_hint,
            recommendations=record.recommendation_hint,
        )
        incidents.append(incident)

    incidents.sort(
        key=lambda inc: (
            _severity_rank(inc.severity),
            -(inc.event_count),
            inc.start_time or datetime.min,
        )
    )
    return incidents


def _severity_rank(severity: str) -> int:
    severity_order = {"High": 0, "Medium": 1, "Low": 2}
    return severity_order.get(severity, 3)


def _build_summary(incident_type: str, source_ip: str, count: int) -> str:
    return (
        f"{incident_type} detected from source {source_ip}. "
        f"Matched {count} relevant events for this incident pattern."
    )

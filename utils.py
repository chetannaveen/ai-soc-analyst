"""Shared utility helpers for the SOC analyst project."""

from __future__ import annotations

import json
import re
from datetime import datetime
from pathlib import Path
from typing import Any

IPV4_PATTERN = re.compile(r"\b(?:\d{1,3}\.){3}\d{1,3}\b")


def read_log_file(file_path: str) -> str:
    """Read and return text from a log file path."""
    path = Path(file_path)
    return path.read_text(encoding="utf-8", errors="replace")


def extract_first_ipv4(text: str) -> str | None:
    """Extract first IPv4 from text if present."""
    match = IPV4_PATTERN.search(text)
    if not match:
        return None
    return match.group(0)


def parse_auth_timestamp(raw: str, year: int | None = None) -> datetime | None:
    """Parse auth/syslog-style timestamp like 'Mar 12 02:11:04'."""
    year = year or datetime.now().year
    try:
        return datetime.strptime(f"{year} {raw}", "%Y %b %d %H:%M:%S")
    except ValueError:
        return None


def parse_nginx_timestamp(raw: str) -> datetime | None:
    """Parse nginx/apache timestamp like '12/Mar/2026:02:11:04 +0000'."""
    try:
        return datetime.strptime(raw, "%d/%b/%Y:%H:%M:%S %z")
    except ValueError:
        return None


def format_time_range(start: datetime | None, end: datetime | None) -> str:
    """Format a timestamp range for report readability."""
    if not start and not end:
        return "Unknown"
    if start and not end:
        return start.isoformat(sep=" ", timespec="seconds")
    if end and not start:
        return end.isoformat(sep=" ", timespec="seconds")
    return (
        f"{start.isoformat(sep=' ', timespec='seconds')}"
        f" to {end.isoformat(sep=' ', timespec='seconds')}"
    )


def to_pretty_json(payload: dict[str, Any]) -> str:
    """Render a dictionary as human-friendly JSON."""
    return json.dumps(payload, indent=2, sort_keys=True, default=str)

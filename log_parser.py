"""Log parsing for auth, web, and generic system/security logs."""

from __future__ import annotations

import re
from dataclasses import dataclass
from datetime import datetime

from utils import extract_first_ipv4, parse_auth_timestamp, parse_nginx_timestamp

_AUTH_LINE_RE = re.compile(r"^(?P<ts>[A-Z][a-z]{2}\s+\d{1,2}\s\d{2}:\d{2}:\d{2})\s+(?P<host>\S+)\s+(?P<svc>[^:]+):\s+(?P<msg>.*)$")
_NGINX_RE = re.compile(
    r'^(?P<ip>\S+)\s+\S+\s+\S+\s+\[(?P<ts>[^\]]+)\]\s+"(?P<method>\S+)\s+(?P<path>\S+)\s+(?P<proto>[^"]+)"\s+(?P<status>\d{3})\s+(?P<size>\S+)(?:\s+"(?P<ref>[^"]*)"\s+"(?P<ua>[^"]*)")?'
)
_FAILED_SSH_RE = re.compile(
    r"Failed password for (?:invalid user )?(?P<user>\S+) from (?P<ip>(?:\d{1,3}\.){3}\d{1,3})"
)
_ACCEPTED_SSH_RE = re.compile(
    r"Accepted password for (?P<user>\S+) from (?P<ip>(?:\d{1,3}\.){3}\d{1,3})"
)
_INVALID_USER_RE = re.compile(
    r"Invalid user (?P<user>\S+) from (?P<ip>(?:\d{1,3}\.){3}\d{1,3})"
)


@dataclass
class LogEvent:
    """Normalized representation of a log line."""

    raw_line: str
    timestamp: datetime | None = None
    source_ip: str | None = None
    username: str | None = None
    endpoint: str | None = None
    status_code: int | None = None
    event_type: str = "unknown"
    message_type: str | None = None
    service: str | None = None


def parse_log_text(log_text: str) -> list[LogEvent]:
    """Parse multiline log text into normalized events."""
    events: list[LogEvent] = []
    for line in log_text.splitlines():
        if not line.strip():
            continue
        events.append(parse_log_line(line))
    return events


def parse_log_line(line: str) -> LogEvent:
    """Parse a single log line."""
    nginx_match = _NGINX_RE.match(line)
    if nginx_match:
        ts = parse_nginx_timestamp(nginx_match.group("ts"))
        return LogEvent(
            raw_line=line,
            timestamp=ts,
            source_ip=nginx_match.group("ip"),
            endpoint=nginx_match.group("path"),
            status_code=int(nginx_match.group("status")),
            event_type="web_request",
            message_type=nginx_match.group("method"),
            service="http",
        )

    auth_match = _AUTH_LINE_RE.match(line)
    if auth_match:
        msg = auth_match.group("msg")
        event = LogEvent(
            raw_line=line,
            timestamp=parse_auth_timestamp(auth_match.group("ts")),
            event_type="system_event",
            message_type="generic",
            service=auth_match.group("svc"),
            source_ip=extract_first_ipv4(msg),
        )

        if failed := _FAILED_SSH_RE.search(msg):
            event.event_type = "auth_failed"
            event.message_type = "ssh_failed_password"
            event.source_ip = failed.group("ip")
            event.username = failed.group("user")
            return event

        if invalid := _INVALID_USER_RE.search(msg):
            event.event_type = "auth_failed"
            event.message_type = "ssh_invalid_user"
            event.source_ip = invalid.group("ip")
            event.username = invalid.group("user")
            return event

        if accepted := _ACCEPTED_SSH_RE.search(msg):
            event.event_type = "auth_success"
            event.message_type = "ssh_accepted_password"
            event.source_ip = accepted.group("ip")
            event.username = accepted.group("user")
            return event

        return event

    return LogEvent(
        raw_line=line,
        source_ip=extract_first_ipv4(line),
        event_type="system_event",
        message_type="unparsed",
    )

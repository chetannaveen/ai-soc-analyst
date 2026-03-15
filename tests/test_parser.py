"""Unit tests for log parsing."""

from __future__ import annotations

from pathlib import Path
import sys

PROJECT_ROOT = Path(__file__).resolve().parents[1]
if str(PROJECT_ROOT) not in sys.path:
    sys.path.insert(0, str(PROJECT_ROOT))

from log_parser import parse_log_line, parse_log_text


def test_parse_auth_failed_line() -> None:
    line = (
        "Mar 12 02:11:04 server sshd[1234]: Failed password for invalid user admin "
        "from 192.168.1.5 port 54422 ssh2"
    )
    ev = parse_log_line(line)
    assert ev.event_type == "auth_failed"
    assert ev.source_ip == "192.168.1.5"
    assert ev.username == "admin"


def test_parse_nginx_line() -> None:
    line = (
        '203.0.113.5 - - [12/Mar/2026:02:11:05 +0000] "GET /admin HTTP/1.1" '
        "401 123 '-' 'curl/8.0'"
    )
    ev = parse_log_line(line)
    assert ev.event_type == "web_request"
    assert ev.endpoint == "/admin"
    assert ev.status_code == 401
    assert ev.source_ip == "203.0.113.5"


def test_parse_mixed_text_skips_blank_lines() -> None:
    text = "\nfoo\n\nbar\n"
    events = parse_log_text(text)
    assert len(events) == 2

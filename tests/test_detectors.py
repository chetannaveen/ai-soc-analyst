"""Unit tests for suspicious activity detectors."""

from __future__ import annotations

from pathlib import Path
import sys

PROJECT_ROOT = Path(__file__).resolve().parents[1]
if str(PROJECT_ROOT) not in sys.path:
    sys.path.insert(0, str(PROJECT_ROOT))

from config import DetectionThresholds
from detectors import detect_suspicious_events
from log_parser import parse_log_text


def test_bruteforce_detected() -> None:
    text = "\n".join(
        [
            f"Mar 12 02:11:0{i} server sshd[1234]: Failed password for invalid user admin from 192.168.1.5 port 5442{i} ssh2"
            for i in range(6)
        ]
    )
    events = parse_log_text(text)
    findings = detect_suspicious_events(events, DetectionThresholds())
    assert any(f.incident_type == "Possible Brute Force Attack" for f in findings)


def test_admin_probing_detected() -> None:
    text = "\n".join(
        [
            '203.0.113.5 - - [12/Mar/2026:02:11:01 +0000] "GET /admin HTTP/1.1" 403 321 "-" "curl/8.0"',
            '203.0.113.5 - - [12/Mar/2026:02:11:02 +0000] "GET /wp-admin HTTP/1.1" 404 321 "-" "curl/8.0"',
        ]
    )
    events = parse_log_text(text)
    findings = detect_suspicious_events(events, DetectionThresholds())
    assert any(f.incident_type == "Admin Endpoint Probing" for f in findings)


def test_normal_traffic_not_flagged() -> None:
    text = "\n".join(
        [
            '198.51.100.1 - - [12/Mar/2026:10:00:01 +0000] "GET / HTTP/1.1" 200 1200 "-" "Mozilla/5.0"',
            '198.51.100.1 - - [12/Mar/2026:10:00:10 +0000] "GET /about HTTP/1.1" 200 900 "-" "Mozilla/5.0"',
            '198.51.100.2 - - [12/Mar/2026:10:01:12 +0000] "GET /products HTTP/1.1" 200 800 "-" "Mozilla/5.0"',
        ]
    )
    events = parse_log_text(text)
    findings = detect_suspicious_events(events, DetectionThresholds())
    assert findings == []

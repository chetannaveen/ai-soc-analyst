"""Suspicious activity detectors for parsed log events."""

from __future__ import annotations

from collections import defaultdict
from dataclasses import dataclass
from datetime import datetime, timedelta

from config import DetectionThresholds
from log_parser import LogEvent

ADMIN_PATH_KEYWORDS = ("/admin", "/login", "/wp-admin", "/phpmyadmin")


@dataclass
class DetectionRecord:
    """Single suspicious detection prior to aggregation."""

    incident_type: str
    source_ip: str
    events: list[LogEvent]
    severity_hint: str
    technique_hint: str
    recommendation_hint: str


def detect_suspicious_events(
    events: list[LogEvent], thresholds: DetectionThresholds
) -> list[DetectionRecord]:
    """Run all detectors and return detection records."""
    records: list[DetectionRecord] = []
    records.extend(_detect_bruteforce(events, thresholds))
    records.extend(_detect_password_spraying(events, thresholds))
    records.extend(_detect_admin_probing(events))
    records.extend(_detect_suspicious_scan(events, thresholds))
    records.extend(_detect_repeated_http_errors(events, thresholds))
    records.extend(_detect_unusual_login_hours(events, thresholds))
    records.extend(_detect_high_request_volume(events, thresholds))
    return records


def _within_window(
    first: datetime | None, second: datetime | None, minutes: int
) -> bool:
    if not first or not second:
        return False
    return second - first <= timedelta(minutes=minutes)


def _detect_bruteforce(
    events: list[LogEvent], thresholds: DetectionThresholds
) -> list[DetectionRecord]:
    failed_events_by_ip: dict[str, list[LogEvent]] = defaultdict(list)
    for ev in events:
        if ev.event_type == "auth_failed" and ev.source_ip:
            failed_events_by_ip[ev.source_ip].append(ev)

    findings: list[DetectionRecord] = []
    for ip, failed in failed_events_by_ip.items():
        failed.sort(key=lambda e: e.timestamp or datetime.min)
        window: list[LogEvent] = []
        for ev in failed:
            window.append(ev)
            if ev.timestamp:
                while window and window[0].timestamp and not _within_window(
                    window[0].timestamp, ev.timestamp, thresholds.brute_force_window_minutes
                ):
                    window.pop(0)
            if len(window) >= thresholds.brute_force_failures:
                findings.append(
                    DetectionRecord(
                        incident_type="Possible Brute Force Attack",
                        source_ip=ip,
                        events=window.copy(),
                        severity_hint="Medium",
                        technique_hint="Credential brute forcing against SSH authentication.",
                        recommendation_hint="Block or rate-limit source IP and validate follow-on successful logins.",
                    )
                )
                break
    return findings


def _detect_password_spraying(
    events: list[LogEvent], thresholds: DetectionThresholds
) -> list[DetectionRecord]:
    failed_by_ip: dict[str, list[LogEvent]] = defaultdict(list)
    for ev in events:
        if ev.event_type == "auth_failed" and ev.source_ip:
            failed_by_ip[ev.source_ip].append(ev)

    findings: list[DetectionRecord] = []
    for ip, failed in failed_by_ip.items():
        failed.sort(key=lambda e: e.timestamp or datetime.min)
        if len(failed) < thresholds.password_spray_min_attempts:
            continue

        distinct_users = {e.username for e in failed if e.username}
        if len(distinct_users) < thresholds.password_spray_distinct_users:
            continue

        first_ts = failed[0].timestamp
        last_ts = failed[-1].timestamp
        if first_ts and last_ts and not _within_window(
            first_ts, last_ts, thresholds.password_spray_window_minutes
        ):
            continue

        findings.append(
            DetectionRecord(
                incident_type="Possible Password Spraying",
                source_ip=ip,
                events=failed,
                severity_hint="High",
                technique_hint="Likely password spraying with one source targeting many accounts.",
                recommendation_hint="Enforce MFA and lockout policies; investigate targeted identities.",
            )
        )
    return findings


def _detect_admin_probing(events: list[LogEvent]) -> list[DetectionRecord]:
    suspicious_by_ip: dict[str, list[LogEvent]] = defaultdict(list)
    for ev in events:
        if ev.event_type != "web_request" or not ev.source_ip or not ev.endpoint:
            continue
        if any(keyword in ev.endpoint.lower() for keyword in ADMIN_PATH_KEYWORDS):
            suspicious_by_ip[ev.source_ip].append(ev)

    findings: list[DetectionRecord] = []
    for ip, matched_events in suspicious_by_ip.items():
        if len(matched_events) < 2:
            continue
        findings.append(
            DetectionRecord(
                incident_type="Admin Endpoint Probing",
                source_ip=ip,
                events=matched_events,
                severity_hint="Medium",
                technique_hint="Enumeration/probing of administrative web endpoints.",
                recommendation_hint="Restrict admin interfaces and monitor for follow-on exploitation.",
            )
        )
    return findings


def _detect_suspicious_scan(
    events: list[LogEvent], thresholds: DetectionThresholds
) -> list[DetectionRecord]:
    requests_by_ip: dict[str, list[LogEvent]] = defaultdict(list)
    for ev in events:
        if ev.event_type == "web_request" and ev.source_ip:
            requests_by_ip[ev.source_ip].append(ev)

    findings: list[DetectionRecord] = []
    for ip, reqs in requests_by_ip.items():
        reqs.sort(key=lambda e: e.timestamp or datetime.min)
        window: list[LogEvent] = []
        for ev in reqs:
            window.append(ev)
            if ev.timestamp:
                while window and window[0].timestamp and not _within_window(
                    window[0].timestamp, ev.timestamp, thresholds.scan_window_minutes
                ):
                    window.pop(0)
            distinct_paths = {item.endpoint for item in window if item.endpoint}
            if len(distinct_paths) >= thresholds.scan_distinct_paths:
                findings.append(
                    DetectionRecord(
                        incident_type="Suspicious Web Scanning",
                        source_ip=ip,
                        events=window.copy(),
                        severity_hint="Medium",
                        technique_hint="Automated discovery/scanning of multiple endpoints.",
                        recommendation_hint="Apply WAF/rate controls and inspect user-agent and payloads.",
                    )
                )
                break
    return findings


def _detect_repeated_http_errors(
    events: list[LogEvent], thresholds: DetectionThresholds
) -> list[DetectionRecord]:
    errors_by_ip: dict[str, list[LogEvent]] = defaultdict(list)
    for ev in events:
        if (
            ev.event_type == "web_request"
            and ev.source_ip
            and ev.status_code in {401, 403}
        ):
            errors_by_ip[ev.source_ip].append(ev)

    findings: list[DetectionRecord] = []
    for ip, errs in errors_by_ip.items():
        errs.sort(key=lambda e: e.timestamp or datetime.min)
        if len(errs) < thresholds.repeated_http_errors:
            continue
        first_ts = errs[0].timestamp
        last_ts = errs[-1].timestamp
        if first_ts and last_ts and not _within_window(
            first_ts, last_ts, thresholds.repeated_http_error_window_minutes
        ):
            continue
        findings.append(
            DetectionRecord(
                incident_type="Repeated Unauthorized/Forbidden Requests",
                source_ip=ip,
                events=errs,
                severity_hint="Medium",
                technique_hint="Likely forced browsing or unauthorized access attempts.",
                recommendation_hint="Investigate source intent and tighten authentication controls.",
            )
        )
    return findings


def _detect_unusual_login_hours(
    events: list[LogEvent], thresholds: DetectionThresholds
) -> list[DetectionRecord]:
    suspicious_by_ip: dict[str, list[LogEvent]] = defaultdict(list)
    for ev in events:
        if ev.event_type != "auth_success" or not ev.source_ip or not ev.timestamp:
            continue
        hour = ev.timestamp.hour
        if thresholds.unusual_login_start_hour <= hour <= thresholds.unusual_login_end_hour:
            suspicious_by_ip[ev.source_ip].append(ev)

    findings: list[DetectionRecord] = []
    for ip, logins in suspicious_by_ip.items():
        findings.append(
            DetectionRecord(
                incident_type="Unusual Login Hour Activity",
                source_ip=ip,
                events=logins,
                severity_hint="Low",
                technique_hint="Potential compromised credentials used during atypical operating hours.",
                recommendation_hint="Validate account ownership and enforce conditional access where possible.",
            )
        )
    return findings


def _detect_high_request_volume(
    events: list[LogEvent], thresholds: DetectionThresholds
) -> list[DetectionRecord]:
    reqs_by_ip: dict[str, list[LogEvent]] = defaultdict(list)
    for ev in events:
        if ev.event_type == "web_request" and ev.source_ip:
            reqs_by_ip[ev.source_ip].append(ev)

    findings: list[DetectionRecord] = []
    for ip, reqs in reqs_by_ip.items():
        reqs.sort(key=lambda e: e.timestamp or datetime.min)
        window: list[LogEvent] = []
        for ev in reqs:
            window.append(ev)
            if ev.timestamp:
                while window and window[0].timestamp and not _within_window(
                    window[0].timestamp,
                    ev.timestamp,
                    thresholds.high_request_window_minutes,
                ):
                    window.pop(0)
            if len(window) >= thresholds.high_request_volume:
                findings.append(
                    DetectionRecord(
                        incident_type="High Request Volume from Single Source",
                        source_ip=ip,
                        events=window.copy(),
                        severity_hint="Medium",
                        technique_hint="Potential automated traffic or denial-of-service precursor.",
                        recommendation_hint="Apply throttling and evaluate whether the source should be blocked.",
                    )
                )
                break
    return findings

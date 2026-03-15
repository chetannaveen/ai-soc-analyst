"""Configuration and threshold values for SOC analysis."""

from __future__ import annotations

from dataclasses import dataclass, field


DEFAULT_MODEL = "mistral"


@dataclass
class DetectionThresholds:
    """Tunable detection thresholds for suspicious activity rules."""

    brute_force_failures: int = 6
    brute_force_window_minutes: int = 5
    password_spray_distinct_users: int = 4
    password_spray_min_attempts: int = 6
    password_spray_window_minutes: int = 10
    repeated_auth_failures: int = 6
    repeated_auth_window_minutes: int = 5
    repeated_http_errors: int = 8
    repeated_http_error_window_minutes: int = 5
    scan_distinct_paths: int = 10
    scan_window_minutes: int = 2
    high_request_volume: int = 50
    high_request_window_minutes: int = 1
    unusual_login_start_hour: int = 0
    unusual_login_end_hour: int = 5
    max_evidence_lines: int = 6


@dataclass
class AnalyzerConfig:
    """Top-level application config."""

    default_model: str = DEFAULT_MODEL
    ollama_timeout_seconds: int = 90
    thresholds: DetectionThresholds = field(default_factory=DetectionThresholds)


DEFAULT_CONFIG = AnalyzerConfig()

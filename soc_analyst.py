"""CLI entrypoint for local SOC incident analysis with Ollama fallback."""

from __future__ import annotations

import argparse
import sys

from config import DEFAULT_CONFIG
from detectors import detect_suspicious_events
from incident_aggregator import aggregate_incidents
from log_parser import parse_log_text
from ollama_reporter import generate_llm_report, is_ollama_available
from reporter import render_json_report, render_terminal_report
from utils import read_log_file


def build_arg_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(
        description="Analyze security logs locally and generate SOC incident reports."
    )
    parser.add_argument("--file", help="Path to log file for analysis")
    parser.add_argument("--text", help="Raw log text content to analyze")
    parser.add_argument(
        "--model",
        default=DEFAULT_CONFIG.default_model,
        help=f"Ollama model name (default: {DEFAULT_CONFIG.default_model})",
    )
    parser.add_argument(
        "--json",
        action="store_true",
        help="Output report as JSON",
    )
    parser.add_argument(
        "--no-llm",
        action="store_true",
        help="Disable Ollama and use local rule-based reporting only",
    )
    parser.add_argument(
        "--verbose",
        action="store_true",
        help="Print verbose diagnostic information",
    )
    return parser


def main() -> int:
    parser = build_arg_parser()
    args = parser.parse_args()

    if not args.file and not args.text:
        parser.error("Provide at least one input source with --file or --text")

    if args.file and args.text:
        parser.error("Use either --file or --text for a single analysis run")

    log_text = args.text
    if args.file:
        try:
            log_text = read_log_file(args.file)
        except OSError as exc:
            print(f"Failed to read file '{args.file}': {exc}", file=sys.stderr)
            return 1

    assert log_text is not None
    events = parse_log_text(log_text)
    detections = detect_suspicious_events(events, DEFAULT_CONFIG.thresholds)
    incidents = aggregate_incidents(detections, DEFAULT_CONFIG.thresholds)

    if args.verbose:
        print(
            f"Parsed events: {len(events)} | Detection records: {len(detections)} | "
            f"Incidents: {len(incidents)}",
            file=sys.stderr,
        )

    llm_report: str | None = None
    fallback_reason: str | None = None

    if not args.no_llm and incidents:
        if is_ollama_available():
            success, response = generate_llm_report(incidents, args.model, DEFAULT_CONFIG)
            if success:
                llm_report = response
            else:
                fallback_reason = response
        else:
            fallback_reason = "Ollama is unavailable or not running"

    if args.json:
        output = render_json_report(incidents, llm_report=llm_report)
        print(output)
        if fallback_reason and args.verbose:
            print(f"LLM fallback triggered: {fallback_reason}", file=sys.stderr)
        return 0

    if llm_report:
        print(llm_report)
        return 0

    if fallback_reason and args.verbose:
        print(f"LLM fallback triggered: {fallback_reason}", file=sys.stderr)

    print(render_terminal_report(incidents))
    return 0


if __name__ == "__main__":
    raise SystemExit(main())

# ai-soc-analyst

`ai-soc-analyst` is a local-first Python SOC analysis tool that parses common security/server logs, detects suspicious behavior with deterministic rules, and produces professional incident reports.

It optionally uses a **local Ollama model** (`mistral`, `llama3`, `qwen`, or any installed local model) to generate analyst-style narratives. If Ollama is unavailable, the tool automatically falls back to a robust rule-based report generator.

## Features

- Local log ingestion from file path or raw pasted text
- Multi-format parsing:
  - SSH/auth logs
  - nginx/apache access logs
  - generic system/security logs
- Detection rules for:
  - brute-force login attempts
  - password spraying indicators
  - admin endpoint probing
  - web scanning behavior
  - repeated HTTP 401/403 responses
  - unusual login hours
  - high request volume from a source IP
- Incident aggregation with evidence and time ranges
- Ollama-based local AI report generation (no cloud APIs)
- Graceful fallback when Ollama is missing/unreachable
- Optional JSON export mode for automation

## Architecture

- `soc_analyst.py`: CLI entrypoint and orchestration
- `log_parser.py`: line-level parsing and event normalization
- `detectors.py`: suspicious behavior detection rules
- `incident_aggregator.py`: builds incident objects from findings
- `ollama_reporter.py`: local LLM integration with Ollama CLI
- `reporter.py`: terminal and JSON rendering
- `config.py`: thresholds and model defaults
- `utils.py`: file/timestamp/JSON helpers

Execution flow:

1. Ingest logs from `--file` or `--text`
2. Parse into normalized events
3. Run detection rules
4. Aggregate findings into incidents
5. Generate output:
   - Ollama narrative report (default if available)
   - Rule-based structured report (fallback)
   - JSON representation (`--json`)

## Ollama Integration (Local Only)

The tool checks local Ollama availability via:

- `ollama list`

If available, it generates a SOC narrative with:

- `ollama run <model>`

The model prompt enforces:

- concise incident-style output
- evidence-grounded analysis
- ATT&CK-style technique hints
- remediation recommendations

No OpenAI/Anthropic/Gemini/cloud API calls are used.

## Setup

### 1) Python environment

```bash
cd ai-soc-analyst
python3.11 -m venv .venv
source .venv/bin/activate
pip install -r requirements.txt
```

### 2) Optional: install Ollama and local models

```bash
ollama pull mistral
# or
ollama pull llama3
ollama pull qwen
```

## Usage

```bash
python soc_analyst.py --file sample_logs/ssh_bruteforce.log
python soc_analyst.py --text "Mar 12 02:11:04 server sshd[1234]: Failed password for invalid user admin from 192.168.1.5 port 54422 ssh2"
python soc_analyst.py --file sample_logs/nginx_scan.log --model mistral
python soc_analyst.py --file sample_logs/ssh_bruteforce.log --json
python soc_analyst.py --file sample_logs/ssh_bruteforce.log --no-llm
python soc_analyst.py --file sample_logs/nginx_scan.log --verbose
```

## Example Rule-Based Output

```text
==================================================
SOC INCIDENT REPORT
==================================================
Incident Type: Possible Brute Force Attack
Severity: Medium

Summary:
Possible Brute Force Attack detected from source 192.168.1.5. Matched 6 relevant events for this incident pattern.

Evidence:
- Source IP: 192.168.1.5
- Matched events: 6
- Time range: 2026-03-12 02:11:04 to 2026-03-12 02:12:03
- Mar 12 02:11:04 server sshd[1234]: Failed password for invalid user admin from 192.168.1.5 port 54422 ssh2
...

Possible Technique:
Credential brute forcing against SSH authentication.

Recommendations:
Block or rate-limit source IP and validate follow-on successful logins.
==================================================
```

## Fallback Behavior

Fallback is automatic if any of these conditions occur:

- `ollama` binary not installed
- Ollama daemon not running
- requested model unavailable
- runtime error/timeout from `ollama run`

In fallback mode, the program still outputs complete incident details with severity, evidence, technique hints, and remediation guidance.

## Tests

```bash
pytest -q
```

Current coverage includes:

- parser behavior for auth and nginx lines
- brute-force detection
- admin-probing detection
- normal-traffic no-alert baseline

## Future Improvements

- external config file for thresholds and business hours
- folder/batch mode for multiple log files
- CSV/JSON report export destinations
- MITRE ATT&CK tactic/technique ID mapping
- IP enrichment from local threat intel feeds

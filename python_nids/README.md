
# Python NIDS Analysis Pipeline

## Overview

The Python application processes Suricata EVE JSONL files and produces structured TCP port-sweep incidents, analysis history and analyst-oriented reports.

The application is file-based. It does not continuously monitor or tail the Suricata EVE log.

## Implemented Modules

| Module | Responsibility |
|---|---|
| `eve_reader.py` | Reads EVE JSONL, counts malformed records and handles incomplete final lines |
| `correlator.py` | Validates TCP flows and correlates unique destination ports by source, destination and time window |
| `database.py` | Persists events, incidents and analysis-run relationships in SQLite |
| `report_generator.py` | Generates HTML and CSV incident-history reports |
| `main.py` | Integrates ingestion, correlation, persistence, CLI output and report exports |

## Processing Sequence

1. Read the supplied EVE JSONL file.
2. Parse and account for valid, blank, malformed and incomplete records.
3. Validate TCP flow identifiers, IP addresses, destination ports and timestamps.
4. Deduplicate flow identifiers.
5. Group records by source and destination IP.
6. Correlate distinct destination ports within the configured time window.
7. Persist events, incidents and analysis-run history when a database is supplied.
8. Display human-readable or JSON output.
9. Optionally export incident history as HTML and CSV.

## Default Detection Configuration

| Parameter | Default |
|---|---:|
| Detection | TCP port-sweep correlation |
| Unique destination-port threshold | 10 |
| Time window | 30 seconds |
| Timestamp | Suricata `flow.start` |

The severity value is a laboratory triage priority and is not a confirmation of compromise.

## Running the Application

From the repository root:

```powershell
python -m python_nids.main `
    --input .\evidence\test-data\nids-positive-control.jsonl
```

With SQLite persistence:

```powershell
python -m python_nids.main `
    --input .\evidence\test-data\nids-positive-control.jsonl `
    --database .\reports\nids.db
```

With HTML and CSV exports:

```powershell
python -m python_nids.main `
    --input .\evidence\test-data\nids-positive-control.jsonl `
    --database .\reports\nids.db `
    --export-csv .\reports\generated\incidents.csv `
    --export-html .\reports\generated\incidents.html
```

For JSON output:

```powershell
python -m python_nids.main `
    --input .\evidence\test-data\nids-positive-control.jsonl `
    --json
```

## Testing

Run the complete automated test suite:

```powershell
python -m pytest -v
```

The latest GitHub Actions run passed 57 tests on Python 3.11 and completed the compile check. The workflow is defined in `.github/workflows/tests.yml`.

## Security Boundaries

- No automatic packet dropping.
- No firewall modifications.
- No authentication outcomes inferred from TCP connection metadata.
- No claim of real-time monitoring.
- Untrusted HTML values are escaped.
- Potential spreadsheet formula injection is neutralized in CSV exports.

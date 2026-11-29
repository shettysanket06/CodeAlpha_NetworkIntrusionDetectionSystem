# Python NIDS pipeline — v2.0

The Python engine consumes Suricata EVE JSONL from the Ubuntu sensor and produces lightweight analyst output.

Planned modules:
- `eve_reader.py`: robust JSONL reading and partial/malformed line handling.
- `event_parser.py`: validate and normalise event fields.
- `correlator.py`: unique TCP destination-port correlation by source, target, and time window.
- `severity.py`: transparent priority mapping and analyst rationale.
- `database.py`: SQLite schema and persistence.
- `alert_manager.py`: deduplication and incident assembly.
- `report_generator.py`: escaped HTML and CSV export.
- `main.py`: CLI entry point.

The engine will not block traffic, modify firewall rules, or claim authentication outcomes from network connection metadata.

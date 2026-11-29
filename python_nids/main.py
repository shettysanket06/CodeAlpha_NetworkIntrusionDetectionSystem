"""Command-line interface for the Suricata EVE NIDS pipeline."""

from __future__ import annotations

import argparse
import json
import sqlite3
from pathlib import Path
from typing import Sequence

from python_nids.correlator import correlate_port_sweeps
from python_nids.database import persist_analysis
from python_nids.eve_reader import read_eve_jsonl
from python_nids.report_generator import export_csv, export_html


def positive_integer(value: str) -> int:
    """Argparse type that accepts only positive integers."""
    try:
        parsed = int(value)
    except ValueError as exc:
        raise argparse.ArgumentTypeError("must be an integer") from exc

    if parsed < 1:
        raise argparse.ArgumentTypeError("must be greater than zero")

    return parsed


def build_parser() -> argparse.ArgumentParser:
    """Create the command-line argument parser."""
    parser = argparse.ArgumentParser(
        prog="python -m python_nids.main",
        description=(
            "Read Suricata EVE JSONL records and detect "
            "TCP port-sweep indicators."
        ),
    )

    parser.add_argument(
        "--input",
        required=True,
        type=Path,
        help="Path to a Suricata EVE JSONL file.",
    )

    parser.add_argument(
        "--threshold",
        type=positive_integer,
        default=10,
        help="Minimum unique destination TCP ports (default: 10).",
    )

    parser.add_argument(
        "--window",
        type=positive_integer,
        default=30,
        help="Correlation window in seconds (default: 30).",
    )

    parser.add_argument(
        "--database",
        type=Path,
        help="Optional SQLite database path for persistent storage.",
    )

    parser.add_argument(
        "--export-csv",
        type=Path,
        help="Optional path for CSV incident-history export. Requires --database.",
    )

    parser.add_argument(
        "--export-html",
        type=Path,
        help="Optional path for HTML incident-history export. Requires --database.",
    )

    parser.add_argument(
        "--json",
        action="store_true",
        help="Print the complete result as JSON.",
    )

    return parser


def build_result_payload(
    input_path: Path,
    read_result,
    incidents,
    threshold: int,
    window_seconds: int,
    persistence=None,
    database_path: Path | None = None,
    exports: dict | None = None,
) -> dict:
    """Build a structured, JSON-serialisable CLI result."""
    persistence_payload = None

    if persistence is not None:
        persistence_payload = {
            "database_file": str(database_path),
            **persistence.to_dict(),
        }

    return {
        "input_file": str(input_path),
        "configuration": {
            "detection": "TCP port-sweep correlation",
            "threshold": threshold,
            "window_seconds": window_seconds,
        },
        "ingestion": {
            "total_lines": read_result.total_lines,
            "parsed_events": read_result.parsed_events,
            "blank_lines": read_result.blank_lines,
            "malformed_json_lines": read_result.malformed_json_lines,
            "non_object_lines": read_result.non_object_lines,
            "incomplete_final_lines": read_result.incomplete_final_lines,
        },
        "incident_count": len(incidents),
        "incidents": [
            incident.to_dict() for incident in incidents
        ],
        "persistence": persistence_payload,
        "exports": exports or None,
        "issues": [
            {
                "line_number": issue.line_number,
                "kind": issue.kind,
                "message": issue.message,
            }
            for issue in read_result.issues
        ],
    }


def print_human_result(payload: dict) -> None:
    """Print ingestion statistics, incidents, and export locations."""
    ingestion = payload["ingestion"]

    print("\n========== SURICATA EVE ANALYSIS ==========")
    print(f"Input file: {payload['input_file']}")

    print("\n--- Ingestion Summary ---")
    print(f"Total lines:             {ingestion['total_lines']}")
    print(f"Parsed events:           {ingestion['parsed_events']}")
    print(f"Blank lines:             {ingestion['blank_lines']}")
    print(f"Malformed JSON lines:    {ingestion['malformed_json_lines']}")
    print(f"Non-object JSON lines:   {ingestion['non_object_lines']}")
    print(f"Incomplete final lines:  {ingestion['incomplete_final_lines']}")

    configuration = payload["configuration"]

    print("\n--- Detection Configuration ---")
    print(f"Detection: {configuration['detection']}")
    print(f"Unique-port threshold: {configuration['threshold']}")
    print(f"Window: {configuration['window_seconds']} seconds")

    print("\n--- Detection Results ---")
    print(f"Incidents detected: {payload['incident_count']}")

    if not payload["incidents"]:
        print("No TCP port-sweep indicators detected.")

    for index, incident in enumerate(payload["incidents"], start=1):
        print(f"\nIncident #{index}")
        print(f"Detection: {incident['detection_name']}")
        print(f"Severity: {incident['severity'].upper()} (lab triage priority)")
        print(f"Source: {incident['source_ip']}")
        print(f"Destination: {incident['destination_ip']}")
        print(f"Unique destination ports: {incident['unique_destination_ports']}")
        print(f"Ports: {', '.join(map(str, incident['observed_ports']))}")
        print(f"Window start: {incident['window_start']}")
        print(f"Window end: {incident['window_end']}")
        print(f"Flow IDs: {len(incident['flow_ids'])}")

    persistence = payload["persistence"]

    if persistence is not None:
        print("\n--- SQLite Persistence ---")
        print(f"Database: {persistence['database_file']}")
        print(f"Analysis run ID: {persistence['run_id']}")
        print(f"Events processed: {persistence['total_events']}")
        print(f"New events stored: {persistence['new_events']}")
        print(f"Duplicate events: {persistence['duplicate_events']}")
        print(f"Incidents detected: {persistence['incidents_detected']}")
        print(f"New incidents stored: {persistence['new_incidents']}")

    exports = payload["exports"]

    if exports:
        print("\n--- Generated Reports ---")

        if exports.get("csv"):
            print(f"CSV report: {exports['csv']}")

        if exports.get("html"):
            print(f"HTML report: {exports['html']}")

    if payload["issues"]:
        print("\n--- Ingestion Warnings ---")

        for issue in payload["issues"][:10]:
            print(
                f"Line {issue['line_number']}: "
                f"{issue['kind']} - {issue['message']}"
            )

        remaining = len(payload["issues"]) - 10
        if remaining > 0:
            print(f"... and {remaining} additional issues.")


def main(argv: Sequence[str] | None = None) -> int:
    """Run EVE ingestion, correlation, persistence, and optional exports."""
    parser = build_parser()
    args = parser.parse_args(argv)

    # Expand shell-style home-directory paths consistently on Windows and Unix.
    args.input = args.input.expanduser()
    if args.database is not None:
        args.database = args.database.expanduser()
    if args.export_csv is not None:
        args.export_csv = args.export_csv.expanduser()
    if args.export_html is not None:
        args.export_html = args.export_html.expanduser()

    if (args.export_csv or args.export_html) and args.database is None:
        parser.error("--export-csv and --export-html require --database.")

    try:
        read_result = read_eve_jsonl(args.input)

        incidents = correlate_port_sweeps(
            read_result.events,
            threshold=args.threshold,
            window_seconds=args.window,
        )

        persistence = None
        exports = {}

        if args.database is not None:
            persistence = persist_analysis(
                database_path=args.database,
                source_file=args.input,
                events=read_result.events,
                incidents=incidents,
            )

        if args.export_csv is not None:
            csv_path = export_csv(
                args.database,
                args.export_csv,
            )
            exports["csv"] = str(csv_path)

        if args.export_html is not None:
            html_path = export_html(
                args.database,
                args.export_html,
            )
            exports["html"] = str(html_path)

    except (OSError, ValueError, TypeError, sqlite3.Error) as exc:
        parser.exit(2, f"{parser.prog}: error: {exc}\n")

    payload = build_result_payload(
        input_path=args.input,
        read_result=read_result,
        incidents=incidents,
        threshold=args.threshold,
        window_seconds=args.window,
        persistence=persistence,
        database_path=args.database,
        exports=exports,
    )

    if args.json:
        print(json.dumps(payload, indent=2, ensure_ascii=False))
    else:
        print_human_result(payload)

    return 0


if __name__ == "__main__":
    raise SystemExit(main())

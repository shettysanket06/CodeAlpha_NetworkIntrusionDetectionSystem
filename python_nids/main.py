"""Command-line interface for the Suricata EVE NIDS pipeline."""

from __future__ import annotations

import argparse
import json
from dataclasses import asdict
from pathlib import Path
from typing import Sequence

from python_nids.correlator import correlate_port_sweeps
from python_nids.eve_reader import read_eve_jsonl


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
) -> dict:
    """Build a structured, JSON-serialisable CLI result."""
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
        "issues": [
            asdict(issue) for issue in read_result.issues
        ],
    }


def print_human_result(payload: dict) -> None:
    """Print ingestion statistics and incidents for an analyst."""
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
    """Run EVE ingestion and TCP port-sweep correlation."""
    parser = build_parser()
    args = parser.parse_args(argv)

    try:
        read_result = read_eve_jsonl(args.input)

        incidents = correlate_port_sweeps(
            read_result.events,
            threshold=args.threshold,
            window_seconds=args.window,
        )

    except (OSError, ValueError) as exc:
        parser.exit(2, f"{parser.prog}: error: {exc}\n")

    payload = build_result_payload(
        input_path=args.input,
        read_result=read_result,
        incidents=incidents,
        threshold=args.threshold,
        window_seconds=args.window,
    )

    if args.json:
        print(json.dumps(payload, indent=2, ensure_ascii=False))
    else:
        print_human_result(payload)

    return 0


if __name__ == "__main__":
    raise SystemExit(main())

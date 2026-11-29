"""Read and validate individual JSON objects from Suricata EVE JSONL files."""

from __future__ import annotations

import json
from dataclasses import dataclass
from pathlib import Path
from typing import Any


@dataclass(frozen=True)
class EveReadIssue:
    """A non-fatal issue encountered while reading an EVE file."""

    line_number: int
    kind: str
    message: str


@dataclass(frozen=True)
class EveReadResult:
    """Parsed events and ingestion statistics."""

    events: tuple[dict[str, Any], ...]
    total_lines: int
    parsed_events: int
    blank_lines: int
    malformed_json_lines: int
    non_object_lines: int
    incomplete_final_lines: int
    issues: tuple[EveReadIssue, ...]


def read_eve_jsonl(source: str | Path) -> EveReadResult:
    """Read a Suricata EVE JSONL file without failing on bad individual lines.

    A malformed final line without a line terminator is classified as
    incomplete because the file may have been read while Suricata was
    still writing the record.

    Valid JSON values must be JSON objects (Python dictionaries).
    Invalid lines are recorded in the result and skipped.
    """
    path = Path(source)

    events: list[dict[str, Any]] = []
    issues: list[EveReadIssue] = []

    total_lines = 0
    blank_lines = 0
    malformed_json_lines = 0
    non_object_lines = 0
    incomplete_final_lines = 0

    with path.open("r", encoding="utf-8-sig") as handle:
        for line_number, raw_line in enumerate(handle, start=1):
            total_lines += 1

            terminated = raw_line.endswith(("\n", "\r"))
            content = raw_line.rstrip("\r\n")

            if not content.strip():
                blank_lines += 1
                continue

            try:
                event = json.loads(content)
            except json.JSONDecodeError as exc:
                if not terminated:
                    incomplete_final_lines += 1
                    issues.append(
                        EveReadIssue(
                            line_number=line_number,
                            kind="incomplete_final_line",
                            message="Final line is not complete valid JSON.",
                        )
                    )
                else:
                    malformed_json_lines += 1
                    issues.append(
                        EveReadIssue(
                            line_number=line_number,
                            kind="malformed_json",
                            message=f"Invalid JSON: {exc.msg}",
                        )
                    )
                continue

            if not isinstance(event, dict):
                non_object_lines += 1
                issues.append(
                    EveReadIssue(
                        line_number=line_number,
                        kind="non_object_json",
                        message="JSON value is not an object.",
                    )
                )
                continue

            events.append(event)

    return EveReadResult(
        events=tuple(events),
        total_lines=total_lines,
        parsed_events=len(events),
        blank_lines=blank_lines,
        malformed_json_lines=malformed_json_lines,
        non_object_lines=non_object_lines,
        incomplete_final_lines=incomplete_final_lines,
        issues=tuple(issues),
    )

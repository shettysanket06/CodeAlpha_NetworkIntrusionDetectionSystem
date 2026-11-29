"""Read stored NIDS history and generate CSV and HTML reports."""

from __future__ import annotations

import csv
import html
import json
import sqlite3
from datetime import datetime, timezone
from pathlib import Path
from typing import Any


CSV_FIELDS = [
    "incident_key",
    "detection_name",
    "severity",
    "source_ip",
    "destination_ip",
    "threshold",
    "window_seconds",
    "unique_destination_ports",
    "observed_ports",
    "flow_ids",
    "window_start",
    "window_end",
    "first_seen_at",
]

def _safe_csv_cell(value: Any) -> Any:
    """Neutralize spreadsheet formula injection in untrusted text cells."""
    if not isinstance(value, str):
        return value

    stripped = value.lstrip()

    if value.startswith(("\t", "\r", "\n")) or stripped.startswith(
        ("=", "+", "-", "@")
    ):
        return "'" + value

    return value


def load_report_data(database_path: str | Path) -> dict[str, Any]:
    """Read analysis history and incidents from an existing SQLite database."""
    path = Path(database_path).expanduser()

    if not path.is_file():
        raise FileNotFoundError(f"Database does not exist: {path}")

    connection = sqlite3.connect(path)
    connection.row_factory = sqlite3.Row

    try:
        with connection:
            event_count = connection.execute(
                "SELECT COUNT(*) FROM events"
            ).fetchone()[0]

            incident_count = connection.execute(
                "SELECT COUNT(*) FROM incidents"
            ).fetchone()[0]

            run_count = connection.execute(
                "SELECT COUNT(*) FROM analysis_runs"
            ).fetchone()[0]

            incident_rows = connection.execute(
                """
                SELECT
                    incident_key,
                    detection_name,
                    source_ip,
                    destination_ip,
                    threshold,
                    window_seconds,
                    unique_destination_ports,
                    observed_ports_json,
                    flow_ids_json,
                    window_start,
                    window_end,
                    severity,
                    first_seen_at
                FROM incidents
                ORDER BY first_seen_at DESC, incident_key
                """
            ).fetchall()

            run_rows = connection.execute(
                """
                SELECT
                    run_id,
                    source_file,
                    started_at,
                    completed_at,
                    total_events,
                    new_events,
                    duplicate_events,
                    incidents_detected,
                    new_incidents
                FROM analysis_runs
                ORDER BY run_id DESC
                """
            ).fetchall()

        incidents = []

        for row in incident_rows:
            incident = dict(row)
            incident["observed_ports"] = json.loads(
                incident.pop("observed_ports_json")
            )
            incident["flow_ids"] = json.loads(
                incident.pop("flow_ids_json")
            )
            incidents.append(incident)

        return {
            "generated_at": datetime.now(timezone.utc).isoformat(),
            "summary": {
                "total_events": event_count,
                "total_incidents": incident_count,
                "total_analysis_runs": run_count,
            },
            "incidents": incidents,
            "analysis_runs": [dict(row) for row in run_rows],
        }

    finally:
        connection.close()


def export_csv(
    database_path: str | Path,
    output_path: str | Path,
) -> Path:
    """Export the stored incident history to CSV."""
    data = load_report_data(database_path)
    destination = Path(output_path).expanduser()
    destination.parent.mkdir(parents=True, exist_ok=True)

    with destination.open(
        "w",
        encoding="utf-8-sig",
        newline="",
    ) as handle:
        writer = csv.DictWriter(
            handle,
            fieldnames=CSV_FIELDS,
            extrasaction="ignore",
        )
        writer.writeheader()

        for incident in data["incidents"]:
            record = dict(incident)
            record["observed_ports"] = ", ".join(
                str(port) for port in incident["observed_ports"]
            )
            record["flow_ids"] = ", ".join(
                str(value) for value in incident["flow_ids"]
            )

            safe_record = {
                field: _safe_csv_cell(record.get(field, ""))
                for field in CSV_FIELDS
            }

            writer.writerow(safe_record)

    return destination


def _html_table(headers: list[str], rows: list[list[str]]) -> str:
    """Build an HTML table while escaping every untrusted cell."""
    header_html = "".join(
        f"<th>{html.escape(str(header))}</th>"
        for header in headers
    )

    if not rows:
        body_html = (
            f'<tr><td colspan="{len(headers)}" class="empty">'
            "No records available."
            "</td></tr>"
        )
    else:
        body_html = "".join(
            "<tr>"
            + "".join(
                f"<td>{html.escape(str(value))}</td>"
                for value in row
            )
            + "</tr>"
            for row in rows
        )

    return (
        '<div class="table-wrap"><table>'
        f"<thead><tr>{header_html}</tr></thead>"
        f"<tbody>{body_html}</tbody>"
        "</table></div>"
    )


def export_html(
    database_path: str | Path,
    output_path: str | Path,
) -> Path:
    """Generate a self-contained, escaped HTML incident-history report."""
    data = load_report_data(database_path)
    destination = Path(output_path)
    destination.parent.mkdir(parents=True, exist_ok=True)

    summary = data["summary"]

    incident_rows = [
        [
            incident["detection_name"],
            incident["severity"].upper(),
            incident["source_ip"],
            incident["destination_ip"],
            incident["unique_destination_ports"],
            ", ".join(map(str, incident["observed_ports"])),
            incident["window_start"],
            incident["window_end"],
        ]
        for incident in data["incidents"]
    ]

    run_rows = [
        [
            run["run_id"],
            run["source_file"],
            run["started_at"],
            run["completed_at"] or "Incomplete",
            run["total_events"],
            run["new_events"],
            run["duplicate_events"],
            run["incidents_detected"],
        ]
        for run in data["analysis_runs"]
    ]

    incident_table = _html_table(
        [
            "Detection",
            "Severity",
            "Source",
            "Destination",
            "Unique ports",
            "Observed ports",
            "Window start",
            "Window end",
        ],
        incident_rows,
    )

    run_table = _html_table(
        [
            "Run ID",
            "Source file",
            "Started",
            "Completed",
            "Events",
            "New events",
            "Duplicates",
            "Incidents",
        ],
        run_rows,
    )

    generated_at = html.escape(data["generated_at"])

    document = f"""<!DOCTYPE html>
<html lang="en">
<head>
<meta charset="UTF-8">
<meta name="viewport" content="width=device-width, initial-scale=1">
<title>NIDS Incident History</title>
<style>
body {{
    margin: 0;
    padding: 32px;
    background: #f3f6fa;
    color: #182333;
    font-family: Arial, sans-serif;
}}
main {{
    max-width: 1400px;
    margin: auto;
}}
h1, h2 {{
    color: #142b49;
}}
.meta {{
    color: #52647a;
    font-size: 13px;
}}
.cards {{
    display: grid;
    grid-template-columns: repeat(auto-fit, minmax(180px, 1fr));
    gap: 16px;
    margin: 24px 0;
}}
.card {{
    background: white;
    border: 1px solid #dbe3ed;
    border-radius: 8px;
    padding: 20px;
}}
.metric {{
    font-size: 28px;
    font-weight: bold;
    margin-top: 8px;
}}
.table-wrap {{
    overflow-x: auto;
    margin: 14px 0 32px;
}}
table {{
    width: 100%;
    min-width: 850px;
    border-collapse: collapse;
    background: white;
}}
th, td {{
    padding: 11px;
    text-align: left;
    border: 1px solid #dbe3ed;
    font-size: 13px;
}}
th {{
    background: #e9eff7;
}}
tr:nth-child(even) {{
    background: #f8fafc;
}}
.empty {{
    text-align: center;
    color: #64748b;
    padding: 24px;
}}
footer {{
    margin-top: 32px;
    color: #64748b;
    font-size: 12px;
}}
</style>
</head>
<body>
<main>
<h1>Network Intrusion Detection System</h1>
<p class="meta">Incident history report · Generated {generated_at}</p>

<section class="cards">
<div class="card">
<div>Total stored events</div>
<div class="metric">{summary['total_events']}</div>
</div>
<div class="card">
<div>Total stored incidents</div>
<div class="metric">{summary['total_incidents']}</div>
</div>
<div class="card">
<div>Analysis runs</div>
<div class="metric">{summary['total_analysis_runs']}</div>
</div>
</section>

<h2>Incident History</h2>
{incident_table}

<h2>Analysis Run History</h2>
{run_table}

<footer>
This report contains lab detection indicators. A detected indicator is
not proof of compromise or malicious intent.
</footer>
</main>
</body>
</html>
"""

    destination.write_text(document, encoding="utf-8")
    return destination

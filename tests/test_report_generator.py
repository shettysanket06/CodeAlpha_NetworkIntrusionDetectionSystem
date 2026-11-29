"""Tests for NIDS incident history and report generation."""

import csv
import json
import sqlite3
from pathlib import Path

import pytest

from python_nids.correlator import correlate_port_sweeps
from python_nids.database import persist_analysis
from python_nids.report_generator import (
    export_csv,
    export_html,
    load_report_data,
)


PROJECT_ROOT = Path(__file__).resolve().parents[1]
FIXTURE_DIR = PROJECT_ROOT / "evidence" / "test-data"


def load_events(filename):
    path = FIXTURE_DIR / filename

    with path.open("r", encoding="utf-8") as handle:
        return [json.loads(line) for line in handle if line.strip()]


def create_database(database, filename="nids-positive-control.jsonl"):
    events = load_events(filename)
    incidents = correlate_port_sweeps(events)

    persist_analysis(
        database,
        filename,
        events,
        incidents,
    )

    return events, incidents


def test_load_report_data_returns_incident_and_run_history(tmp_path):
    database = tmp_path / "nids.db"
    create_database(database)

    data = load_report_data(database)

    assert data["summary"]["total_events"] == 15
    assert data["summary"]["total_incidents"] == 1
    assert data["summary"]["total_analysis_runs"] == 1

    incident = data["incidents"][0]
    assert incident["source_ip"] == "192.168.56.1"
    assert incident["destination_ip"] == "192.168.56.10"
    assert incident["unique_destination_ports"] == 15
    assert incident["observed_ports"] == list(range(30000, 30015))

    assert data["analysis_runs"][0]["total_events"] == 15


def test_report_history_reflects_repeated_analysis_runs(tmp_path):
    database = tmp_path / "nids.db"
    create_database(database)
    create_database(database)

    data = load_report_data(database)

    assert data["summary"]["total_events"] == 15
    assert data["summary"]["total_incidents"] == 1
    assert data["summary"]["total_analysis_runs"] == 2

    assert len(data["analysis_runs"]) == 2
    assert data["analysis_runs"][0]["new_events"] == 0
    assert data["analysis_runs"][1]["new_events"] == 15


def test_empty_database_has_empty_incident_history(tmp_path):
    database = tmp_path / "empty.db"

    persist_analysis(database, "empty.jsonl", [], [])

    data = load_report_data(database)

    assert data["summary"]["total_events"] == 0
    assert data["summary"]["total_incidents"] == 0
    assert data["summary"]["total_analysis_runs"] == 1
    assert data["incidents"] == []


def test_missing_database_is_rejected(tmp_path):
    database = tmp_path / "missing.db"

    with pytest.raises(FileNotFoundError):
        load_report_data(database)


def test_csv_export_contains_incident_data(tmp_path):
    database = tmp_path / "nids.db"
    create_database(database)

    output = export_csv(
        database,
        tmp_path / "reports" / "incidents.csv",
    )

    assert output.exists()

    with output.open("r", encoding="utf-8-sig", newline="") as handle:
        rows = list(csv.DictReader(handle))

    assert len(rows) == 1
    assert rows[0]["source_ip"] == "192.168.56.1"
    assert rows[0]["destination_ip"] == "192.168.56.10"
    assert rows[0]["unique_destination_ports"] == "15"
    assert "30000" in rows[0]["observed_ports"]
    assert "30014" in rows[0]["observed_ports"]


def test_html_export_contains_summary_and_incident(tmp_path):
    database = tmp_path / "nids.db"
    create_database(database)

    output = export_html(
        database,
        tmp_path / "reports" / "incidents.html",
    )

    document = output.read_text(encoding="utf-8")

    assert "<title>NIDS Incident History</title>" in document
    assert "Total stored events" in document
    assert "Total stored incidents" in document
    assert "192.168.56.1" in document
    assert "192.168.56.10" in document
    assert "30014" in document
    assert "Analysis Run History" in document


def test_html_export_escapes_untrusted_incident_fields(tmp_path):
    database = tmp_path / "hostile.db"

    incident = {
        "detection_name": "<script>alert(1)</script>",
        "severity": "high",
        "source_ip": "<img src=x onerror=alert(1)>",
        "destination_ip": "192.168.56.10",
        "threshold": 10,
        "window_seconds": 30,
        "unique_destination_ports": 10,
        "observed_ports": list(range(30000, 30010)),
        "flow_ids": [str(index) for index in range(10)],
        "window_start": "2026-11-29T21:00:00+05:30",
        "window_end": "2026-11-29T21:00:10+05:30",
        "severity": "high",
    }

    persist_analysis(
        database,
        "hostile-test.jsonl",
        [],
        [incident],
    )

    output = export_html(database, tmp_path / "hostile.html")
    document = output.read_text(encoding="utf-8")

    assert "<script>alert(1)</script>" not in document
    assert "<img src=x onerror=alert(1)>" not in document
    assert "&lt;script&gt;alert(1)&lt;/script&gt;" in document
    assert "&lt;img src=x onerror=alert(1)&gt;" in document


def test_html_export_handles_no_incidents(tmp_path):
    database = tmp_path / "empty.db"
    persist_analysis(database, "empty.jsonl", [], [])

    output = export_html(database, tmp_path / "empty.html")
    document = output.read_text(encoding="utf-8")

    assert "No records available." in document
    assert "<title>NIDS Incident History</title>" in document


def test_csv_export_neutralizes_spreadsheet_formulas(tmp_path):
    database = tmp_path / "formula-injection.db"

    incident = {
        "detection_name": '=HYPERLINK("https://example.com","click")',
        "severity": "high",
        "source_ip": "  =1+1",
        "destination_ip": "\t@SUM(1,1)",
        "threshold": 10,
        "window_seconds": 30,
        "unique_destination_ports": 10,
        "observed_ports": list(range(30000, 30010)),
        "flow_ids": [str(index) for index in range(10)],
        "window_start": "2026-11-29T21:00:00+05:30",
        "window_end": "2026-11-29T21:00:10+05:30",
    }

    persist_analysis(
        database,
        "formula-injection-test.jsonl",
        [],
        [incident],
    )

    output = export_csv(
        database,
        tmp_path / "formula-injection.csv",
    )

    with output.open("r", encoding="utf-8-sig", newline="") as handle:
        rows = list(csv.DictReader(handle))

    assert len(rows) == 1

    assert rows[0]["detection_name"].startswith("'=")
    assert rows[0]["source_ip"] == "'  =1+1"
    assert rows[0]["destination_ip"] == "'\t@SUM(1,1)"

    assert rows[0]["flow_ids"]
    assert len(rows[0]["flow_ids"].split(", ")) == 10
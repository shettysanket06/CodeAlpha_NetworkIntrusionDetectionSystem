"""Tests for SQLite persistence and duplicate handling."""

import json
import sqlite3
from pathlib import Path

from python_nids.correlator import correlate_port_sweeps
from python_nids.database import persist_analysis


PROJECT_ROOT = Path(__file__).resolve().parents[1]
FIXTURE_DIR = PROJECT_ROOT / "evidence" / "test-data"


def load_events(filename):
    path = FIXTURE_DIR / filename

    with path.open("r", encoding="utf-8") as handle:
        return [json.loads(line) for line in handle if line.strip()]


def test_persists_events_and_incident(tmp_path):
    database = tmp_path / "nids" / "nids.db"
    events = load_events("nids-positive-control.jsonl")
    incidents = correlate_port_sweeps(events)

    summary = persist_analysis(
        database,
        "positive-control.jsonl",
        events,
        incidents,
    )

    assert summary.total_events == 15
    assert summary.new_events == 15
    assert summary.duplicate_events == 0
    assert summary.incidents_detected == 1
    assert summary.new_incidents == 1
    assert database.exists()

    with sqlite3.connect(database) as connection:
        assert connection.execute(
            "SELECT COUNT(*) FROM events"
        ).fetchone()[0] == 15

        assert connection.execute(
            "SELECT COUNT(*) FROM incidents"
        ).fetchone()[0] == 1

        stored = connection.execute(
            """
            SELECT source_ip, destination_ip, unique_destination_ports
            FROM incidents
            """
        ).fetchone()

    assert stored == ("192.168.56.1", "192.168.56.10", 15)


def test_reprocessing_same_file_does_not_duplicate_events_or_incidents(tmp_path):
    database = tmp_path / "nids.db"
    events = load_events("nids-positive-control.jsonl")
    incidents = correlate_port_sweeps(events)

    first = persist_analysis(database, "positive.jsonl", events, incidents)
    second = persist_analysis(database, "positive.jsonl", events, incidents)

    assert first.new_events == 15
    assert first.new_incidents == 1

    assert second.new_events == 0
    assert second.duplicate_events == 15
    assert second.incidents_detected == 1
    assert second.new_incidents == 0

    with sqlite3.connect(database) as connection:
        assert connection.execute(
            "SELECT COUNT(*) FROM events"
        ).fetchone()[0] == 15

        assert connection.execute(
            "SELECT COUNT(*) FROM incidents"
        ).fetchone()[0] == 1

        assert connection.execute(
            "SELECT COUNT(*) FROM analysis_runs"
        ).fetchone()[0] == 2

        assert connection.execute(
            "SELECT COUNT(*) FROM run_events"
        ).fetchone()[0] == 30

        assert connection.execute(
            "SELECT COUNT(*) FROM run_incidents"
        ).fetchone()[0] == 2


def test_negative_control_persists_events_without_incident(tmp_path):
    database = tmp_path / "negative.db"
    events = load_events("nids-negative-control.jsonl")
    incidents = correlate_port_sweeps(events)

    summary = persist_analysis(
        database,
        "negative-control.jsonl",
        events,
        incidents,
    )

    assert summary.new_events == 5
    assert summary.incidents_detected == 0
    assert summary.new_incidents == 0

    with sqlite3.connect(database) as connection:
        assert connection.execute(
            "SELECT COUNT(*) FROM events"
        ).fetchone()[0] == 5

        assert connection.execute(
            "SELECT COUNT(*) FROM incidents"
        ).fetchone()[0] == 0


def test_analysis_run_contains_ingestion_statistics(tmp_path):
    database = tmp_path / "runs.db"
    events = load_events("nids-positive-control.jsonl")
    incidents = correlate_port_sweeps(events)

    summary = persist_analysis(
        database,
        "positive-control.jsonl",
        events,
        incidents,
    )

    with sqlite3.connect(database) as connection:
        row = connection.execute(
            """
            SELECT
                source_file,
                total_events,
                new_events,
                duplicate_events,
                incidents_detected,
                new_incidents,
                completed_at
            FROM analysis_runs
            WHERE run_id = ?
            """,
            (summary.run_id,),
        ).fetchone()

    assert row is not None
    assert row[0] == "positive-control.jsonl"
    assert row[1:6] == (15, 15, 0, 1, 1)
    assert row[6] is not None


def test_database_foreign_keys_are_enforced(tmp_path):
    database = tmp_path / "foreign-keys.db"

    persist_analysis(
        database,
        "empty.jsonl",
        [],
        [],
    )

    with sqlite3.connect(database) as connection:
        connection.execute("PRAGMA foreign_keys = ON")

        try:
            connection.execute(
                """
                INSERT INTO run_events (run_id, event_key)
                VALUES (9999, 'missing-event')
                """
            )
        except sqlite3.IntegrityError:
            pass
        else:
            raise AssertionError("Foreign-key constraint was not enforced.")


def test_empty_analysis_is_persisted(tmp_path):
    database = tmp_path / "empty.db"

    summary = persist_analysis(
        database,
        "empty.jsonl",
        [],
        [],
    )

    assert summary.total_events == 0
    assert summary.new_events == 0
    assert summary.incidents_detected == 0

    with sqlite3.connect(database) as connection:
        assert connection.execute(
            "SELECT COUNT(*) FROM analysis_runs"
        ).fetchone()[0] == 1

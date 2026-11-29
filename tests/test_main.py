"""Tests for the NIDS command-line interface."""

import json
import shutil
from pathlib import Path

import pytest

from python_nids.main import main


PROJECT_ROOT = Path(__file__).resolve().parents[1]
FIXTURE_DIR = PROJECT_ROOT / "evidence" / "test-data"


def test_cli_detects_positive_control_as_json(capsys):
    source = FIXTURE_DIR / "nids-positive-control.jsonl"

    result = main(["--input", str(source), "--json"])

    output = json.loads(capsys.readouterr().out)

    assert result == 0
    assert output["incident_count"] == 1
    assert output["ingestion"]["parsed_events"] == 15

    incident = output["incidents"][0]
    assert incident["unique_destination_ports"] == 15
    assert incident["source_ip"] == "192.168.56.1"
    assert incident["destination_ip"] == "192.168.56.10"


def test_cli_reports_negative_control_without_incident(capsys):
    source = FIXTURE_DIR / "nids-negative-control.jsonl"

    result = main(["--input", str(source), "--json"])

    output = json.loads(capsys.readouterr().out)

    assert result == 0
    assert output["incident_count"] == 0
    assert output["ingestion"]["parsed_events"] == 5
    assert output["incidents"] == []


def test_cli_human_output_contains_incident_details(capsys):
    source = FIXTURE_DIR / "nids-positive-control.jsonl"

    result = main(["--input", str(source)])

    output = capsys.readouterr().out

    assert result == 0
    assert "SURICATA EVE ANALYSIS" in output
    assert "Incidents detected: 1" in output
    assert "192.168.56.1" in output
    assert "192.168.56.10" in output
    assert "Unique destination ports: 15" in output
    assert "HIGH" in output


def test_cli_reports_malformed_lines_and_continues(capsys, tmp_path):
    source = tmp_path / "mixed-events.jsonl"
    source.write_text(
        '{"event_type":"http"}\n{broken}\n',
        encoding="utf-8",
    )

    result = main(["--input", str(source), "--json"])

    output = json.loads(capsys.readouterr().out)

    assert result == 0
    assert output["ingestion"]["parsed_events"] == 1
    assert output["ingestion"]["malformed_json_lines"] == 1
    assert len(output["issues"]) == 1


def test_cli_missing_file_returns_error(capsys, tmp_path):
    source = tmp_path / "does-not-exist.jsonl"

    with pytest.raises(SystemExit) as exc_info:
        main(["--input", str(source)])

    assert exc_info.value.code == 2
    assert "error" in capsys.readouterr().err.lower()


def test_cli_accepts_custom_detection_threshold(capsys):
    source = FIXTURE_DIR / "nids-positive-control.jsonl"

    result = main([
        "--input", str(source),
        "--threshold", "15",
        "--window", "30",
        "--json",
    ])

    output = json.loads(capsys.readouterr().out)

    assert result == 0
    assert output["configuration"]["threshold"] == 15
    assert output["incident_count"] == 1


def test_cli_rejects_zero_threshold(capsys):
    source = FIXTURE_DIR / "nids-positive-control.jsonl"

    with pytest.raises(SystemExit) as exc_info:
        main(["--input", str(source), "--threshold", "0"])

    assert exc_info.value.code == 2
    assert "greater than zero" in capsys.readouterr().err

def test_cli_persists_events_and_incidents_when_database_is_supplied(
    capsys, tmp_path
):
    source = FIXTURE_DIR / "nids-positive-control.jsonl"
    database = tmp_path / "nested" / "nids.db"

    result = main([
        "--input", str(source),
        "--database", str(database),
        "--json",
    ])

    output = json.loads(capsys.readouterr().out)
    persistence = output["persistence"]

    assert result == 0
    assert database.exists()
    assert persistence["total_events"] == 15
    assert persistence["new_events"] == 15
    assert persistence["duplicate_events"] == 0
    assert persistence["incidents_detected"] == 1
    assert persistence["new_incidents"] == 1


def test_cli_reprocessing_does_not_duplicate_database_records(
    capsys, tmp_path
):
    source = FIXTURE_DIR / "nids-positive-control.jsonl"
    database = tmp_path / "nids.db"

    arguments = [
        "--input", str(source),
        "--database", str(database),
        "--json",
    ]

    main(arguments)
    capsys.readouterr()

    result = main(arguments)
    output = json.loads(capsys.readouterr().out)
    persistence = output["persistence"]

    assert result == 0
    assert persistence["total_events"] == 15
    assert persistence["new_events"] == 0
    assert persistence["duplicate_events"] == 15
    assert persistence["incidents_detected"] == 1
    assert persistence["new_incidents"] == 0


def test_cli_without_database_option_does_not_persist(capsys):
    source = FIXTURE_DIR / "nids-positive-control.jsonl"

    result = main(["--input", str(source), "--json"])

    output = json.loads(capsys.readouterr().out)

    assert result == 0
    assert output["incident_count"] == 1
    assert output["persistence"] is None

def test_cli_generates_csv_and_html_exports(capsys, tmp_path):
    source = FIXTURE_DIR / "nids-positive-control.jsonl"
    database = tmp_path / "nids.db"
    csv_path = tmp_path / "reports" / "incidents.csv"
    html_path = tmp_path / "reports" / "incidents.html"

    result = main([
        "--input", str(source),
        "--database", str(database),
        "--export-csv", str(csv_path),
        "--export-html", str(html_path),
        "--json",
    ])

    output = json.loads(capsys.readouterr().out)

    assert result == 0
    assert csv_path.exists()
    assert html_path.exists()
    assert output["exports"]["csv"] == str(csv_path)
    assert output["exports"]["html"] == str(html_path)

    csv_content = csv_path.read_text(encoding="utf-8-sig")
    html_content = html_path.read_text(encoding="utf-8")

    assert "192.168.56.1" in csv_content
    assert "192.168.56.10" in csv_content
    assert "30014" in csv_content
    assert "NIDS Incident History" in html_content


def test_cli_rejects_csv_export_without_database(capsys, tmp_path):
    source = FIXTURE_DIR / "nids-positive-control.jsonl"

    with pytest.raises(SystemExit) as exc_info:
        main([
            "--input", str(source),
            "--export-csv", str(tmp_path / "incidents.csv"),
        ])

    assert exc_info.value.code == 2
    assert "require --database" in capsys.readouterr().err


def test_cli_rejects_html_export_without_database(capsys, tmp_path):
    source = FIXTURE_DIR / "nids-positive-control.jsonl"

    with pytest.raises(SystemExit) as exc_info:
        main([
            "--input", str(source),
            "--export-html", str(tmp_path / "incidents.html"),
        ])

    assert exc_info.value.code == 2
    assert "require --database" in capsys.readouterr().err



def test_cli_expands_home_directory_paths(capsys, tmp_path, monkeypatch):
    home = tmp_path / "home"
    home.mkdir()

    # pathlib.expanduser uses HOME on Unix and USERPROFILE on Windows.
    monkeypatch.setenv("HOME", str(home))
    monkeypatch.setenv("USERPROFILE", str(home))

    source = home / "sample.jsonl"
    shutil.copyfile(FIXTURE_DIR / "nids-positive-control.jsonl", source)

    result = main([
        "--input", "~/sample.jsonl",
        "--database", "~/nids.db",
        "--export-csv", "~/reports/incidents.csv",
        "--export-html", "~/reports/incidents.html",
        "--json",
    ])

    output = json.loads(capsys.readouterr().out)

    assert result == 0
    assert output["input_file"] == str(source)
    assert (home / "nids.db").exists()
    assert (home / "reports" / "incidents.csv").exists()
    assert (home / "reports" / "incidents.html").exists()

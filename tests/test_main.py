"""Tests for the NIDS command-line interface."""

import json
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

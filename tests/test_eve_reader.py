"""Tests for Suricata EVE JSONL ingestion."""

import json

from python_nids.eve_reader import read_eve_jsonl


def test_reads_json_objects_and_ignores_blank_lines(tmp_path):
    path = tmp_path / "events.jsonl"
    path.write_text(
        '{"event_type":"flow"}\n\n{"event_type":"alert"}\n',
        encoding="utf-8",
    )

    result = read_eve_jsonl(path)

    assert result.parsed_events == 2
    assert result.total_lines == 3
    assert result.blank_lines == 1
    assert result.malformed_json_lines == 0
    assert result.non_object_lines == 0


def test_malformed_json_line_is_counted_and_skipped(tmp_path):
    path = tmp_path / "events.jsonl"
    path.write_text(
        '{"event_type":"flow"}\n{broken}\n',
        encoding="utf-8",
    )

    result = read_eve_jsonl(path)

    assert result.parsed_events == 1
    assert result.malformed_json_lines == 1
    assert result.incomplete_final_lines == 0
    assert result.issues[0].kind == "malformed_json"
    assert result.issues[0].line_number == 2


def test_non_object_json_value_is_counted_and_skipped(tmp_path):
    path = tmp_path / "events.jsonl"
    path.write_text(
        '{"event_type":"flow"}\n[1,2,3]\nnull\n',
        encoding="utf-8",
    )

    result = read_eve_jsonl(path)

    assert result.parsed_events == 1
    assert result.non_object_lines == 2
    assert all(issue.kind == "non_object_json" for issue in result.issues)


def test_incomplete_final_line_is_identified(tmp_path):
    path = tmp_path / "events.jsonl"
    path.write_text(
        '{"event_type":"flow"}\n{"event_type":',
        encoding="utf-8",
    )

    result = read_eve_jsonl(path)

    assert result.parsed_events == 1
    assert result.incomplete_final_lines == 1
    assert result.malformed_json_lines == 0
    assert result.issues[0].kind == "incomplete_final_line"


def test_valid_final_line_without_newline_is_read(tmp_path):
    path = tmp_path / "events.jsonl"
    path.write_text(
        '{"event_type":"flow"}',
        encoding="utf-8",
    )

    result = read_eve_jsonl(path)

    assert result.parsed_events == 1
    assert result.incomplete_final_lines == 0
    assert result.events[0]["event_type"] == "flow"


def test_utf8_bom_is_supported(tmp_path):
    path = tmp_path / "events.jsonl"
    path.write_text(
        '{"event_type":"flow"}\n',
        encoding="utf-8-sig",
    )

    result = read_eve_jsonl(path)

    assert result.parsed_events == 1
    assert result.events[0]["event_type"] == "flow"


def test_empty_file_returns_zero_counts(tmp_path):
    path = tmp_path / "empty.jsonl"
    path.write_text("", encoding="utf-8")

    result = read_eve_jsonl(path)

    assert result.events == ()
    assert result.total_lines == 0
    assert result.parsed_events == 0
    assert result.issues == ()

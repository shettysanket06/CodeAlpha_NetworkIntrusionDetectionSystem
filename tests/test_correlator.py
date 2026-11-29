"""Unit tests for the Suricata TCP port-sweep correlator."""

import copy
import json
from datetime import datetime, timedelta
from pathlib import Path

import pytest

from python_nids.correlator import correlate_port_sweeps


PROJECT_ROOT = Path(__file__).resolve().parents[1]
FIXTURE_DIR = PROJECT_ROOT / "evidence" / "test-data"


def load_jsonl(filename):
    path = FIXTURE_DIR / filename
    with path.open("r", encoding="utf-8") as file:
        return [json.loads(line) for line in file if line.strip()]


@pytest.fixture
def negative_events():
    return load_jsonl("nids-negative-control.jsonl")


@pytest.fixture
def positive_events():
    return load_jsonl("nids-positive-control.jsonl")


def test_five_port_negative_control_does_not_alert(negative_events):
    incidents = correlate_port_sweeps(negative_events)

    assert incidents == []


def test_fifteen_port_positive_control_alerts(positive_events):
    incidents = correlate_port_sweeps(positive_events)

    assert len(incidents) == 1

    incident = incidents[0]

    assert incident.source_ip == "192.168.56.1"
    assert incident.destination_ip == "192.168.56.10"
    assert incident.threshold == 10
    assert incident.window_seconds == 30
    assert incident.unique_destination_ports == 15
    assert incident.observed_ports == tuple(range(30000, 30015))
    assert len(incident.flow_ids) == 15
    assert incident.severity == "high"
    assert incident.window_end - incident.window_start <= timedelta(seconds=30)


def test_duplicate_flow_ids_are_counted_only_once(positive_events):
    duplicated_events = (
        positive_events
        + [copy.deepcopy(positive_events[0]) for _ in range(5)]
    )

    incidents = correlate_port_sweeps(duplicated_events)

    assert len(incidents) == 1
    assert incidents[0].unique_destination_ports == 15
    assert len(incidents[0].flow_ids) == 15


def test_fifteen_ports_spread_beyond_window_do_not_alert(positive_events):
    spaced_events = copy.deepcopy(positive_events)
    first_time = datetime.fromisoformat(
        spaced_events[0]["flow"]["start"]
    )

    for index, event in enumerate(spaced_events):
        event["flow"]["start"] = (
            first_time + timedelta(seconds=index * 31)
        ).isoformat()

    incidents = correlate_port_sweeps(spaced_events)

    assert incidents == []


def test_different_sources_are_not_combined(positive_events):
    split_events = copy.deepcopy(positive_events)

    for event in split_events[8:]:
        event["src_ip"] = "192.168.56.2"

    incidents = correlate_port_sweeps(split_events)

    assert incidents == []


def test_late_eve_timestamps_do_not_change_flow_correlation(positive_events):
    delayed_events = copy.deepcopy(positive_events)

    for index, event in enumerate(delayed_events):
        event["timestamp"] = (
            datetime(2035, 1, 1, tzinfo=datetime.now().astimezone().tzinfo)
            + timedelta(minutes=index)
        ).isoformat()

    incidents = correlate_port_sweeps(delayed_events)

    assert len(incidents) == 1
    assert incidents[0].unique_destination_ports == 15
    assert incidents[0].window_end - incidents[0].window_start <= timedelta(seconds=30)


def test_non_tcp_events_are_ignored(positive_events):
    mixed_events = copy.deepcopy(positive_events)
    mixed_events.append({
        "event_type": "alert",
        "proto": "ICMP",
        "flow_id": 999999,
    })

    incidents = correlate_port_sweeps(mixed_events)

    assert len(incidents) == 1
    assert incidents[0].unique_destination_ports == 15


def test_invalid_threshold_is_rejected(positive_events):
    with pytest.raises(ValueError, match="threshold"):
        correlate_port_sweeps(positive_events, threshold=0)


def test_invalid_window_is_rejected(positive_events):
    with pytest.raises(ValueError, match="window_seconds"):
        correlate_port_sweeps(positive_events, window_seconds=0)


def test_exact_threshold_at_exact_window_boundary_is_detected(positive_events):
    events = copy.deepcopy(positive_events[:10])

    first_time = datetime.fromisoformat(events[0]["flow"]["start"])

    for index, event in enumerate(events):
        event["flow"]["start"] = (
            first_time + timedelta(seconds=index * (30 / 9))
        ).isoformat()

    incidents = correlate_port_sweeps(events, threshold=10, window_seconds=30)

    assert len(incidents) == 1
    assert incidents[0].unique_destination_ports == 10
    assert incidents[0].window_end - incidents[0].window_start == timedelta(
        seconds=30
    )


def test_repeated_connections_to_same_port_do_not_trigger(positive_events):
    events = copy.deepcopy(positive_events)

    for event in events:
        event["dest_port"] = 443

    incidents = correlate_port_sweeps(events)

    assert incidents == []


def test_two_separate_scans_produce_two_incidents(positive_events):
    first_scan = copy.deepcopy(positive_events)
    second_scan = copy.deepcopy(positive_events)

    first_time = datetime.fromisoformat(first_scan[0]["flow"]["start"])

    for index, event in enumerate(second_scan):
        original_time = datetime.fromisoformat(event["flow"]["start"])

        event["flow"]["start"] = (
            original_time + timedelta(seconds=60)
        ).isoformat()

        event["flow_id"] = f"second-{event['flow_id']}"
        event["dest_port"] += 1000

    incidents = correlate_port_sweeps(first_scan + second_scan)

    assert len(incidents) == 2

    assert incidents[0].unique_destination_ports == 15
    assert incidents[1].unique_destination_ports == 15

    assert set(incidents[0].observed_ports).isdisjoint(
        set(incidents[1].observed_ports)
    )

    assert incidents[1].window_start - incidents[0].window_end > timedelta(
        seconds=30
    )


def test_timezone_naive_flow_timestamp_is_rejected(positive_events):
    events = copy.deepcopy(positive_events)

    timestamp = datetime.fromisoformat(events[0]["flow"]["start"])
    events[0]["flow"]["start"] = timestamp.replace(tzinfo=None).isoformat()

    with pytest.raises(ValueError, match="timezone offset"):
        correlate_port_sweeps(events)


def test_fractional_destination_port_is_rejected(positive_events):
    events = copy.deepcopy(positive_events)
    events[0]["dest_port"] = 80.5

    with pytest.raises(ValueError, match="destination port"):
        correlate_port_sweeps(events)


@pytest.mark.parametrize("invalid_threshold", [10.5, True, "10"])
def test_non_integer_threshold_is_rejected(positive_events, invalid_threshold):
    with pytest.raises(ValueError, match="threshold"):
        correlate_port_sweeps(
            positive_events,
            threshold=invalid_threshold,
        )


@pytest.mark.parametrize("invalid_window", [30.5, True, "30"])
def test_non_integer_window_is_rejected(positive_events, invalid_window):
    with pytest.raises(ValueError, match="window_seconds"):
        correlate_port_sweeps(
            positive_events,
            window_seconds=invalid_window,
        )


def test_different_destination_ips_are_not_combined(positive_events):
    events = copy.deepcopy(positive_events)

    for event in events[8:]:
        event["dest_ip"] = "192.168.56.11"

    incidents = correlate_port_sweeps(events)

    assert incidents == []
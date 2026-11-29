
"""Correlate Suricata TCP flow records into port-sweep indicators."""

from __future__ import annotations

from collections import defaultdict
from dataclasses import asdict, dataclass
from datetime import datetime, timedelta
from ipaddress import ip_address
from typing import Any, Iterable, Mapping


@dataclass(frozen=True)
class FlowRecord:
    """Validated fields required for TCP port-sweep correlation."""

    flow_id: str
    src_ip: str
    dest_ip: str
    dest_port: int
    started_at: datetime


@dataclass(frozen=True)
class PortSweepIncident:
    """A correlated TCP reconnaissance indicator."""

    source_ip: str
    destination_ip: str
    threshold: int
    window_seconds: int
    unique_destination_ports: int
    observed_ports: tuple[int, ...]
    flow_ids: tuple[str, ...]
    window_start: datetime
    window_end: datetime
    severity: str = "high"
    detection_name: str = "LOCAL NIDS TCP Port Sweep Correlation"

    def to_dict(self) -> dict[str, Any]:
        """Return a JSON-serialisable representation."""
        result = asdict(self)
        result["window_start"] = self.window_start.isoformat()
        result["window_end"] = self.window_end.isoformat()
        result["observed_ports"] = list(self.observed_ports)
        result["flow_ids"] = list(self.flow_ids)
        return result


def _parse_start_time(value: Any) -> datetime:
    """Parse an offset-aware Suricata flow.start timestamp."""
    if not isinstance(value, str) or not value.strip():
        raise ValueError("TCP flow record has no valid flow.start timestamp")

    normalised = value.strip()
    if normalised.endswith("Z"):
        normalised = normalised[:-1] + "+00:00"

    try:
        parsed = datetime.fromisoformat(normalised)
    except ValueError as exc:
        raise ValueError(f"Invalid flow.start timestamp: {value!r}") from exc

    if parsed.tzinfo is None or parsed.utcoffset() is None:
        raise ValueError("flow.start must include a timezone offset")

    return parsed


def _parse_flow_event(event: Mapping[str, Any]) -> FlowRecord | None:
    """Convert a relevant Suricata TCP flow event into a FlowRecord.

    Non-flow and non-TCP events are ignored. Malformed TCP flow records
    raise ValueError so data-quality problems are not silently hidden.
    """
    if event.get("event_type") != "flow":
        return None

    if str(event.get("proto", "")).upper() != "TCP":
        return None

    flow_id = event.get("flow_id")
    if flow_id is None or not str(flow_id).strip():
        raise ValueError("TCP flow record is missing flow_id")

    try:
        source_ip = str(ip_address(event["src_ip"]))
        destination_ip = str(ip_address(event["dest_ip"]))
    except (KeyError, ValueError) as exc:
        raise ValueError(
            "TCP flow record has an invalid source or destination IP"
        ) from exc

    # Validate the destination port without silently truncating
    # fractional values or accepting booleans.
    raw_port = event.get("dest_port")

    if isinstance(raw_port, bool):
        raise ValueError("TCP flow record has an invalid destination port")

    if isinstance(raw_port, int):
        destination_port = raw_port

    elif isinstance(raw_port, str):
        port_text = raw_port.strip()

        if (
            not port_text
            or not port_text.isascii()
            or not port_text.isdecimal()
        ):
            raise ValueError(
                "TCP flow record has an invalid destination port"
            )

        destination_port = int(port_text)

    else:
        raise ValueError("TCP flow record has an invalid destination port")

    if not 1 <= destination_port <= 65535:
        raise ValueError(
            f"Destination port out of range: {destination_port}"
        )

    flow = event.get("flow")
    if not isinstance(flow, Mapping):
        raise ValueError("TCP flow record is missing its flow object")

    started_at = _parse_start_time(flow.get("start"))

    return FlowRecord(
        flow_id=str(flow_id),
        src_ip=source_ip,
        dest_ip=destination_ip,
        dest_port=destination_port,
        started_at=started_at,
    )


def _correlate_pair(
    records: list[FlowRecord],
    threshold: int,
    window_seconds: int,
) -> list[PortSweepIncident]:
    """Find qualifying sliding windows for one source/destination pair."""
    records.sort(key=lambda record: record.started_at)

    window = timedelta(seconds=window_seconds)
    candidates: list[dict[str, Any]] = []
    left = 0

    for right, current in enumerate(records):
        while current.started_at - records[left].started_at > window:
            left += 1

        active_records = records[left:right + 1]
        ports = tuple(sorted({record.dest_port for record in active_records}))

        if len(ports) < threshold:
            continue

        candidate_start = active_records[0].started_at
        candidate_end = current.started_at

        candidate = {
            "start": candidate_start,
            "end": candidate_end,
            "ports": ports,
            "flow_ids": tuple(record.flow_id for record in active_records),
        }

        # Merge overlapping qualifying windows from the same scan activity.
        if candidates and candidate_start <= candidates[-1]["end"]:
            cluster = candidates[-1]
            cluster["end"] = max(cluster["end"], candidate_end)

            if len(ports) > len(cluster["ports"]):
                cluster["ports"] = ports
                cluster["flow_ids"] = candidate["flow_ids"]
                cluster["best_start"] = candidate_start
                cluster["best_end"] = candidate_end

        else:
            candidates.append({
                "start": candidate_start,
                "end": candidate_end,
                "best_start": candidate_start,
                "best_end": candidate_end,
                "ports": ports,
                "flow_ids": candidate["flow_ids"],
            })

    incidents = []

    for cluster in candidates:
        incidents.append(
            PortSweepIncident(
                source_ip=records[0].src_ip,
                destination_ip=records[0].dest_ip,
                threshold=threshold,
                window_seconds=window_seconds,
                unique_destination_ports=len(cluster["ports"]),
                observed_ports=cluster["ports"],
                flow_ids=cluster["flow_ids"],
                window_start=cluster["best_start"],
                window_end=cluster["best_end"],
            )
        )

    return incidents


def correlate_port_sweeps(
    events: Iterable[Mapping[str, Any]],
    threshold: int = 10,
    window_seconds: int = 30,
) -> list[PortSweepIncident]:
    """Detect TCP port-sweep indicators from Suricata EVE flow events.

    A source-target pair triggers when it contacts at least `threshold`
    distinct destination TCP ports within `window_seconds`.

    Flow records are deduplicated by flow_id. Correlation uses the
    Suricata flow.start timestamp, not the later EVE log timestamp.

    Severity "high" is this lab's configured triage priority. It is not
    a verdict that the activity is malicious or that a host is compromised.
    """
    if isinstance(threshold, bool) or not isinstance(threshold, int):
        raise ValueError("threshold must be an integer")

    if threshold < 1:
        raise ValueError("threshold must be at least 1")

    if isinstance(window_seconds, bool) or not isinstance(window_seconds, int):
        raise ValueError("window_seconds must be an integer")

    if window_seconds < 1:
        raise ValueError("window_seconds must be at least 1")

    seen_flow_ids: set[str] = set()
    grouped: dict[tuple[str, str], list[FlowRecord]] = defaultdict(list)

    for event in events:
        if not isinstance(event, Mapping):
            raise ValueError("Each event must be a mapping/dictionary")

        record = _parse_flow_event(event)
        if record is None:
            continue

        if record.flow_id in seen_flow_ids:
            continue

        seen_flow_ids.add(record.flow_id)
        grouped[(record.src_ip, record.dest_ip)].append(record)

    incidents: list[PortSweepIncident] = []

    for records in grouped.values():
        incidents.extend(
            _correlate_pair(
                records=records,
                threshold=threshold,
                window_seconds=window_seconds,
            )
        )

    return sorted(
        incidents,
        key=lambda incident: (
            incident.window_start,
            incident.source_ip,
            incident.destination_ip,
        ),
    )

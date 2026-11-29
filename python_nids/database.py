"""SQLite persistence for Suricata EVE events and NIDS incidents."""

from __future__ import annotations

import hashlib
import json
import sqlite3
from dataclasses import asdict, dataclass
from datetime import datetime, timezone
from pathlib import Path
from typing import Any, Iterable, Mapping


@dataclass(frozen=True)
class PersistenceSummary:
    """Summary of one database ingestion run."""

    run_id: int
    total_events: int
    new_events: int
    duplicate_events: int
    incidents_detected: int
    new_incidents: int

    def to_dict(self) -> dict[str, int]:
        return asdict(self)


def _utc_now() -> str:
    return datetime.now(timezone.utc).isoformat(timespec="seconds")


def _canonical_json(value: Any) -> str:
    """Serialise JSON consistently for stable hashing."""
    return json.dumps(
        value,
        sort_keys=True,
        separators=(",", ":"),
        ensure_ascii=False,
    )


def _event_key(event: Mapping[str, Any]) -> str:
    """Generate a stable key for an exact parsed EVE event."""
    return hashlib.sha256(
        _canonical_json(event).encode("utf-8")
    ).hexdigest()


def _incident_payload(incident: Any) -> dict[str, Any]:
    """Accept a PortSweepIncident or its dictionary representation."""
    if hasattr(incident, "to_dict"):
        payload = incident.to_dict()
    elif isinstance(incident, Mapping):
        payload = dict(incident)
    else:
        raise TypeError("Incident must be a mapping or expose to_dict().")

    return payload


def _incident_key(payload: Mapping[str, Any]) -> str:
    """Generate a stable key for a correlated incident."""
    identity = {
        "detection_name": payload["detection_name"],
        "source_ip": payload["source_ip"],
        "destination_ip": payload["destination_ip"],
        "threshold": payload["threshold"],
        "window_seconds": payload["window_seconds"],
        "window_start": payload["window_start"],
        "window_end": payload["window_end"],
        "flow_ids": sorted(str(value) for value in payload["flow_ids"]),
    }

    return hashlib.sha256(
        _canonical_json(identity).encode("utf-8")
    ).hexdigest()


def _create_schema(connection: sqlite3.Connection) -> None:
    """Create the database tables and indexes if they do not exist."""

    connection.executescript(
        """
        CREATE TABLE IF NOT EXISTS analysis_runs (
            run_id INTEGER PRIMARY KEY AUTOINCREMENT,
            source_file TEXT NOT NULL,
            started_at TEXT NOT NULL,
            completed_at TEXT,
            total_events INTEGER NOT NULL DEFAULT 0,
            new_events INTEGER NOT NULL DEFAULT 0,
            duplicate_events INTEGER NOT NULL DEFAULT 0,
            incidents_detected INTEGER NOT NULL DEFAULT 0,
            new_incidents INTEGER NOT NULL DEFAULT 0
        );

        CREATE TABLE IF NOT EXISTS events (
            event_key TEXT PRIMARY KEY,
            event_type TEXT,
            flow_id TEXT,
            src_ip TEXT,
            dest_ip TEXT,
            dest_port INTEGER,
            event_timestamp TEXT,
            event_json TEXT NOT NULL,
            first_seen_at TEXT NOT NULL
        );

        CREATE INDEX IF NOT EXISTS idx_events_flow_id
            ON events(flow_id);

        CREATE INDEX IF NOT EXISTS idx_events_source_destination
            ON events(src_ip, dest_ip);

        CREATE TABLE IF NOT EXISTS incidents (
            incident_key TEXT PRIMARY KEY,
            detection_name TEXT NOT NULL,
            source_ip TEXT NOT NULL,
            destination_ip TEXT NOT NULL,
            threshold INTEGER NOT NULL,
            window_seconds INTEGER NOT NULL,
            unique_destination_ports INTEGER NOT NULL,
            observed_ports_json TEXT NOT NULL,
            flow_ids_json TEXT NOT NULL,
            window_start TEXT NOT NULL,
            window_end TEXT NOT NULL,
            severity TEXT NOT NULL,
            first_seen_at TEXT NOT NULL
        );

        CREATE TABLE IF NOT EXISTS run_events (
            run_id INTEGER NOT NULL,
            event_key TEXT NOT NULL,
            PRIMARY KEY (run_id, event_key),
            FOREIGN KEY (run_id)
                REFERENCES analysis_runs(run_id),
            FOREIGN KEY (event_key)
                REFERENCES events(event_key)
        );

        CREATE TABLE IF NOT EXISTS run_incidents (
            run_id INTEGER NOT NULL,
            incident_key TEXT NOT NULL,
            PRIMARY KEY (run_id, incident_key),
            FOREIGN KEY (run_id)
                REFERENCES analysis_runs(run_id),
            FOREIGN KEY (incident_key)
                REFERENCES incidents(incident_key)
        );
        """
    )


def _event_columns(event: Mapping[str, Any]) -> tuple:
    """Extract optional searchable metadata from an EVE event."""
    raw_port = event.get("dest_port")

    if isinstance(raw_port, bool) or not isinstance(raw_port, int):
        raw_port = None

    flow_id = event.get("flow_id")

    if flow_id is not None:
        flow_id = str(flow_id)

    return (
        str(event.get("event_type"))
        if event.get("event_type") is not None
        else None,
        flow_id,
        event.get("src_ip") if isinstance(event.get("src_ip"), str) else None,
        event.get("dest_ip") if isinstance(event.get("dest_ip"), str) else None,
        raw_port,
        event.get("timestamp")
        if isinstance(event.get("timestamp"), str)
        else None,
    )


def persist_analysis(
    database_path: str | Path,
    source_file: str | Path,
    events: Iterable[Mapping[str, Any]],
    incidents: Iterable[Any],
) -> PersistenceSummary:
    """Persist EVE events and correlated incidents in one transaction.

    Exact duplicate events and identical incidents are stored only once.
    Each invocation still receives its own analysis_runs record, with
    links to the events and incidents observed during that run.
    """
    database_name = str(database_path)

    if database_name != ":memory:":
        expanded_path = Path(database_name).expanduser()
        expanded_path.parent.mkdir(parents=True, exist_ok=True)
        database_name = str(expanded_path)

    connection = sqlite3.connect(database_name)
    connection.execute("PRAGMA foreign_keys = ON")

    try:
        with connection:
            _create_schema(connection)

            started_at = _utc_now()

            cursor = connection.execute(
                """
                INSERT INTO analysis_runs (
                    source_file,
                    started_at
                )
                VALUES (?, ?)
                """,
                (str(source_file), started_at),
            )

            run_id = int(cursor.lastrowid)

            total_events = 0
            new_events = 0
            duplicate_events = 0

            for event in events:
                if not isinstance(event, Mapping):
                    raise ValueError("Every event must be a JSON object.")

                total_events += 1
                event_key = _event_key(event)
                event_json = _canonical_json(event)
                metadata = _event_columns(event)

                cursor = connection.execute(
                    """
                    INSERT OR IGNORE INTO events (
                        event_key,
                        event_type,
                        flow_id,
                        src_ip,
                        dest_ip,
                        dest_port,
                        event_timestamp,
                        event_json,
                        first_seen_at
                    )
                    VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?)
                    """,
                    (
                        event_key,
                        *metadata,
                        event_json,
                        started_at,
                    ),
                )

                if cursor.rowcount == 1:
                    new_events += 1
                else:
                    duplicate_events += 1

                connection.execute(
                    """
                    INSERT OR IGNORE INTO run_events (
                        run_id,
                        event_key
                    )
                    VALUES (?, ?)
                    """,
                    (run_id, event_key),
                )

            incident_count = 0
            new_incidents = 0

            for incident in incidents:
                payload = _incident_payload(incident)
                incident_key = _incident_key(payload)
                incident_count += 1

                cursor = connection.execute(
                    """
                    INSERT OR IGNORE INTO incidents (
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
                    )
                    VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
                    """,
                    (
                        incident_key,
                        payload["detection_name"],
                        payload["source_ip"],
                        payload["destination_ip"],
                        payload["threshold"],
                        payload["window_seconds"],
                        payload["unique_destination_ports"],
                        _canonical_json(payload["observed_ports"]),
                        _canonical_json(payload["flow_ids"]),
                        payload["window_start"],
                        payload["window_end"],
                        payload["severity"],
                        started_at,
                    ),
                )

                if cursor.rowcount == 1:
                    new_incidents += 1

                connection.execute(
                    """
                    INSERT OR IGNORE INTO run_incidents (
                        run_id,
                        incident_key
                    )
                    VALUES (?, ?)
                    """,
                    (run_id, incident_key),
                )

            connection.execute(
                """
                UPDATE analysis_runs
                SET
                    completed_at = ?,
                    total_events = ?,
                    new_events = ?,
                    duplicate_events = ?,
                    incidents_detected = ?,
                    new_incidents = ?
                WHERE run_id = ?
                """,
                (
                    _utc_now(),
                    total_events,
                    new_events,
                    duplicate_events,
                    incident_count,
                    new_incidents,
                    run_id,
                ),
            )

        return PersistenceSummary(
            run_id=run_id,
            total_events=total_events,
            new_events=new_events,
            duplicate_events=duplicate_events,
            incidents_detected=incident_count,
            new_incidents=new_incidents,
        )

    finally:
        connection.close()

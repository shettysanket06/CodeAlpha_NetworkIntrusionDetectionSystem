# Architecture — NIDS v1.0

## 1. Purpose

Build a reproducible passive network IDS that observes traffic routed through an Ubuntu sensor, uses Suricata to generate packet/flow telemetry, and processes EVE JSON with a small Python incident pipeline.

## 2. Logical architecture

```text
Kali attacker VM
   |  NIDS-ATTACK: 10.10.10.0/24
   v
Ubuntu Server (router + sensor)
   |-- NIC 1: 10.10.10.1/24
   |-- IP forwarding
   |-- Suricata passive capture on NIC 1 and NIC 2
   |-- EVE JSON (alert, flow, HTTP where available, stats)
   |-- Python reader -> parser -> correlator -> severity/alert manager
   |                                      |-> SQLite
   |                                      |-> HTML/CSV report
   |                                      |-> dry-run response recommendations
   v
   |  NIDS-TARGET: 10.10.20.0/24
Windows 11 target VM
```

## 3. Address plan

| VM/interface | VirtualBox network | Address |
|---|---|---|
| Kali NIC | NIDS-ATTACK | 10.10.10.10/24 |
| Ubuntu NIC 1 | NIDS-ATTACK | 10.10.10.1/24 |
| Ubuntu NIC 2 | NIDS-TARGET | 10.10.20.1/24 |
| Windows NIC | NIDS-TARGET | 10.10.20.10/24 |

Routes: Kali uses `10.10.10.1` to reach `10.10.20.0/24`; Windows uses `10.10.20.1` to reach `10.10.10.0/24`. Final interface names, route commands, gateway settings, and adapter modes must be confirmed against the actual VM configuration before applying changes.

## 4. Responsibilities

### Suricata
- Passive packet capture on both Ubuntu lab-facing interfaces.
- Custom local rules for ICMP, SSH connection bursts, and a harmless HTTP marker.
- EVE JSON output for alerts and flow telemetry (plus HTTP/stats when enabled and supported).
- No `drop`/`reject` actions and no inline IPS configuration.

### Python pipeline
- Read EVE JSONL robustly, including malformed or partial lines.
- Normalise event fields and timestamps.
- Deduplicate repeated alerts.
- Correlate unique destination ports per source/target over a configurable time window.
- Assign documented severity and store events/incidents in SQLite.
- Produce CLI output and HTML/CSV reports.
- Generate response recommendations in dry-run mode only.

## 5. Baseline detections

| Scenario | Signal | Classification boundary |
|---|---|---|
| TCP port scan | Distinct destination ports from one source to one target in a time window, using flow telemetry | Reconnaissance indicator; not every multi-port connection is malicious |
| ICMP burst | ICMP echo rate threshold | Potential ICMP probing/flood-like burst; tune against benign baseline |
| SSH burst | TCP SYN/connection rate to TCP/22 | Connection-burst indicator only; not proof of password guessing or failed logins |
| HTTP marker | Controlled URI/header marker observed by HTTP-capable inspection | Test signature only; do not label ordinary requests malicious without evidence |

## 6. Data flow

1. Lab traffic crosses the Ubuntu router.
2. Suricata observes packets on the relevant interface and emits EVE JSON events.
3. Python reads EVE JSONL, validates and normalises records.
4. Alert events are deduplicated; flow events feed the scan correlator.
5. Correlated incidents receive severity, rationale, source/destination, timestamps, and supporting event IDs.
6. Events and incidents are stored in SQLite and exported to HTML/CSV.
7. A dry-run response recommendation may be written; no firewall state is changed.

## 7. Trust boundaries and safeguards

- VirtualBox Internal Networks are the only networks used for traffic-generation tests.
- No scanning beyond the isolated lab subnets.
- Ubuntu may temporarily have a NAT adapter for package installation; disable/disconnect it before detection tests and verify no forwarding path to the host/home network exists.
- Sensor is passive. Do not enable IPS mode or blocking rules.
- SSH burst is not represented as failed authentication without target auth-log corroboration.
- Preserve original timestamps and raw event references for auditability.

## 8. Acceptance criteria

See `docs/testing_methodology.md` for planned validation and `README.md` for the project-level definition of done. Architecture remains provisional until Phase 1 confirms adapter count, interface names, guest OS versions, and routing capability.

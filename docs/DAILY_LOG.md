
# Daily Work Log — NIDS v2.0

> **Record type:** Retrospective reconstruction entered on 2026-11-30. Work dates, time windows and focused hours are based on personal recollection; contemporaneous time records were not maintained.

| Date (local) | Phase/task | Start–end | Focused time | Work performed |
|---|---|---|---:|---|
| 2026-11-25 | P0 — Scope Reset and P1 — Laboratory Setup | 2:00 PM–9:00 PM | 6 hours | Reviewed the original multi-VM architecture and revised the project scope to a single Ubuntu sensor/target VM. Inspected the existing VirtualBox environment, configured the Host-only network, preserved NAT connectivity and SSH administration, and established host-to-guest connectivity. |
| 2026-11-26 | P1 — Laboratory Validation and P2 — Suricata Setup | 2:00 PM–9:00 PM | 6 hours | Verified the Windows and Ubuntu Host-only IP addresses, checked network isolation and disabled IP forwarding. Installed Suricata 8.0.8, configured passive capture on `enp0s8`, configured EVE JSON output and validated the sensor configuration. |
| 2026-11-27 | P3 — Detection Scenarios | 2:00 PM–9:00 PM | 6 hours | Implemented and tested the TCP port-sweep, ICMP echo-request burst and suspicious HTTP URI detection scenarios. Created local Suricata signatures, generated controlled positive and negative traffic, and examined the resulting EVE events. |
| 2026-11-28 | P4 — Python NIDS Event Engine | 2:00 PM–9:00 PM | 6 hours | Developed the EVE JSONL reader, input validation and TCP port-sweep correlator. Implemented flow-ID deduplication, sliding-window correlation, SQLite event and incident persistence, and automated tests for parsing, correlation and database operations. |
| 2026-11-29 | P5 — CLI and Reporting; P6 — QA and Validation | 2:00 PM–9:00 PM | 6 hours | Integrated the command-line analysis workflow, JSON output, SQLite persistence and HTML/CSV report generation. Performed positive and negative testing, hardened destination-port and configuration validation, added report security tests, replayed actual Suricata telemetry and completed project QA. |

## Work Summary

| Metric | Total |
|---|---:|
| Working dates | 5 |
| Daily working window | 2:00 PM–9:00 PM |
| Focused hours per day | 6 |
| Total focused hours | **30 hours** |
| Phases covered | P0–P6 |

## Record-Keeping Note

- Phase P7 covers final documentation, repository review and publication work performed after the dates recorded above.

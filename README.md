# CodeAlpha — Network Intrusion Detection System (NIDS)

> **Status:** Phase 0 scaffold initialized. Lab deployment and detections are not yet implemented.

A controlled, isolated three-VM network intrusion detection lab built around **Suricata (passive IDS mode)** and a Python event-processing pipeline. The project will ingest Suricata EVE JSON, correlate telemetry into analyst-readable incidents, store records in SQLite, and generate HTML/CSV reports.

## Project objectives

- Detect controlled reconnaissance and suspicious traffic in an isolated VirtualBox lab.
- Use Suricata for packet inspection and rule-based event generation.
- Use Python for EVE JSON ingestion, normalisation, deduplication, correlation, severity assignment, and reporting.
- Validate detections with repeatable benign and controlled test traffic.
- Produce evidence, tests, operational documentation, and a reproducible setup guide.

## Planned lab topology

```text
Kali Linux (attacker)                  Windows 11 (target)
10.10.10.10/24                         10.10.20.10/24
        |                                      |
        | NIDS-ATTACK                          | NIDS-TARGET
        |                                      |
Ubuntu Server — router + passive Suricata sensor + Python NIDS
NIC 1: 10.10.10.1/24             NIC 2: 10.10.20.1/24
```

The Ubuntu VM will route between two **VirtualBox Internal Networks** and passively monitor both interfaces. Test traffic stays inside this lab. A temporary NAT adapter may be used for package installation/updates and should be disconnected or disabled before detection exercises.

## Planned detection scenarios

1. TCP port-scan behaviour — correlate distinct destination ports from Suricata flow telemetry over a time window.
2. ICMP echo burst — thresholded custom Suricata rule.
3. SSH connection burst — thresholded SYN/connection indicator; this is **not** proof of failed logins.
4. Suspicious HTTP request — harmless test marker/request pattern; no exploit or malware payloads.

## Response boundary

This is a **passive IDS**, not an inline IPS. The response component may recommend actions and write a dry-run `blocklist.csv`; it must not alter host firewalls or automatically block traffic.

## Scope exclusions

- No public-network scanning or testing.
- No malware execution or real exploit payloads.
- No active IPS/drop/reject rules or automatic firewall changes.
- No Wazuh/Elastic/Kibana integration, machine learning, or full web dashboard.
- No claims of failed SSH authentication without authentication-log evidence.
- No extra detection scenarios until all four baseline scenarios pass.

## Repository layout

```text
suricata/       Sensor configuration and local rules
python_nids/    Python event-processing and reporting pipeline
traffic/        Safe, repeatable lab traffic scenarios
tests/          Automated tests and representative EVE JSON fixtures
reports/        Generated HTML and CSV reports
evidence/       Screenshots and captured validation evidence
docs/           Architecture, setup, testing, security review, daily log
```

## Planned phases and estimate

| Phase | Work | Estimate |
|---|---|---:|
| P0 | Scope, architecture, repository scaffold | 2 h |
| P1 | Virtual network lab and route validation | 8 h |
| P2 | Suricata installation and EVE configuration | 4 h |
| P3 | Custom rules and detection logic | 6 h |
| P4 | Controlled traffic generation/replay | 5 h |
| P5 | Python ingestion, correlation, SQLite | 9 h |
| P6 | Analyst reports and dry-run response | 4 h |
| P7 | QA, tuning, false-positive review | 5 h |
| P8 | Documentation, evidence, GitHub cleanup | 5 h |
|  | **Core estimate** | **48 h** |
|  | Contingency reserve | **6 h** |
|  | **Total planning estimate** | **54 h** |

Estimates are planning figures, not hours worked. Record actual focused time in `docs/DAILY_LOG.md` only after doing the work.

## Current status

- [x] Scope and exclusions documented
- [x] Proposed topology and addressing documented
- [x] Repository scaffold created
- [ ] Public GitHub repository created and scaffold pushed
- [ ] VirtualBox network adapters configured
- [ ] Routes and isolation validated
- [ ] Suricata installed and monitoring both lab interfaces
- [ ] Four detection scenarios validated
- [ ] Python pipeline, tests, reports, and evidence completed

## Safety and reproducibility

Only generate test traffic between the designated lab VMs. Do not point scans or traffic-generation commands at public IP addresses, your home network, or devices outside this isolated lab. Record software versions, interface names, commands, and actual test results as they are verified.

## License

To be selected before public release. Do not imply that third-party rules or sample PCAPs are owned by this project; preserve their original licenses and attribution.

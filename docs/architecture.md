
# Network Intrusion Detection System — Architecture

## 1. Purpose and Scope

This document describes the architecture of the CodeAlpha Network Intrusion Detection System (NIDS).

The project implements a controlled, passive network intrusion detection laboratory using:

- Suricata 8.0.8 for network traffic inspection.
- Python 3.11 for EVE JSONL ingestion and detection correlation.
- SQLite for event and incident persistence.
- Command-line analysis and HTML/CSV reporting.

The laboratory uses one Ubuntu 24.04.4 LTS VirtualBox guest as both the Suricata sensor and monitored endpoint. A Windows 11 host generates controlled test traffic over a VirtualBox Host-only network.

This is a single-sensor educational implementation. It does not provide enterprise-wide network visibility, continuous SIEM monitoring, automated incident response, or inline intrusion prevention.

## 2. Confirmed Environment

| Component | Configuration |
|---|---|
| Host operating system | Windows 11 |
| VirtualBox | 7.2.4r170995 |
| Virtual machine | `Ubuntu.20` |
| Guest operating system | Ubuntu 24.04.4 LTS, x86-64 |
| Guest allocation | 4 GB RAM, 2 vCPU |
| Suricata version | 8.0.8 |
| Python version | 3.11.9 on Windows |
| Python test framework | pytest 9.1.1 |
| Database | SQLite |

### Network interfaces

| Device | Interface | Address | Responsibility |
|---|---|---|---|
| Windows host | VirtualBox Host-only adapter | `192.168.56.1/24` | Controlled traffic generation |
| Ubuntu guest | `enp0s3` | `10.0.2.15/24` | NAT connectivity, SSH administration and package downloads |
| Ubuntu guest | `enp0s8` | `192.168.56.10/24` | Suricata capture and laboratory traffic |

The existing NAT adapter is retained. SSH administration uses the existing VirtualBox host-port forwarding configuration:

- Windows endpoint: `127.0.0.1:2222`
- Ubuntu guest service: TCP port 22

The Host-only adapter provides the isolated host-to-guest test path.

Ubuntu IP forwarding remains disabled. The guest is not used as a router.

## 3. Network Topology

```text
                       WINDOWS 11 HOST
                  Traffic Generator / Analyst
                            |
                    192.168.56.1/24
                            |
                  VirtualBox Host-only
                       192.168.56.0/24
                            |
                            |
                     UBUNTU.20 GUEST
                      Ubuntu 24.04.4
                            |
              +-------------+-------------+
              |                           |
          Adapter 1                   Adapter 2
             NAT                       Host-only
          enp0s3                        enp0s8
        10.0.2.15                  192.168.56.10
              |                           |
        SSH / Updates               Suricata IDS
                                          |
                                  Passive Inspection
                                          |
                                      EVE JSON
                                          |
                                  Python NIDS Engine
                                          |
                              +-----------+-----------+
                              |           |           |
                           SQLite       CLI       HTML / CSV
```

### Network boundaries

The Host-only network carries controlled test traffic between the Windows host and Ubuntu guest.

The NAT interface is retained separately for guest-initiated connectivity, package installation and administration.

The architecture deliberately excludes:

- Bridged networking.
- Additional attacker or target virtual machines.
- Router or multi-subnet configurations.
- Static routing and IP forwarding.
- Scanning the physical LAN or public IP addresses.

Suricata captures traffic on `enp0s8`, not the NAT administration interface.

## 4. Component Responsibilities

### 4.1 Windows Host

The Windows 11 host acts as the controlled traffic generator and analyst workstation.

Responsibilities:

- Generate bounded TCP connection probes against the Ubuntu Host-only IP.
- Send controlled ICMP echo requests.
- Generate HTTP requests to the temporary Ubuntu HTTP test server.
- Administer the Ubuntu guest through the existing SSH port-forward.
- Run the Python NIDS analysis application and automated tests.
- Review CLI output and generated reports.

The host sends test traffic only to `192.168.56.10`.

### 4.2 Ubuntu Sensor

The Ubuntu guest acts as both the monitored endpoint and Suricata sensor.

Responsibilities:

- Receive controlled laboratory traffic on `enp0s8`.
- Run Suricata in passive IDS mode.
- Write structured EVE JSON events.
- Host a temporary HTTP test server bound only to `192.168.56.10:8080` when the HTTP detection test is conducted.

The guest does not route traffic between its NAT and Host-only interfaces.

### 4.3 Suricata

Suricata 8.0.8 performs passive network inspection on `enp0s8`.

The configured EVE JSON output includes these event categories:

- `alert`
- `flow`
- `http`
- `stats`

The deployed local signature file is:

`/etc/suricata/rules/local.rules`

The Suricata rule configuration loads the local signatures alongside the downloaded rule set.

Two custom alert signatures support the ICMP and HTTP test scenarios.

Suricata remains in IDS mode. No inline IPS, packet dropping, or firewall modification is part of the project.

### 4.4 Python NIDS Application

The Python application consumes EVE JSONL files and provides the analysis pipeline.

Main modules:

| Module | Responsibility |
|---|---|
| `eve_reader.py` | JSONL ingestion, blank-line handling and malformed/incomplete record accounting |
| `correlator.py` | TCP flow validation, deduplication and port-sweep correlation |
| `database.py` | SQLite persistence and analysis-run relationships |
| `report_generator.py` | Incident history retrieval and HTML/CSV report generation |
| `main.py` | Command-line interface and integration of the processing pipeline |

The application processes a supplied EVE JSONL file when invoked. It does not continuously monitor or tail the Suricata log.

## 5. Detection Architecture

The system contains three baseline detection scenarios. They use two different detection mechanisms: custom Suricata signatures and Python flow correlation.

| ID | Detection | Implementation | Evidence |
|---|---|---|---|
| D1 | ICMP echo-request burst | Custom Suricata threshold signature | Suricata alert event |
| D2 | Suspicious HTTP URI | Custom Suricata HTTP signature | Suricata alert and HTTP event |
| D3 | TCP port-sweep correlation | Python analysis of Suricata TCP flow events | `flow` records and unique destination ports |

### D3 — TCP Port-Sweep Correlation

The Python correlator groups TCP flow records by:

- Source IP address.
- Destination IP address.

It uses the Suricata `flow.start` timestamp to evaluate activity inside a configurable sliding time window.

Default configuration:

| Parameter | Value |
|---|---:|
| Unique destination-port threshold | 10 |
| Time window | 30 seconds |

Only distinct destination ports count toward the threshold. Repeated connections to the same port do not increase the count.

Flow identifiers are deduplicated to avoid counting repeated records as independent flow observations.

A qualifying incident contains:

- Source and destination IP.
- Unique destination-port count.
- Observed destination ports.
- Flow identifiers.
- Correlation window start and end.
- Configured threshold and window.
- Detection name and laboratory severity.

The application labels this detection `high` for laboratory triage. This is not proof of malicious intent or compromise.

### D1 — ICMP Echo-Request Burst

A custom Suricata signature detects a thresholded sequence of ICMP echo requests.

Configured test threshold:

- Five echo requests.
- Within ten seconds.
- Directed to the Ubuntu Host-only address.

A lower-rate request sequence is used as a negative control.

The signature indicates an ICMP burst, not a confirmed denial-of-service attack.

### D2 — Suspicious HTTP URI

A custom Suricata HTTP signature matches a harmless test URI sent to the temporary HTTP server on port 8080.

The controlled marker is:

`/nids-test-suspicious`

The server binds to `192.168.56.10:8080`.

Ordinary HTTP requests are used as negative controls.

The signature validates application-layer inspection. It does not represent detection of a real exploit or malware payload.

## 6. Event Processing and Data Flow

The processing sequence is:

1. The Windows host generates a controlled network test.
2. Ubuntu receives the traffic on its Host-only interface.
3. Suricata passively inspects the traffic.
4. Suricata writes structured events to `/var/log/suricata/eve.json`.
5. The required EVE records are supplied to the Python application as JSONL input.
6. The EVE reader parses records and reports ingestion issues.
7. The correlator validates TCP flow fields and uses `flow.start` for time-based correlation.
8. Duplicate flow identifiers are ignored.
9. Qualifying port-sweep activity is represented as a structured incident.
10. The database module persists events, incidents and analysis-run relationships.
11. The CLI displays analysis results and optional exports generate HTML and CSV reports.

### Processing flow

```text
Controlled Windows Traffic
           |
           v
Ubuntu Host-only Interface
           |
           v
Suricata Passive Inspection
           |
           v
       EVE JSONL
           |
           v
     EVE Reader
           |
           v
  Validation / Parsing
           |
           v
  TCP Flow Correlator
           |
           v
 SQLite Persistence
           |
      +----+----+
      |         |
      v         v
   CLI Output  Report Generator
                   |
                +--+--+
                |     |
                v     v
               CSV   HTML
```

The ICMP and HTTP signatures generate Suricata alerts. The TCP port-sweep correlator operates on TCP flow telemetry. These mechanisms should not be described as one unified rule engine.

## 7. SQLite Data Model

The SQLite database stores analysis history and correlated findings.

| Table | Responsibility |
|---|---|
| `analysis_runs` | Records individual analysis executions and ingestion statistics |
| `events` | Stores unique processed event records |
| `incidents` | Stores correlated detection incidents |
| `run_events` | Links an analysis run to its associated events |
| `run_incidents` | Links an analysis run to its associated incidents |

Event and incident deduplication prevents identical records from being stored repeatedly.

Repeated analysis executions are retained as separate analysis runs, allowing the report generator to show processing history.

## 8. Reporting Architecture

The application supports three output forms.

### CLI

Displays:

- Input-file and ingestion statistics.
- Detection configuration.
- Incident count and details.
- Persistence results.
- Export destinations.
- Processing issues.

The CLI also supports JSON-formatted output.

### CSV

Exports incident-history data for structured review.

The export includes incident identifiers, detection information, source and destination addresses, observed ports, flow identifiers and timestamps.

Spreadsheet formula-injection protection is applied to potentially dangerous text values.

### HTML

Generates a self-contained incident-history report with:

- Total stored events.
- Total stored incidents.
- Analysis-run count.
- Incident history.
- Analysis-run history.

Untrusted values are HTML-escaped before insertion into the report.

## 9. Validation and Evidence

The project has been validated using automated tests, controlled positive/negative laboratory traffic and actual Suricata flow telemetry.

### Automated tests

Latest verified result:

**57 tests passed** in the latest successful GitHub Actions run on Python 3.11. The workflow also completed the byte-compilation check.

The test suite covers:

- TCP port-sweep positive and negative controls.
- Unique destination-port counting.
- Duplicate flow-ID handling.
- Sliding-window boundaries.
- Separate scan correlation.
- Source/destination isolation.
- Timestamp and port validation.
- Invalid threshold and window configurations.
- EVE JSONL parsing.
- SQLite persistence and deduplication.
- CLI operation.
- CSV and HTML report generation.
- HTML escaping and CSV formula-injection protection.

### Actual Suricata flow validation

The evidence file:

`evidence/test-data/nids-live-validation.jsonl`

was extracted from the Ubuntu Suricata EVE log.

Recorded results:

| Measurement | Result |
|---|---:|
| TCP flow records | 28 |
| Unique flow IDs | 28 |
| Malformed records | 0 |
| Unique destination ports across the complete dataset | 21 |
| Correlated incidents | 1 |
| Unique ports in the detected incident | 15 |
| Configured correlation window | 30 seconds |
| Observed incident duration | 10.535 seconds |

Detected activity:

- Source: `192.168.56.1`
- Destination: `192.168.56.10`
- Observed ports: `30000–30014`
- Threshold: 10 unique ports
- Time window: 30 seconds

The earlier five-port negative-control activity did not trigger the port-sweep correlation threshold.

The evidence demonstrates that the Python correlation engine processed actual Suricata telemetry rather than relying exclusively on synthetic test records.

The result remains a controlled laboratory detection, not proof of an actual attack.

## 10. Security Boundaries and Non-Goals

The project intentionally excludes:

- Continuous live EVE monitoring.
- Distributed or multi-sensor correlation.
- Enterprise SIEM integration.
- Wazuh, Elastic and Kibana.
- Machine-learning detection.
- Web dashboards.
- Automated blocking and incident response.
- Inline IPS or firewall modifications.
- Bridged networking and public-network scanning.
- Additional attacker or target virtual machines.

The laboratory is restricted to controlled communication between the Windows host and Ubuntu Host-only IP.

The NAT interface remains dedicated to guest administration and package connectivity.

## 11. Current Limitations

The current system is a file-based NIDS analysis application supported by a passive Suricata sensor.

It does not provide:

- Continuous monitoring.
- Automated alert notifications.
- Multi-host enterprise visibility.
- Full packet-payload forensic analysis.
- Automated response or remediation.

These boundaries are deliberate and should be preserved in project descriptions and portfolio claims.

## 12. Acceptance Criteria

The architecture is considered validated against the current project scope when:

- The Windows-to-Ubuntu Host-only path is verified.
- The existing NAT and SSH administration path remains functional.
- Ubuntu IP forwarding remains disabled.
- Suricata captures on `enp0s8`.
- EVE JSON events are generated.
- The ICMP and HTTP signatures pass controlled tests.
- TCP flow correlation passes positive and negative controls.
- The Python application processes actual Suricata flow telemetry.
- SQLite persistence and deduplication work.
- CLI, HTML and CSV outputs are generated successfully.
- The automated test suite passes.
- Documentation and committed evidence accurately describe the implementation.

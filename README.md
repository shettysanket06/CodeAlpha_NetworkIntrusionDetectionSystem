
# Network Intrusion Detection System (NIDS)

A lab-scale Network Intrusion Detection System built using Suricata, Python and SQLite. The project demonstrates network traffic inspection, rule-based detection, TCP reconnaissance correlation, event persistence and analyst-oriented reporting.

**Project:** CodeAlpha Network Intrusion Detection System
**Environment:** Windows 11 host + Ubuntu 24.04.4 LTS VirtualBox VM
**Sensor:** Suricata 8.0.8
**Implementation:** Python 3.11
**Detection mode:** Passive IDS
**Project scope:** Single-sensor, host-only laboratory

---

## 1. Project Overview

This project implements a small network intrusion detection laboratory using an existing Ubuntu VirtualBox virtual machine as both the Suricata sensor and monitored endpoint.

The Windows host generates controlled network traffic over a VirtualBox Host-only network. Suricata passively inspects traffic arriving at the Ubuntu Host-only interface and writes relevant events to its EVE JSON log.

A Python-based analysis pipeline processes the exported EVE JSONL data, validates records, correlates TCP port-sweep activity, and stores events and incidents in SQLite.

The application provides command-line analysis and generates HTML and CSV incident reports.

The project implements three detection scenarios:

1. **D1 — ICMP echo-request burst:** a custom Suricata threshold signature.
2. **D2 — Suspicious HTTP URI:** a custom Suricata HTTP signature.
3. **D3 — TCP port-sweep correlation:** Python analysis of Suricata TCP flow records.

This is an educational, controlled laboratory implementation. It is not an enterprise network sensor, a continuously running SIEM, or an automated incident-response platform.

---

## 2. Laboratory Architecture

### Network topology

```text
                    WINDOWS 11 HOST
                 Traffic Generator / Analyst
                       |
              Host-only IP: 192.168.56.1
                       |
              VirtualBox Host-only Network
                       |
                       |
                 UBUNTU 24.04.4
                   Ubuntu.20
                       |
           +-----------+-----------+
           |                       |
       Adapter 1               Adapter 2
          NAT                   Host-only
       enp0s3                    enp0s8
     10.0.2.15               192.168.56.10
           |                       |
    SSH / Updates           Suricata Sensor
                                   |
                            Passive Inspection
                                   |
                              EVE JSON
                                   |
                         Python NIDS Pipeline
                                   |
                   +---------------+---------------+
                   |               |               |
                SQLite          CLI Output       Reports
                                               HTML / CSV
```

### Network boundaries

| Component | Interface | IP address | Purpose |
|---|---|---|---|
| Windows host | VirtualBox Host-only adapter | 192.168.56.1 | Controlled traffic generation |
| Ubuntu guest | `enp0s3` | 10.0.2.15 | NAT connectivity and administration |
| Ubuntu guest | `enp0s8` | 192.168.56.10 | Suricata capture and test traffic |

The existing NAT interface is retained for Ubuntu package downloads and SSH administration.

The Host-only interface is used for controlled laboratory traffic between Windows and Ubuntu.

Ubuntu IP forwarding remains disabled. The VM is not configured as a router.

---

## 3. Technology Stack

| Technology | Purpose |
|---|---|
| Ubuntu 24.04.4 LTS | NIDS sensor environment |
| Suricata 8.0.8 | Passive network traffic inspection |
| EVE JSON | Structured network event logging |
| Python 3.11 | Event ingestion and detection correlation |
| SQLite | Event and incident persistence |
| HTML | Analyst-readable incident reports |
| CSV | Structured incident export |
| pytest | Automated testing |
| VirtualBox 7.2.4 | Isolated laboratory environment |
| Git / GitHub | Source control and project documentation |

---

## 4. Detection Scenarios

### D3 — TCP Port-Sweep Correlation

**Detection method:** Python correlation of Suricata TCP flow records.

The application groups TCP flow records by source IP and destination IP, then counts unique destination ports within a configurable sliding time window.

Default configuration:

- Threshold: 10 unique destination TCP ports.
- Time window: 30 seconds.
- Source: Suricata EVE `flow` events.
- Timestamp: `flow.start`.

Repeated connections to an already observed destination port do not increase the unique-port count.

The detection is a reconnaissance indicator, not proof of malicious intent or system compromise.

### D1 — ICMP Echo-Request Burst

**Detection method:** Custom Suricata signature.

A thresholded ICMP rule identifies a burst of echo requests from a source.

Laboratory configuration:

- Threshold: 5 ICMP echo requests.
- Time window: 10 seconds.
- Destination: Ubuntu Host-only IP.

A lower-rate request sequence is used as a negative control.

This indicates ICMP probing activity; it does not establish a denial-of-service attack.

### D2 — Suspicious HTTP URI

**Detection method:** Custom Suricata HTTP application-layer signature.

A temporary Python HTTP server runs on the Ubuntu Host-only address and listens on port 8080.

A harmless test URI is used to validate the custom signature:

`/nids-test-suspicious`

Ordinary HTTP requests are used as negative controls.

This is a controlled signature demonstration, not detection of a real exploit or malware payload.

---

## 5. Python NIDS Processing Pipeline

The Python application provides the following capabilities:

### EVE JSONL ingestion

- Reads Suricata EVE JSON Lines.
- Handles blank lines and malformed JSON records.
- Identifies incomplete final records.
- Supports UTF-8 BOM input.
- Tracks ingestion statistics.

### Event validation and correlation

- Validates TCP flow fields.
- Checks source and destination IP addresses.
- Validates destination TCP ports.
- Requires timezone-aware `flow.start` timestamps.
- Deduplicates flow identifiers.
- Groups flows by source and destination.
- Counts unique destination ports within a configurable time window.

### SQLite persistence

The database maintains:

- Analysis run history.
- Stored event records.
- Correlated incidents.
- Run-to-event associations.
- Run-to-incident associations.

Repeated processing of the same data does not duplicate stored events or identical incidents.

### Reporting

The application supports:

- Human-readable CLI output.
- JSON output.
- SQLite persistence.
- CSV incident exports.
- HTML incident-history reports.

CSV output includes spreadsheet formula-injection protection. HTML output escapes untrusted values.

---

## 6. Repository Structure

```text
CodeAlpha_NetworkIntrusionDetectionSystem/
├── .github/
│   └── workflows/
│       └── tests.yml
├── docs/
│   ├── DAILY_LOG.md
│   ├── architecture.md
│   ├── environment_baseline.md
│   ├── phase_plan.md
│   ├── references.md
│   ├── scope_v2.md
│   ├── security_review.md
│   └── testing_methodology.md
├── evidence/
│   ├── detections/
│   │   ├── detection_01_icmp_burst.md
│   │   ├── detection_02_suspicious_http.md
│   │   └── detection_03_tcp_port_sweep.md
│   ├── network_topology/
│   │   └── phase1_network_validation.md
│   └── test-data/
│       ├── nids-live-validation.jsonl
│       ├── nids-negative-control.jsonl
│       └── nids-positive-control.jsonl
├── python_nids/
│   ├── eve_reader.py
│   ├── correlator.py
│   ├── database.py
│   ├── report_generator.py
│   └── main.py
├── reports/
│   ├── csv/
│   └── html/
├── suricata/
│   ├── README.md
│   ├── eve_config.yaml
│   └── local.rules
├── tests/
│   ├── test_correlator.py
│   ├── test_database.py
│   ├── test_eve_reader.py
│   ├── test_main.py
│   └── test_report_generator.py
├── traffic/
│   ├── README.md
│   └── test_scenarios.md
├── .gitignore
├── requirements.txt
└── README.md
```

The repository contains a reference copy of the two custom Suricata signatures in `suricata/local.rules`. The active sensor configuration and deployed rules remain on the Ubuntu VM at `/etc/suricata/suricata.yaml` and `/etc/suricata/rules/local.rules`. Repository changes do not automatically deploy to the VM. `suricata/eve_config.yaml` is a documentation note, not a complete replacement configuration.

## 7. Running the Python NIDS

### Prerequisites

- Python 3.11 or later.
- Project dependencies installed.
- A Suricata EVE JSONL file.

Install dependencies:

```powershell
python -m pip install -r requirements.txt
```

Run the automated tests:

```powershell
python -m pytest -v
```

Analyze an EVE JSONL file:

```powershell
python -m python_nids.main `
    --input .\evidence\test-data\nids-positive-control.jsonl
```

Analyze and persist results in SQLite:

```powershell
python -m python_nids.main `
    --input .\evidence\test-data\nids-positive-control.jsonl `
    --database .\reports\nids.db
```

Generate CSV and HTML reports:

```powershell
python -m python_nids.main `
    --input .\evidence\test-data\nids-positive-control.jsonl `
    --database .\reports\nids.db `
    --export-csv .\reports\incidents.csv `
    --export-html .\reports\incidents.html
```

Display JSON output:

```powershell
python -m python_nids.main `
    --input .\evidence\test-data\nids-positive-control.jsonl `
    --json
```

The application processes the supplied log file. It does not automatically tail EVE logs or provide continuous live monitoring.

---

## 8. Validation and Test Results

The project has been tested using both prepared Suricata EVE fixtures and actual telemetry captured by the laboratory sensor.

### Automated tests

Latest verified test result:

**57 tests passed** in the latest successful GitHub Actions run on Python 3.11. The workflow also completed the byte-compilation check.

The workflow is defined in `.github/workflows/tests.yml` and runs on pushes to `main` and this review branch, pull requests targeting `main`, and manual dispatch.

Coverage includes:

- Positive and negative TCP port-sweep controls.
- Unique destination-port counting.
- Duplicate flow-ID handling.
- Sliding-window boundaries.
- Separate scan correlation.
- Source and destination isolation.
- Timestamp validation.
- Destination-port validation.
- Configuration type validation.
- EVE JSONL ingestion.
- SQLite persistence and deduplication.
- CLI execution and export options.
- CSV formula-injection protection.
- HTML output escaping.

Run the suite using:

```powershell
python -m pytest -v
```

### Actual Suricata telemetry validation

A filtered dataset was extracted from the Ubuntu sensor's actual EVE JSON log.

Recorded results:

| Validation | Result |
|---|---:|
| TCP flow records ingested | 28 |
| Unique flow IDs | 28 |
| Malformed records | 0 |
| Unique destination ports across dataset | 21 |
| Correlated incidents | 1 |
| Ports in detected incident | 15 |
| Correlation window | 10.535 seconds |

Detected activity:

| Field | Result |
|---|---|
| Source IP | 192.168.56.1 |
| Destination IP | 192.168.56.10 |
| Detection | TCP port-sweep correlation |
| Observed ports | 30000–30014 |
| Threshold | 10 unique ports |
| Configured window | 30 seconds |

The dataset also includes earlier five-port negative-control activity. The Python correlation engine correctly identified the 15-port burst as a separate qualifying incident.

Evidence file:

`evidence/test-data/nids-live-validation.jsonl`

The severity label is an application-defined laboratory triage priority, not a verdict that the activity was malicious.

---

## 9. Security and Safety Boundaries

The laboratory uses controlled traffic between the Windows host and the Ubuntu Host-only interface.

The following boundaries apply:

- Generate test traffic only from Windows to Ubuntu Host-only IP `192.168.56.10`.
- Do not scan the Ubuntu NAT-side address.
- Do not scan the physical home or office LAN.
- Do not scan public IP addresses or unrelated systems.
- Do not use Bridged networking for this laboratory.
- Keep IP forwarding disabled.
- Keep Suricata in passive IDS mode.
- Do not enable IPS mode or automatic packet dropping.
- Do not modify host or guest firewall rules as part of the baseline project.
- Do not include credentials, secrets or private traffic captures in public evidence.

The laboratory demonstrates controlled network detection and event analysis. It does not claim production-grade network visibility.

---

## 10. Current Limitations and Future Improvements

The current implementation is intentionally scoped to a small laboratory.

Not included:

- Continuous real-time EVE monitoring.
- Multi-sensor or distributed correlation.
- Enterprise SIEM integration.
- Wazuh, Elastic or Kibana integration.
- Machine-learning-based anomaly detection.
- Web dashboard.
- Automated blocking or incident response.
- Full network packet payload analysis.

Potential future improvements include:

- Continuous EVE JSON monitoring.
- Additional protocol-specific detection scenarios.
- Configurable detection rules.
- Improved analyst investigation workflows.
- Integration with an external SIEM platform.

These are future enhancements, not currently implemented capabilities.

---

## 11. Project Status

The core laboratory implementation has been completed and validated against controlled traffic and actual Suricata flow telemetry.

The project includes network detection, Python-based correlation, SQLite persistence, CLI analysis, HTML/CSV reporting, evidence fixtures and automated tests.

The core implementation is complete. Phase P7 remains open for final local synchronization, a fresh local test run, and the workstation-specific release hygiene checks documented in `docs/phase_plan.md` and `docs/security_review.md`. The latest GitHub Actions run has already passed.

---

## 12. Author

**Sanket Shetty**

BSc Information Technology
Cybersecurity | SOC Analysis | Network Security

GitHub:

https://github.com/shettysanket06/CodeAlpha_NetworkIntrusionDetectionSystem

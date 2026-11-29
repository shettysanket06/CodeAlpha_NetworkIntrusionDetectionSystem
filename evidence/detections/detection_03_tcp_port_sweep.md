
# Detection 03 — TCP Port-Sweep Correlation

## 1. Detection Information

| Field | Value |
|---|---|
| Detection name | LOCAL NIDS TCP Port Sweep Correlation |
| Detection ID | D1 |
| Detection mechanism | Python correlation of Suricata TCP flow records |
| Protocol | TCP |
| Source | `192.168.56.1` |
| Destination | `192.168.56.10` |
| Unique destination-port threshold | 10 |
| Correlation window | 30 seconds |
| Timestamp field | Suricata `flow.start` |
| Severity | High — laboratory triage classification |

Unlike the ICMP and HTTP scenarios, this detection is not implemented as a standalone Suricata signature. Python correlates Suricata flow telemetry to identify distinct destination ports contacted by the same source-target pair.

## 2. Test Environment

- Traffic generator: Windows 11 host
- Sensor and target: Ubuntu 24.04.4 LTS
- Suricata version: 8.0.8
- Capture interface: `enp0s8`
- Source address: `192.168.56.1`
- Destination address: `192.168.56.10`

All traffic was generated within the VirtualBox Host-only laboratory network.

## 3. Detection Logic

The Python correlator:

1. Reads Suricata TCP `flow` records.
2. Validates source and destination IP addresses.
3. Validates destination TCP ports and timezone-aware `flow.start` timestamps.
4. Deduplicates records using flow identifiers.
5. Groups records by source IP and destination IP.
6. Counts unique destination ports within a sliding time window.
7. Creates an incident when at least ten unique destination ports are observed within thirty seconds.

Repeated connections to the same destination port do not increase the unique-port count.

## 4. Negative Control

The negative-control test used five destination ports:

`21, 22, 23, 25, 80`

Recorded activity:

- Time period: approximately 21:49:33–21:49:37 IST, 2026-11-29.
- Unique flow records: 5.
- Unique destination ports: 5.
- Expected incident count: 0.
- Observed incident count: 0.

**Result: PASS**

The five-port activity remained below the configured threshold.

The connection attempt to port 22 succeeded. Other attempts timed out within the test timeout. A timeout is not proof that a port is closed.

## 5. Positive Control

The positive-control test used fifteen destination ports:

`30000–30014`

Recorded flow information:

| Measurement | Result |
|---|---:|
| Unique flow IDs | 15 |
| Unique destination ports | 15 |
| Configured threshold | 10 |
| Configured window | 30 seconds |
| Observed duration | 10.535 seconds |
| Expected incident count | 1 |
| Observed incident count | 1 |

### Correlated incident

| Field | Value |
|---|---|
| Source IP | `192.168.56.1` |
| Destination IP | `192.168.56.10` |
| Unique ports | 15 |
| Observed ports | `30000–30014` |
| Window start | `2026-11-29 21:53:08.524827 +05:30` |
| Window end | `2026-11-29 21:53:19.059920 +05:30` |
| Severity | High — laboratory triage classification |

**Result: PASS**

The Python application produced one port-sweep incident with the expected source, destination, port count and time window.

## 6. Actual Suricata Telemetry Replay

The following evidence file was extracted from the Ubuntu sensor's actual EVE JSON log:

`evidence/test-data/nids-live-validation.jsonl`

The dataset contains:

| Measurement | Result |
|---|---:|
| TCP flow records ingested | 28 |
| Unique flow IDs | 28 |
| Malformed records | 0 |
| Unique destination ports across the complete dataset | 21 |
| Correlated incidents | 1 |

The dataset includes traffic from multiple test periods. Its 21 unique destination ports must not be interpreted as one single port-sweep event.

### Analyzer validation

The Python CLI was run against this dataset using a fresh SQLite database.

Recorded output:

- Parsed events: 28
- New events stored: 28
- Duplicate events: 0
- Incidents detected: 1
- New incidents stored: 1
- Processing issues: 0

The detected incident contained the fifteen expected destination ports, `30000–30014`.

**Actual Suricata telemetry replay: PASS**

## 7. Negative and Positive Control Summary

| Test | Unique destination ports | Incident count | Result |
|---|---:|---:|---|
| Negative control | 5 | 0 | PASS |
| Positive control | 15 | 1 | PASS |
| Actual EVE telemetry replay | 15 in qualifying window | 1 | PASS |

## 8. Limitations and Interpretation

- A port-sweep correlation is a reconnaissance indicator, not proof of malicious intent.
- A detected scan does not establish that the destination host was compromised.
- TCP connection timeouts do not prove that a port is closed.
- The configured `high` severity is a laboratory triage priority.
- The application processes supplied EVE JSONL files; it does not provide continuous live log monitoring.
- The detection is scoped to the controlled Host-only laboratory environment.

## 9. Conclusion

The TCP port-sweep correlation scenario passed its positive and negative controls.

The implementation successfully distinguished the five-port negative control from the fifteen-port positive control and reproduced the expected incident from actual Suricata EVE flow telemetry.

This validates the Python correlation logic against the defined laboratory test cases.

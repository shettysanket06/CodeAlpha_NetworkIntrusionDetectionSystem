
# Testing Methodology — NIDS v2.0

## 1. Test Scope and Safety Boundary

Testing is conducted in a controlled VirtualBox Host-only laboratory.

| Role | System | Address |
|---|---|---|
| Traffic generator | Windows 11 host | `192.168.56.1` |
| Sensor and target | Ubuntu 24.04.4 LTS | `192.168.56.10` |

The permitted test path is Windows host to Ubuntu Host-only IP.

The Ubuntu NAT interface (`10.0.2.15`) is retained for package downloads and SSH administration. It is not a test target.

Testing restrictions:

- Do not use Bridged networking.
- Do not scan public IP addresses or physical LAN devices.
- Do not scan the Ubuntu NAT-side address.
- Do not enable IP forwarding.
- Do not enable Suricata IPS mode or automatic packet dropping.
- Keep test traffic bounded and controlled.
- Preserve only relevant telemetry and evidence.

## 2. Baseline Detection Scenarios

| ID | Scenario | Positive test | Negative/control test | Expected evidence |
|---|---|---|---|---|
| T01 | TCP port sweep | Probe 15 distinct TCP destination ports from Windows to Ubuntu within 30 seconds | Probe five distinct ports below the configured threshold | Suricata flow records and one Python-correlated incident for the positive test |
| T02 | ICMP echo burst | Send five echo requests within ten seconds | Send four echo requests within the same interval | Custom Suricata alert for the positive test; no threshold alert for the negative test |
| T03 | HTTP marker | Request `/nids-test-suspicious` from the temporary Ubuntu HTTP server | Request ordinary paths such as `/` and `/about` | HTTP EVE event and matching local-rule alert only for the marker |
| T04 | EVE parser robustness | Process valid EVE JSONL input | Include malformed JSON, blank lines, non-object JSON and incomplete final records | Correct ingestion statistics without an application crash |
| T05 | Correlation validation | Use distinct ports from one source-target pair inside the configured window | Use duplicate flow IDs, repeated ports, insufficient ports, different sources or different destinations | Correct incident count, unique-port count and source/destination grouping |
| T06 | Persistence and reporting | Persist known events and generate reports | Reprocess the same data, use an empty database and test untrusted report values | SQLite deduplication, safe HTML output and CSV formula neutralization |

## 3. Detailed Detection Test Results

### T01 — TCP Port-Sweep Correlation

Configuration:

| Parameter | Value |
|---|---:|
| Source | `192.168.56.1` |
| Destination | `192.168.56.10` |
| Unique-port threshold | 10 |
| Correlation window | 30 seconds |

Negative control:

- Destination ports: `21, 22, 23, 25, 80`
- Five unique flow records were observed.
- No port-sweep incident was generated.

The connection attempt to port 22 succeeded. Other connection attempts timed out within the test timeout; a timeout alone does not establish that a port is closed.

Positive control:

- Destination ports: `30000–30014`
- Fifteen unique TCP flows.
- Observed activity duration: approximately 10.535 seconds.
- One port-sweep incident was generated.

The correlator uses Suricata `flow.start` timestamps rather than the later EVE record timestamps.

### T02 — ICMP Echo-Request Burst

Custom Suricata signature configuration:

- Five ICMP echo requests.
- Ten-second threshold window.
- Target: `192.168.56.10`.
- Local signature identifier: `1000001`.

Observed results:

- Five echo requests within ten seconds generated an alert.
- Four echo requests did not generate the threshold alert.

The alert identifies an ICMP burst indicator. It does not prove denial of service.

### T03 — Suspicious HTTP URI

Custom Suricata signature configuration:

- Destination: `192.168.56.10`
- HTTP port: `8080`
- Test URI: `/nids-test-suspicious`
- Local signature identifier: `1000002`

Observed results:

- A request for `/nids-test-suspicious` generated the expected alert.
- Ordinary requests such as `/` and `/about` did not trigger the custom signature.

The HTTP server was bound only to the Ubuntu Host-only address.

The marker is a harmless laboratory test string, not an exploit payload.

## 4. Python Application and Automated Testing

The Python application was tested with the following categories:

| Test area | Validation |
|---|---|
| EVE reader | Valid JSONL, blank lines, malformed records, incomplete final line, UTF-8 BOM |
| Correlator | Positive and negative port-sweep controls, duplicate IDs, sliding-window boundaries |
| Input validation | IP addresses, TCP destination ports, timezone-aware timestamps, threshold and window types |
| Source/target isolation | Different sources and destinations are not combined |
| SQLite | Persistence, duplicate handling, foreign keys and repeated analysis runs |
| CLI | JSON output, human-readable output, validation failures and export options |
| CSV reporting | Incident data, flow identifiers and spreadsheet formula-injection protection |
| HTML reporting | Incident history, empty history and escaping of untrusted values |

Latest GitHub Actions automated test result:

**57 tests passed** on the GitHub-hosted Python 3.11 runner. The same workflow also compiles the application and tests with `compileall`.

Command:

```powershell
python -m pytest -v
```

Python compilation check:

```powershell
python -m compileall -q python_nids tests
```

Whitespace validation:

```powershell
git diff --check
```

## 5. Actual Suricata Telemetry Validation

The correlation engine was also tested against actual flow records extracted from the Ubuntu Suricata EVE log.

Evidence file:

`evidence/test-data/nids-live-validation.jsonl`

Observed dataset:

| Measurement | Result |
|---|---:|
| TCP flow records | 28 |
| Unique flow IDs | 28 |
| Malformed JSON records | 0 |
| Unique destination ports across the complete file | 21 |
| Correlated incidents | 1 |
| Ports in the detected incident | 15 |

Detected activity:

| Field | Result |
|---|---|
| Source IP | `192.168.56.1` |
| Destination IP | `192.168.56.10` |
| Observed ports | `30000–30014` |
| Threshold | 10 unique ports |
| Configured window | 30 seconds |
| Observed duration | 10.535 seconds |

The complete dataset spans multiple test periods. Its 21 unique ports must not be interpreted as one single port-sweep event.

The analyzer correctly identified the 15-port burst as one incident and did not combine the earlier five-port negative control with it.

The same evidence file was replayed through the updated Python application after the final validation changes. The application ingested all 28 records and generated the expected single incident.

## 6. Execution and Evidence Rules

1. Record the date, local time, source IP, target IP, command, expected event and observed event.
2. Execute one detection scenario at a time.
3. Allow Suricata flow records to flush before evaluating correlation results.
4. Keep traffic rates conservative.
5. Preserve relevant EVE excerpts and screenshots.
6. Avoid committing unnecessary raw logs, credentials or private network information.
7. Mark a test as passed only when the expected positive and negative behaviour is observed.
8. Do not infer compromise, brute-force authentication or denial of service from these laboratory indicators.

## 7. Known Test Limitations

- The Python application performs file-based EVE analysis; it does not continuously tail the log.
- The port-sweep detector identifies a reconnaissance indicator, not a confirmed attack.
- The ICMP rule identifies a request burst, not a denial-of-service event.
- The HTTP signature validates a controlled URI match, not real exploit detection.
- Connection timeouts do not independently prove that destination ports are closed.
- Testing is limited to the single Host-only laboratory segment.

## 8. Acceptance Status

The baseline scenarios, actual Suricata flow replay, Python test suite, database operations and report-generation tests have been executed successfully.

The latest GitHub Actions run passed all 57 tests and the compile check. Run the same commands locally after synchronizing the review branch.

Evidence and test fixtures are maintained under:

`evidence/test-data/`

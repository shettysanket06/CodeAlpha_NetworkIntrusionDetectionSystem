
# Project Plan and Completion Status — NIDS v2.0

## 1. Architecture Decision

The original project design required Kali and Windows guest VMs, two Internal Networks, a routed Ubuntu sensor and static routes.

The available guest inventory did not provide usable Kali and Windows guest installations. The existing Ubuntu.20 VM was operational, had 4 GB RAM and 2 vCPU, and already supported SSH administration.

The project was therefore redesigned around:

- One Ubuntu sensor/target VM.
- Existing NAT connectivity for administration and updates.
- One VirtualBox Host-only interface for controlled test traffic.
- Windows host as the traffic generator.
- Suricata, Python, SQLite and HTML/CSV reporting.

The scope change is documented separately in `scope_v2.md`.

## 2. Implementation Status

| Phase | Workstream | Status | Verified outcome |
|---|---|---|---|
| P0 | Scope reset and repository alignment | Complete | Single-sensor architecture adopted |
| P1 | Host-only network | Complete | Host/guest connectivity, SSH continuity and disabled IP forwarding verified |
| P2 | Suricata installation and EVE | Complete | Suricata 8.0.8 installed; passive capture on `enp0s8`; EVE output configured |
| P3 | Detection scenarios | Complete | TCP port-sweep, ICMP burst and suspicious HTTP URI controls tested |
| P4 | Python event engine | Complete | EVE reader, validation, correlation, deduplication and SQLite persistence implemented |
| P5 | CLI and reports | Complete | Human-readable/JSON CLI, HTML and CSV exports implemented |
| P6 | QA and validation | Complete | Positive/negative controls, actual Suricata telemetry replay and 57 automated tests |
| P7 | Documentation and publication | In progress | Core documentation updated; final repository audit and documentation publication remain |

## 3. Phase Completion Details

### P0 — Scope Reset and Repository Alignment

**Status: Complete**

- Replaced the original multi-VM routed design.
- Adopted the single-sensor Host-only laboratory.
- Documented the revised scope and architecture.
- Retained the original scope-change history.

### P1 — Host-only Laboratory

**Status: Complete**

- Preserved Ubuntu Adapter 1 NAT.
- Configured Adapter 2 as Host-only.
- Confirmed Ubuntu Host-only interface `enp0s8`.
- Confirmed Ubuntu Host-only address `192.168.56.10/24`.
- Confirmed Windows Host-only address `192.168.56.1/24`.
- Verified host-to-guest and guest-to-host connectivity.
- Verified the existing SSH forwarding path.
- Confirmed `net.ipv4.ip_forward=0`.

### P2 — Suricata and EVE

**Status: Complete**

- Installed Suricata 8.0.8.
- Configured passive capture on `enp0s8`.
- Configured EVE JSON output for `alert`, `flow`, `http` and `stats`.
- Added the local signature file.
- Validated the Suricata configuration.
- Confirmed that packet capture activity was observed on the Host-only interface.

### P3 — Detection Scenarios

**Status: Complete**

Implemented and tested:

1. **D1 — ICMP echo-request burst**, using a custom Suricata threshold rule (SID `1000001`).
2. **D2 — Suspicious HTTP URI**, using a custom Suricata HTTP rule (SID `1000002`).
3. **D3 — TCP port-sweep correlation**, using Python analysis of Suricata TCP flow telemetry.

Positive and negative controls were recorded for all three scenarios.

### P4 — Python Event Engine

**Status: Complete**

Implemented:

- EVE JSONL reader.
- Malformed and incomplete record accounting.
- TCP flow validation.
- Time-window port-sweep correlation.
- Flow-ID deduplication.
- SQLite event and incident persistence.
- Analysis-run history.

### P5 — CLI and Reporting

**Status: Complete**

Implemented:

- Human-readable CLI output.
- JSON output.
- SQLite persistence through the CLI.
- CSV incident export.
- HTML incident-history report.
- HTML escaping and CSV formula-injection protection.

### P6 — QA and Validation

**Status: Complete**

Latest GitHub Actions automated test result:

**57 tests passed**; the Python compile step also succeeded in the successful workflow run.

Additional validation:

- Positive and negative port-sweep fixtures.
- Exact threshold and time-window boundary tests.
- Separate scan correlation.
- Invalid destination-port validation.
- Invalid threshold/window type validation.
- HTML escaping regression tests.
- CSV formula-injection regression test.
- Actual Suricata EVE telemetry replay.

Actual telemetry replay results:

| Measurement | Result |
|---|---:|
| Flow records ingested | 28 |
| Unique flow IDs | 28 |
| Malformed records | 0 |
| Correlated incidents | 1 |
| Unique ports in incident | 15 |
| Observed incident duration | 10.535 seconds |

Evidence:

`evidence/test-data/nids-live-validation.jsonl`

### P7 — Documentation and Publication

**Status: In progress**

Completed repository work on the review branch:

- Updated the project README, architecture, environment baseline, phase plan, references, security review and testing methodology.
- Updated Suricata, Python pipeline and traffic-generation documentation.
- Added the TCP port-sweep evidence record and documented the daily log as a retrospective reconstruction.
- Standardized the detection identifiers across the README, architecture, local-rule comments and detection evidence.
- Reviewed the tracked repository tree and confirmed that generated databases, raw Suricata logs and generated HTML/CSV reports are not included as tracked artifacts.
- Added a GitHub Actions workflow to run the automated test suite on pushes and pull requests.

Remaining work before merging:

- Pull the review branch locally and inspect the resulting diff.
- Run the full test suite, compilation check and `git diff --check` on the synchronized working tree.
- Recheck GitHub Actions after any subsequent workflow or source changes; the latest review-branch run passed.
- Confirm the temporary HTTP test server is stopped and inspect local untracked/generated files before release.
- Complete a local secrets/sensitive-data scan, because a repository-tree review cannot inspect untracked files on the workstation.

## 4. Original Effort Estimate

The original planning estimate was:

| Phase | Planned effort |
|---|---:|
| P0 | 1.5 hours |
| P1 | 2.5 hours |
| P2 | 4 hours |
| P3 | 5 hours |
| P4 | 8 hours |
| P5 | 4 hours |
| P6 | 4 hours |
| P7 | 3 hours |
| **Core estimate** | **32 hours** |
| Contingency | 4 hours |
| **Total planned estimate** | **36 hours** |

These figures are estimates only. Actual focused hours were not comprehensively recorded and must not be inferred from the estimate.

## 5. Scope and Safety Boundaries

- One Ubuntu guest acts as sensor and monitored endpoint.
- Windows host is the only traffic generator.
- The test target is `192.168.56.10`.
- NAT is retained for administration and package downloads.
- No bridged networking.
- No additional attacker/target VMs or router.
- No IP forwarding.
- Passive IDS only.
- No automatic blocking or firewall modifications.
- No claims of enterprise-wide or continuous monitoring.

## 6. Definition of Done

The core implementation is complete when:

- Host-only connectivity and isolation are verified.
- Suricata captures the intended interface.
- EVE JSON records are generated.
- All three detection scenarios pass positive/negative controls.
- The Python application processes EVE JSONL correctly.
- SQLite persistence and deduplication work.
- CLI and HTML/CSV reporting work.
- Automated tests pass.
- Actual Suricata telemetry is successfully analyzed.
- Documentation and evidence accurately describe the implemented system.

The core implementation acceptance criteria have been met. Phase P7 remains open until the updated branch is synchronized and locally revalidated, the CI result is reviewed, and the remaining workstation-specific release checks are complete.

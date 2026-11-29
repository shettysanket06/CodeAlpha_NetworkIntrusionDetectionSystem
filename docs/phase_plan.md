# Project plan — NIDS v2.0

## Why the scope changed

The original plan required Kali and Windows guest VMs, two Internal Networks, a routed Ubuntu sensor, and static routes. The actual host inventory did not show usable Kali/Windows guest installations; several Windows VDI files reported zero bytes. Repairing or rebuilding those guests would add unnecessary installation and networking work. The current Ubuntu.20 VM is already usable (Ubuntu 24.04.4 LTS, 4 GB RAM, 2 vCPU), SSH works, and the Windows host can generate controlled traffic.

The v2 design therefore uses one Ubuntu guest with the existing NAT adapter plus one new Host-only adapter. Windows host is the traffic generator. This keeps the core technical work—Suricata signatures/EVE, flow correlation, Python incident pipeline, SQLite, tests and reports—without the router/multi-VM overhead.

## P0 — Scope reset and repository alignment (1.5 h)
- Replace v1 three-VM description with v2 single-sensor Host-only design.
- Document verified environment and unverified items.
- Update README, architecture, tests, security notes, and task estimates.
- Commit the scope change as a separate change; preserve initial P0 history.

## P1 — Single-VM Host-only lab (2.5 h)
- Inspect existing Host-only networks and Windows virtual adapters.
- Create one Host-only network only if none exists.
- Preserve Ubuntu Adapter 1 NAT and current SSH port forwarding.
- Attach Adapter 2 as Host-only, boot Ubuntu, identify actual interface/IP.
- Verify Windows host can reach the Ubuntu Host-only IP; verify SSH over existing NAT forwarding still works.
- Confirm `net.ipv4.ip_forward=0`; do not add routes or firewall forwarding.
- Capture VirtualBox adapter view, host/guest IPs, and successful reachability evidence.

## P2 — Suricata installation and EVE output (4 h)
- Check package candidates and install the latest stable supported Suricata package using the official OISF Ubuntu instructions.
- Record exact package/build version and service state.
- Configure `HOME_NET` to the observed Host-only subnet.
- Configure passive capture on the Host-only guest interface only.
- Enable EVE `alert`, `flow`, `http`, and `stats` outputs as available.
- Validate EVE output using benign traffic before writing custom rules.

## P3 — Three detections and reproducible traffic (5 h)
- D1: collect Suricata flow events for a bounded Windows-to-Ubuntu TCP port sweep; implement unique-destination-port correlation threshold in Python rather than relying on a simplistic single signature.
- D2: add a Suricata ICMP echo threshold rule and test high-rate vs low-rate ping.
- D3: bind a temporary HTTP server to the Ubuntu Host-only IP and match a harmless URI marker with a Suricata HTTP rule.
- Document exact test source/target, command, expected EVE fields, threshold, and limitations.
- Do not add SSH burst to the baseline.

## P4 — Python event engine (8 h)
- Implement EVE JSONL reader and malformed/partial-line handling.
- Normalise fields and timestamps; preserve raw event references.
- Deduplicate duplicate alert records.
- Implement a time-window correlator for unique destination ports per source/target pair.
- Map the three lab detections to severity and plain-language rationale.
- Persist raw event metadata and incidents in SQLite.
- Add automated tests for parsing, malformed input, deduplication, thresholds, positive/negative correlation, and database persistence.

## P5 — CLI and analyst reports (4 h)
- Build a simple CLI for recent events/incidents and summary counts.
- Generate HTML incident report and CSV export.
- Escape event-derived text in HTML; do not include credentials or packet payloads.
- Include detection name, source, destination, time, severity, evidence fields, and analyst note.

## P6 — QA and tuning (4 h)
- Run all positive and negative tests from a clean log/database state.
- Tune thresholds to avoid triggering on one or two ordinary connections/pings.
- Inspect false positives and event loss; record limitations.
- Verify no traffic tests escaped the Host-only segment.

## P7 — Documentation, evidence, publication (3 h)
- Complete setup, usage, architecture, testing, and security documentation.
- Capture topology, service, EVE, each detection, unit tests, CLI, and reports.
- Check repository for secrets, local databases, large logs, and personal network details.
- Push the revised scope and implementation to GitHub; verify public README and clean commit history.

## Estimate

| Work | Focused estimate |
|---|---:|
| Core project | 32 h |
| Contingency reserve | 4 h |
| **Total** | **36 h** |

At 5 focused hours/day this is approximately 7–8 working days. The estimate is not an OJT time record. Enter actual time in `DAILY_LOG.md` only after the work is completed.

## Stop/go gates

- **Before P1 changes:** inspect `VBoxManage list hostonlynets` and `VBoxManage list hostonlyifs`; do not alter any adapter until the current state is known.
- **P1 exit gate:** Host-only host↔guest connectivity works, SSH via the existing NAT forward still works, no bridging is used, and IPv4 forwarding remains disabled.
- **P2 exit gate:** Suricata sees Host-only traffic and EVE JSON is being written.
- **P3 exit gate:** all three scenarios produce expected signals before building the full Python pipeline.
- **P4–P6 exit gate:** unit tests and positive/negative tests pass; no unsupported claims are made.

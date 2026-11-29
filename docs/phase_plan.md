# Project plan — v1.0

## Phase 0 — Scope and repository foundation (2 h)
- Confirm objective, four baseline detections, safety boundary, exclusions.
- Document architecture and addressing plan.
- Create project tree, README, Git ignore rules, requirements placeholder, and accurate daily log.
- Create public GitHub repository and push scaffold.

## Phase 1 — Virtual network lab (8 h)
- Inspect VirtualBox version, guest OS versions, VM resource allocation, NIC count, and adapter modes.
- Configure `NIDS-ATTACK` and `NIDS-TARGET` as separate Internal Networks.
- Assign static IP addresses and required routes.
- Enable IPv4 forwarding on Ubuntu.
- Validate Kali-to-Windows reachability through Ubuntu and confirm the intended isolation boundary.
- Capture topology, interface, route, and connectivity evidence.

## Phase 2 — Suricata setup (4 h)
- Install supported stable Suricata package on Ubuntu and record version.
- Identify correct interface names and configure passive monitoring on both.
- Configure EVE JSON outputs needed for the planned detections.
- Validate service health and event creation with benign traffic.

## Phase 3 — Detection rules and correlation (6 h)
- Add and validate local ICMP, SSH connection-burst, and safe HTTP test-marker rules.
- Define flow-event fields and Python correlation for TCP port scans.
- Document thresholds, expected events, and limitations.

## Phase 4 — Controlled traffic testing (5 h)
- Write repeatable benign and positive traffic scenarios.
- Run controlled scans and rate tests only between lab VMs.
- Preserve relevant EVE JSON and optional PCAP evidence.

## Phase 5 — Python engine (9 h)
- Implement EVE reader/parser and schema validation.
- Add deduplication, sliding-window port correlation, severity mapping, and SQLite persistence.
- Add CLI monitoring and automated unit tests using fixtures.

## Phase 6 — Reporting and dry-run response (4 h)
- Generate HTML and CSV summaries.
- Produce response recommendations and a dry-run blocklist file only.

## Phase 7 — QA and tuning (5 h)
- Run positive and negative tests, tune thresholds, document false positives and limitations.
- Re-run tests from clean state and verify data handling.

## Phase 8 — Documentation and publication (5 h)
- Complete setup, usage, testing, and security-review documentation.
- Capture final evidence, inspect secrets and generated files, clean repository, and publish.

## Estimate

48 focused hours of planned work + 6 hours contingency = 54 hours total. At 5 focused hours/day, plan for about 11 working days. Track actual time honestly; estimates are not timesheets.

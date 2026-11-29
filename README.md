# CodeAlpha — Network Intrusion Detection System (NIDS)

> **Scope:** v2.0 — single-sensor, host-only lab  
> **Environment:** Windows 11 host + existing Ubuntu 24.04.4 LTS VirtualBox VM  
> **Status:** Revised design prepared. Only environment inspection and SSH administration have been completed; the host-only lab adapter, Suricata, detections, and Python engine are not yet implemented.

## Project summary

Build a small, reproducible **passive network IDS lab** using the existing Ubuntu VM as both the Suricata sensor and the monitored test endpoint. Use the Windows host to generate controlled traffic over a VirtualBox **Host-only** network. Keep the existing Ubuntu NAT adapter for package downloads and SSH administration.

Suricata inspects traffic arriving on the Host-only interface and writes EVE JSON. A Python pipeline consumes EVE records, identifies a controlled port-scan pattern from flow telemetry, normalises and deduplicates events, stores incidents in SQLite, and generates concise HTML/CSV analyst reports.

This is deliberately a lab-scale NIDS. It is **not** an enterprise network sensor and does not observe unrelated traffic on the Windows host, home LAN, or internet.

## Confirmed environment baseline

| Component | Confirmed state |
|---|---|
| Host OS | Windows 11 (existing environment) |
| VirtualBox | 7.2.4r170995 |
| Existing usable guest | `Ubuntu.20` |
| Guest OS | Ubuntu 24.04.4 LTS, x86-64 |
| Guest allocation | 4 GB RAM, 2 vCPU |
| Existing guest NIC | Adapter 1 NAT; Linux interface currently `enp0s3` |
| SSH | Working from Windows through host port 2222 to guest TCP/22 |
| Host free disk | Approximately 148.76 GB at inspection |
| Extra Kali/Windows guests | Not required for v2.0; old files are left untouched |

The design intentionally avoids creating or repairing additional VMs. The Windows host has 16 GB RAM and an AMD Ryzen 5 5600H; using it as the traffic generator avoids reserving more guest memory. Re-check available host resources before any future VM expansion.

## Revised topology

```text
                         Windows 11 HOST
                traffic generator + analyst console
                     Host-only IP (e.g. 192.168.56.1)
                               |
                    VirtualBox Host-only network
                      (no physical LAN/internet)
                               |
                   Ubuntu.20 — 24.04.4 LTS
             Adapter 1: NAT (existing; admin/updates)
             Adapter 2: Host-only (new; sensor/test traffic)
                               |
                Suricata passive capture on Adapter 2
                 EVE JSON: alert + flow + http + stats
                               |
                  Python event processing pipeline
                     |          |           |
                   SQLite    CLI alerts   HTML/CSV
```

The exact Host-only adapter name and IP addresses will be discovered during Phase 1; do not hardcode `enp0s8` or a guessed subnet before inspecting the guest. Keep the existing NAT adapter and its working SSH port-forward rule unchanged. Do not configure bridging, a router, IP forwarding, or another VM.

VirtualBox documents Host-only networking as host-to-guest communication on a software network that is not connected to external networks. The guest's separate NAT adapter remains available for management and package installation. Tests must target only the Ubuntu Host-only IP.

## Baseline detections

1. **TCP port-sweep / scan indicator:** the Windows host probes a bounded set of TCP ports on the Ubuntu Host-only IP. Python correlates Suricata `flow` records by source, destination, and time window, counting distinct destination ports. It is a reconnaissance indicator, not proof of malicious intent.
2. **ICMP echo burst:** a controlled burst of ping requests from Windows to the Ubuntu Host-only IP triggers a thresholded Suricata rule. A low-rate ping is the negative control.
3. **HTTP test marker:** a temporary Python HTTP server binds only to the Ubuntu Host-only IP. A harmless test URI (for example `/nids-lab-indicator`) triggers a custom Suricata HTTP rule. Ordinary requests are the negative control.

**Optional extension, not a requirement:** a TCP/22 connection-burst indicator. Even when enabled, it means repeated TCP connection attempts only; it does not prove failed SSH logins or brute-force authentication.

## Python pipeline

- Read Suricata EVE JSON Lines robustly, including malformed/partial-line handling.
- Validate and normalise timestamps, IPs, ports, protocols, event types, and flow identifiers.
- Deduplicate alert events and correlate unique destination ports per source/target in a configurable window.
- Assign transparent severity and rationale to the three lab detections.
- Store raw event references and correlated incidents in SQLite.
- Provide a simple CLI summary and HTML/CSV incident exports.
- Escape untrusted values in HTML output. No credentials or raw payload dumping.

## Explicitly removed from v1.0

- Kali Linux attacker VM and Windows target VM.
- Two Internal Networks, router topology, static routes, and IP forwarding.
- Multi-interface / multi-subnet routing tests.
- SSH burst as a mandatory detection.
- Dry-run firewall blocklists or any automatic response simulation.
- IPS mode, packet dropping, or firewall modifications.
- Wazuh, Elastic, Kibana, machine learning, and a web dashboard.
- Malware, exploit payloads, public IP scans, home-LAN scans, or third-party PCAP dependencies.

## Repository layout

```text
suricata/       EVE settings, local signatures, sensor notes
python_nids/    EVE reader, parser, correlator, SQLite, reports
traffic/        Windows-host test procedures and safe test scripts
 tests/         Unit tests and representative EVE JSON fixtures
reports/        Generated HTML and CSV reports
 evidence/      Topology, Suricata, detection, and report evidence
docs/           Environment baseline, architecture, phases, QA, daily log
```

## Revised estimate

| Phase | Work | Estimate |
|---|---|---:|
| P0 | Replace the original overbuilt scope and update repository docs | 1.5 h |
| P1 | Add one Host-only adapter and validate host-to-Ubuntu connectivity/isolation | 2.5 h |
| P2 | Install Suricata, select the correct interface, configure EVE JSON | 4 h |
| P3 | Implement three detection scenarios and controlled traffic procedures | 5 h |
| P4 | Build Python EVE ingestion, port-scan correlation, deduplication, and SQLite | 8 h |
| P5 | CLI incident view and HTML/CSV reporting | 4 h |
| P6 | Positive/negative tests, tuning, false-positive review | 4 h |
| P7 | Final documentation, evidence, and GitHub cleanup | 3 h |
|  | **Core estimate** | **32 h** |
|  | Contingency | **4 h** |
|  | **Total planning estimate** | **36 h** |

At five focused hours per day, plan for roughly **7–8 working days**. This is an estimate, not a timesheet. Track actual work only after it is completed.

## Definition of done

- [ ] Host-only adapter is configured and identified; NAT/SSH administration still works.
- [ ] Ubuntu Host-only address is reachable from Windows; tests do not use bridged networking or the home LAN.
- [ ] Ubuntu is not routing Host-only traffic to NAT (`net.ipv4.ip_forward=0`).
- [ ] Suricata passively monitors only the Host-only interface and writes EVE JSON.
- [ ] Three baseline detections pass positive and negative tests.
- [ ] Python correlation identifies a port-sweep from distinct destination ports, not raw event count alone.
- [ ] SQLite, CLI, HTML, CSV, and automated unit tests work from documented steps.
- [ ] README, architecture, setup, testing, security review, evidence, and GitHub repo are accurate.

## Safety boundaries

Only send generated traffic from the Windows host to the Ubuntu Host-only IP. Never scan the NAT-side address, public IPs, the physical LAN, or unrelated devices. Keep the sensor passive. Do not bridge the guest to Wi-Fi/Ethernet. The Host-only segment isolates the test path; the Ubuntu NAT adapter is retained only for guest-initiated updates and SSH administration.

## License

Choose a license before public release. Attribute third-party rules, tools, and content. Do not include third-party PCAPs without checking their license and provenance.

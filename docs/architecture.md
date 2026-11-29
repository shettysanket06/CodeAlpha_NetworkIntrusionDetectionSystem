# Architecture — NIDS v2.0 (single-sensor Host-only lab)

## 1. Purpose and deployment boundary

Build a reproducible, passive network intrusion detection demonstration using the existing Ubuntu 24.04.4 LTS VirtualBox VM. The Windows 11 host generates controlled traffic to the Ubuntu guest through one VirtualBox Host-only network. Suricata monitors that Host-only interface. Python processes EVE JSON and creates analyst-readable incidents.

This is a small, single-segment lab. It demonstrates packet inspection and event processing, but it does not observe the Windows host's unrelated traffic, the home LAN, or internet traffic. Ubuntu is both the sensor and the test endpoint; it is not a router.

## 2. Confirmed environment

| Item | Observed |
|---|---|
| Host | Windows 11 |
| VirtualBox | 7.2.4r170995 |
| Guest | `Ubuntu.20`, Ubuntu 24.04.4 LTS x86-64 |
| Guest resources | 4 GB RAM, 2 vCPU |
| Existing Adapter 1 | NAT |
| Existing Linux interface | `enp0s3`, currently `10.0.2.15/24` |
| Current SSH path | Windows host TCP/2222 forwarded to Ubuntu TCP/22 |
| Host free disk | ~148.76 GB at inspection |

The second guest interface and host-only network are **not yet configured**. Its interface name and IP must be discovered after adding the adapter and booting Ubuntu.

## 3. Logical topology

```text
Windows 11 host
  - generates TCP connection probes, ICMP pings, HTTP requests
  - runs SSH/PowerShell and reviews reports
  - Host-only adapter IP: discover during P1
        |
        | VirtualBox Host-only network
        | host-to-guest only; no physical LAN connection
        |
Ubuntu.20 guest
  Adapter 1: NAT (existing)
    - guest package downloads / administration
    - existing SSH port-forward is preserved
  Adapter 2: Host-only (new)
    - Suricata passive capture interface
    - Ubuntu Host-only IP: discover during P1
    - temporary HTTP test server binds only to this IP
        |
        +--> Suricata --> /var/log/suricata/eve.json
                              |
                              v
                    Python reader and parser
                              |
                 deduplication + correlation
                              |
                       SQLite database
                         /          \
                    CLI view     HTML/CSV reports
```

VirtualBox Host-only networking connects the host and guest on a software network that is not connected to external networks. NAT remains a separate VM adapter for guest-initiated connectivity. Sources: Oracle VirtualBox 7.2 networking guide and command reference.

## 4. Adapter and address design

| Device | Adapter | Mode | Address |
|---|---|---|---|
| Windows host | VirtualBox Host-only virtual adapter | Host-only | Discover from `Get-NetIPConfiguration` |
| Ubuntu.20 | Adapter 1 | NAT (existing) | Keep DHCP/current configuration |
| Ubuntu.20 | Adapter 2 | Host-only | Discover from `ip -br -4 addr` |

Do not assume the network is `192.168.56.0/24`, and do not assume the guest interface is `enp0s8`. Read the actual configuration first. If VirtualBox has no Host-only network, create one through VirtualBox 7.2 Network Manager, then select it for Adapter 2. Leave the DHCP server enabled initially unless inspection shows a conflict.

No Kali VM, Windows guest, router, static route, bridge, or IP forwarding is required. Keep `net.ipv4.ip_forward=0`; do not add forwarding/NAT rules. Suricata listens only on the Host-only-facing guest interface, not on the NAT adapter.

## 5. Component responsibilities

### VirtualBox
- Preserve current NAT Adapter 1 and working SSH port forwarding.
- Add one Host-only Adapter 2 to `Ubuntu.20`.
- Do not use Bridged mode.

### Ubuntu
- Keep NetworkManager in control of the interfaces.
- Obtain Host-only addressing through VirtualBox DHCP initially; inspect before setting static values.
- Provide a temporary HTTP server bound only to the Host-only IP for the HTTP signature test.
- Keep IP forwarding disabled.

### Suricata
- Passive IDS mode on the Host-only interface only.
- EVE JSON event types: `alert`, `flow`, `http`, and `stats` as supported by the installed build/configuration.
- Local alert-only signatures for ICMP burst and the harmless HTTP marker.
- No `drop`, `reject`, inline IPS, or firewall changes.

### Python pipeline
- Parse EVE JSONL and preserve source event IDs/timestamps.
- Deduplicate alert events.
- Correlate port-sweep behaviour from distinct destination ports in flow telemetry over a configurable window.
- Assign severity with an explanation; do not label an ordinary port sweep as confirmed compromise.
- Persist events/incidents to SQLite.
- Provide CLI summaries and escaped HTML/CSV exports.

## 6. Detection design

| ID | Scenario | Primary evidence | Claim boundary |
|---|---|---|---|
| D1 | TCP port sweep | Suricata flow records; Python counts unique destination ports per host pair/time window | Reconnaissance indicator only |
| D2 | ICMP echo burst | Alert from a custom thresholded ICMP rule | ICMP probing/burst indicator, not denial of service |
| D3 | HTTP marker request | Custom HTTP application-layer rule matching a harmless, controlled URI | Lab test signature, not a real exploit |

Optional only after D1–D3 pass: a TCP/22 connection-burst rule. It must not be described as failed SSH logins without corroborating authentication logs. This feature is excluded from the baseline scope.

## 7. Event flow

1. Windows sends a bounded test to the Ubuntu Host-only IP.
2. The Ubuntu Host-only interface receives the traffic.
3. Suricata inspects traffic passively and writes EVE JSON.
4. Python reads records, validates types/fields, and normalises timestamps.
5. Alert duplicates are suppressed; `flow` records feed the scan correlator.
6. Correlated incidents receive rule/scenario name, source, destination, unique-port count (for D1), timestamps, severity, and rationale.
7. Events/incidents are persisted in SQLite and exported to HTML/CSV.

## 8. Non-goals and safety

- No additional VMs, router, IP forwarding, or multiple lab subnets.
- No bridged adapter or scans against the physical LAN, public IPs, or unrelated devices.
- No malware, exploit payloads, credential attacks, or real user data.
- No IPS, firewall modification, automated blocking, or response simulation.
- No SIEM stack, machine learning, or web dashboard.
- Do not collect full packet payloads unless a later, explicitly reviewed test requires it; default to metadata and protocol events.

## 9. Acceptance criteria

See `docs/testing_methodology.md`. The architecture is accepted only after the Host-only path, SSH continuity, no-forwarding boundary, Suricata capture, and all three detections are verified with recorded evidence.

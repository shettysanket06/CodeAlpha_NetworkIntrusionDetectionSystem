
# Controlled Traffic Generation

This directory documents controlled network traffic procedures for the NIDS laboratory.

## Traffic Generator and Target

| Role | System | Address |
|---|---|---|
| Traffic generator | Windows 11 host | `192.168.56.1` |
| Sensor and monitored endpoint | Ubuntu 24.04.4 LTS | `192.168.56.10` |

All test traffic must remain within the VirtualBox Host-only network.

## Available Test Scenarios

See `test_scenarios.md` for the procedures covering:

- TCP port-sweep correlation.
- ICMP echo-request burst.
- Suspicious HTTP URI detection.

## Execution Boundaries

- Generate traffic only from Windows to `192.168.56.10`.
- Do not target the Ubuntu NAT address.
- Do not scan public IP addresses or physical LAN devices.
- Do not use bridged networking.
- Keep traffic bounded and controlled.
- Use positive and negative controls.
- Allow Suricata flow events to flush before analyzing results.

No standalone traffic-generation helper script is currently maintained in this directory. The documented procedures use Windows PowerShell and standard operating-system tools.

## Evidence

Recorded detection results are maintained in:

`../evidence/detections/`

Representative EVE JSONL datasets are maintained in:

`../evidence/test-data/`

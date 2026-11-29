# Suricata sensor — v2.0

Suricata will run in passive IDS mode on the Ubuntu Host-only interface only. The actual Linux interface name must be discovered after Adapter 2 is attached; do not assume `enp0s8`.

## Installation approach

Use the official Suricata stable Ubuntu package instructions. Inspect the candidate/version first and record the exact installed build. Do not run a blanket `apt upgrade` as part of this project.

Official documentation: <https://docs.suricata.io/en/latest/quickstart.html>

## Configuration goals

- `HOME_NET`: actual Host-only subnet, discovered in P1.
- Capture interface: Ubuntu Host-only NIC only.
- EVE file: `/var/log/suricata/eve.json`.
- EVE event types: `alert`, `flow`, `http`, `stats` where supported.
- Local signatures: ICMP echo burst and harmless HTTP URI marker.
- TCP port sweep: correlate distinct destination ports from EVE flow events in Python.
- Alert-only rules. No `drop`, `reject`, IPS, or inline packet handling.
- Do not enable payload dumping for the baseline project.

## Validation

Run the configuration test before restarting the service, verify the service state, then confirm a benign request produces EVE records. Keep exact command output/version in `evidence/suricata/`.

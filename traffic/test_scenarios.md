# Controlled traffic scenarios — v2.0

## Boundary

Source: Windows host. Target: Ubuntu.20 Host-only IP only. Never use the NAT IP, bridged network, home LAN, public IP, or a third-party host.

## T01 — TCP port sweep

Probe a bounded set/range of ports on the Ubuntu Host-only IP from Windows. Prefer a conservative connect scan or the project PowerShell test helper. Wait for Suricata flow events to flush. Python should count distinct destination ports for the same source/target pair within the configured window.

Negative control: one or two ordinary connections should not meet the unique-port threshold.

## T02 — ICMP burst

Send a small controlled burst of echo requests from Windows to the Ubuntu Host-only IP. Compare with one or two ordinary pings. Use a bounded packet count; no flood tools.

## T03 — HTTP marker

Start a temporary HTTP server on Ubuntu bound only to the Host-only IP and a high port such as TCP/8080. Request the documented harmless URI marker from Windows. Request `/` as a negative control. Stop the server when finished.

## Evidence to capture

For each test record timestamp, exact source/target addresses, command, expected EVE event, observed alert/flow, Python incident, and negative-control result.

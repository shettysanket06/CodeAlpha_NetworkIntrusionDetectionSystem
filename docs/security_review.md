# Security review — v2.0

## Design safeguards
- Test traffic is limited to the VirtualBox Host-only network between the Windows host and Ubuntu.20 guest.
- Ubuntu NAT Adapter 1 is retained for guest-initiated administration/updates; the IDS listens only on the Host-only interface.
- No bridged adapter, router, IP forwarding, or firewall forwarding rules.
- Keep `net.ipv4.ip_forward=0` and do not add NAT/forwarding rules.
- Passive IDS only: Suricata rules use `alert`; no IPS, `drop`, or `reject` action.
- No public scans, physical-LAN scans, malware, exploit payloads, credential attacks, or third-party targets.
- HTTP test service binds only to the Ubuntu Host-only address and is stopped after use.
- EVE collection is metadata-oriented; do not enable payload dumping for the baseline project.
- No automated firewall changes or blocklists.

## Review checklist
- [ ] Confirm the Host-only subnet and interface names from actual host/guest output.
- [ ] Confirm the Host-only network is not bridged and the guest NAT adapter configuration is unchanged.
- [ ] Confirm the IDS captures only the Host-only interface.
- [ ] Confirm IPv4 forwarding is disabled.
- [ ] Confirm all local rules are alert-only and use bounded thresholds.
- [ ] Confirm temporary HTTP service binds only to the Host-only IP and is stopped after testing.
- [ ] Confirm HTML report escapes event-derived values.
- [ ] Confirm database, logs, and screenshots contain no passwords, secrets, or unrelated host data.
- [ ] Document false positives and the limited monitoring coverage.

No claim of production security or enterprise-wide detection coverage is made. The project is a controlled learning lab.

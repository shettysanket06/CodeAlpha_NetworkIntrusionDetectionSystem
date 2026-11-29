# Security review (to be completed)

## Current safeguards in scope
- Isolated VirtualBox Internal Networks for all generated traffic.
- Passive IDS only; no inline IPS and no firewall modifications.
- No public-network scanning, malware execution, or exploit payloads.
- Dry-run response output only.

## Review checklist
- [ ] Confirm guest NICs are attached only to intended Internal Networks during tests.
- [ ] Confirm temporary NAT connectivity is disabled before traffic-generation exercises.
- [ ] Confirm Suricata rules use alert actions only.
- [ ] Confirm Python output escapes untrusted event text in HTML reports.
- [ ] Confirm SQLite and generated reports contain no credentials or sensitive host data.
- [ ] Confirm logs and evidence accurately reflect observed results.
- [ ] Document remaining limitations and false positives.

No security claim is made until the corresponding review and tests are completed.

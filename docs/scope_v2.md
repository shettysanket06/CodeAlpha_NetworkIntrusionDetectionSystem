# Scope change record — v1.0 to v2.0

## Decision

Replace the original three-VM routed architecture with a single Ubuntu sensor/target VM connected to the Windows host over VirtualBox Host-only networking.

## Reason

Inspection confirmed that only `Ubuntu.20` was registered and running. The available old Windows VM configuration files reference virtual disks whose current file sizes were reported as zero bytes. No Kali VM was found in the inspected profile path. The Ubuntu VM already works, has 4 GB RAM/2 vCPU, and SSH access from the host is established. The host has ample free disk space, but rebuilding multiple guests would add avoidable setup effort.

## Retained learning objectives

- Passive Suricata packet inspection.
- Custom Suricata signatures and EVE JSON.
- Flow-based port-sweep correlation.
- Python parsing, deduplication, incident creation, and SQLite storage.
- Automated unit tests and positive/negative traffic validation.
- CLI, HTML/CSV reports, evidence, and documentation.

## Removed

- Kali attacker VM and Windows target guest.
- Router, two Internal Networks, IP forwarding, static routes.
- Mandatory SSH connection-burst detection.
- Dry-run blocklist output and response simulation.
- Full multi-VM network segmentation claims.

## Limitation statement

This project monitors only traffic crossing the Ubuntu Host-only interface. Since the Windows host is both traffic generator and analyst console and Ubuntu is the monitored endpoint, the setup is a controlled single-segment NIDS demonstration, not a production network-wide sensor. Results must be described accordingly.

## Change control

Keep the original `c0fe70a` P0 commit in history. Apply v2.0 documentation as a new commit, for example `P0: revise NIDS scope for single-VM host-only lab`. Do not rewrite or fabricate the initial commit history.

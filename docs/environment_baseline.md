
# Environment Baseline — NIDS v2.0

**Validation date:** 2026-11-29

This document records the laboratory environment after configuration and validation.

It distinguishes observed configuration from implementation assumptions. Re-run the inspection commands before making infrastructure changes.

## 1. Host Environment

| Component | Confirmed value |
|---|---|
| Host operating system | Windows 11 |
| Host CPU | AMD Ryzen 5 5600H |
| Host RAM | 16 GB |
| Hypervisor | Oracle VirtualBox 7.2.4r170995 |
| Python | 3.11.9 |
| pytest | 9.1.1 |

## 2. Virtual Machine

| Component | Confirmed value |
|---|---|
| VM name | `Ubuntu.20` |
| Guest operating system | Ubuntu 24.04.4 LTS |
| Architecture | x86-64 |
| Allocated memory | 4096 MB |
| Allocated vCPU | 2 |
| Network manager | NetworkManager active |

The existing Ubuntu guest is used as both the Suricata sensor and monitored test endpoint.

No additional attacker, target or router VM is required.

## 3. Network Configuration

### VirtualBox network design

The laboratory uses two guest network interfaces.

| Device | Interface | Mode | IPv4 address | Purpose |
|---|---|---|---|---|
| Ubuntu guest | `enp0s3` | NAT | `10.0.2.15/24` | Guest updates and administration |
| Ubuntu guest | `enp0s8` | Host-only | `192.168.56.10/24` | Suricata capture and test traffic |
| Windows host | VirtualBox Host-only adapter | Host-only | `192.168.56.1/24` | Controlled traffic generation |

Host-only network:

`192.168.56.0/24`

Observed VirtualBox DHCP range:

`192.168.56.101–192.168.56.254`

The Windows host and Ubuntu guest use addresses outside that DHCP allocation range.

### NAT interface

| Parameter | Value |
|---|---|
| Interface | `enp0s3` |
| Guest address | `10.0.2.15/24` |
| Default gateway | `10.0.2.2` |
| Purpose | Package downloads and administration |

The existing SSH port-forward is retained:

| Endpoint | Address |
|---|---|
| Windows host | `127.0.0.1:2222` |
| Ubuntu guest | TCP port 22 |

Windows administration command:

```powershell
ssh -p 2222 san@127.0.0.1
```

### Host-only interface

| Parameter | Value |
|---|---|
| Interface | `enp0s8` |
| Ubuntu address | `192.168.56.10/24` |
| Windows host address | `192.168.56.1/24` |
| Purpose | Controlled laboratory traffic and Suricata capture |

Connectivity was tested in both directions between the Windows host and Ubuntu Host-only address, with zero packet loss in the recorded test.

## 4. Routing and Isolation

The Ubuntu guest retains its NAT default route through `10.0.2.2`.

The Host-only interface is used for communication between the Windows host and Ubuntu guest.

Observed forwarding configuration:

```text
net.ipv4.ip_forward = 0
```

Ubuntu is not configured as a router between the Host-only and NAT interfaces.

The laboratory does not use Bridged networking, additional subnets, or physical LAN routing.

## 5. Suricata Sensor Configuration

| Component | Confirmed value |
|---|---|
| Sensor operating system | Ubuntu 24.04.4 LTS |
| Suricata version | 8.0.8 |
| Capture interface | `enp0s8` |
| Capture mode | Passive IDS |
| EVE JSON log | `/var/log/suricata/eve.json` |
| Main configuration | `/etc/suricata/suricata.yaml` |
| Local rule file | `/etc/suricata/rules/local.rules` |
| Downloaded rule file | `/var/lib/suricata/rules/suricata.rules` |

Configured EVE event categories:

- `alert`
- `flow`
- `http`
- `stats`

The local rule file contains the two custom laboratory signatures.

### Local signature 1 — ICMP burst

| Parameter | Value |
|---|---|
| SID | `1000001` |
| Protocol | ICMP |
| Target | `192.168.56.10` |
| Threshold | 5 requests |
| Window | 10 seconds |
| Message | `LOCAL NIDS ICMP Echo Request Burst` |

### Local signature 2 — Suspicious HTTP URI

| Parameter | Value |
|---|---|
| SID | `1000002` |
| Protocol | HTTP |
| Target | `192.168.56.10:8080` |
| URI marker | `/nids-test-suspicious` |
| Message | `LOCAL NIDS Suspicious HTTP URI Detected` |

The HTTP test server binds only to the Ubuntu Host-only address.

The sensor is configured for passive inspection. No IPS packet dropping or firewall modifications are part of the baseline.

## 6. Python NIDS Environment

| Component | Implementation |
|---|---|
| Python runtime | Python 3.11.9 on Windows |
| Test framework | pytest 9.1.1 |
| Input format | Suricata EVE JSONL |
| Correlation | Python TCP flow analysis |
| Persistence | SQLite |
| CLI | Human-readable and JSON output |
| Reports | HTML and CSV |

Primary modules:

```text
python_nids/
    eve_reader.py
    correlator.py
    database.py
    report_generator.py
    main.py
```

The Python application processes a supplied EVE JSONL file when invoked. It is not a continuously running monitor.

## 7. Verified Detection Configuration

| Detection | Mechanism | Validation |
|---|---|---|
| TCP port sweep | Python correlation of Suricata flow records | Positive and negative controls passed |
| ICMP echo burst | Custom Suricata threshold rule | Positive and negative controls passed |
| Suspicious HTTP URI | Custom Suricata HTTP rule | Marker and ordinary-request controls passed |

TCP correlation defaults:

- Threshold: 10 unique destination ports.
- Window: 30 seconds.
- Timestamp source: `flow.start`.
- Deduplication key: Suricata flow ID.
- Grouping: source IP and destination IP.

The configured severity value is a laboratory triage priority, not a determination of malicious intent.

## 8. Recorded Validation Results

### Automated testing

Latest recorded result:

**57 automated tests passed** on the GitHub-hosted Python 3.11 runner; the compile check also succeeded.

The test suite covers ingestion, correlation, validation, persistence, CLI operations and report generation.

### Actual Suricata telemetry

Evidence file:

`evidence/test-data/nids-live-validation.jsonl`

Recorded results:

| Measurement | Value |
|---|---:|
| Ingested TCP flow records | 28 |
| Unique flow IDs | 28 |
| Malformed records | 0 |
| Unique destination ports across dataset | 21 |
| Correlated incidents | 1 |
| Ports in the detected incident | 15 |
| Incident duration | 10.535 seconds |

Detected test activity:

- Source: `192.168.56.1`
- Destination: `192.168.56.10`
- Ports: `30000–30014`
- Threshold: 10 unique ports
- Time window: 30 seconds

The complete dataset contains activity from multiple test periods. The 21 unique ports across the entire dataset are not one single correlated scan.

The Python application successfully identified the controlled 15-port positive test as one incident.

## 9. Historical Configuration Note

The initial environment inspection on 2026-11-29 recorded a guest with only the NAT interface enabled and no confirmed Host-only adapter configuration.

That was the pre-implementation state.

The current configuration documented in this file supersedes that initial observation. The second adapter was subsequently configured, connectivity was verified, and Suricata was deployed on the Host-only interface.

The initial inspection was retained as a historical project record rather than treated as the final environment state.

## 10. Inspection Commands

### Windows PowerShell

Inspect VirtualBox Host-only networks:

```powershell
$VBox = "$env:ProgramFiles\Oracle\VirtualBox\VBoxManage.exe"

& $VBox list hostonlynets
& $VBox list hostonlyifs

Get-NetAdapter -IncludeHidden |
    Format-Table -AutoSize

Get-NetIPConfiguration
```

### Ubuntu SSH session

Inspect interfaces and addresses:

```bash
ip -br link
ip -br -4 addr
ip route
```

Verify forwarding is disabled:

```bash
sysctl net.ipv4.ip_forward
```

Check Suricata version:

```bash
suricata -V
```

Validate configuration:

```bash
sudo suricata -T \
    -c /etc/suricata/suricata.yaml \
    --init-errors-fatal
```

Inspect service status:

```bash
sudo systemctl status suricata --no-pager
```

Inspect the EVE log:

```bash
sudo ls -lh /var/log/suricata/eve.json
sudo wc -l /var/log/suricata/eve.json
```

## 11. Operational Safety Boundaries

- Generate test traffic only from Windows to `192.168.56.10`.
- Do not scan the Ubuntu NAT address.
- Do not scan physical LAN devices or public addresses.
- Do not enable Bridged networking.
- Keep Ubuntu IP forwarding disabled.
- Keep Suricata in passive IDS mode.
- Do not enable automated packet dropping or response.
- Do not include credentials or unrelated private network captures in public evidence.

This configuration is intended for reproducible laboratory testing and educational SOC analysis.


# Suricata Sensor — NIDS v2.0

## 1. Deployment

Suricata 8.0.8 is installed on the Ubuntu 24.04.4 LTS VirtualBox guest.

The guest acts as both the passive network sensor and the monitored laboratory endpoint.

| Setting | Value |
|---|---|
| Suricata version | 8.0.8 |
| Capture interface | `enp0s8` |
| Ubuntu Host-only address | `192.168.56.10/24` |
| Host-only subnet | `192.168.56.0/24` |
| Capture mode | Passive IDS |
| EVE JSON log | `/var/log/suricata/eve.json` |
| Main deployed configuration | `/etc/suricata/suricata.yaml` |
| Deployed local rules | `/etc/suricata/rules/local.rules` |

The NAT interface `enp0s3` is retained for guest administration and package downloads. Suricata's laboratory capture is configured on the Host-only interface.

## 2. EVE JSON Output

The deployed Suricata configuration enables these event categories:

- `alert`
- `flow`
- `http`
- `stats`

EVE records are written to:

`/var/log/suricata/eve.json`

The Python NIDS application consumes supplied EVE JSONL files. It does not continuously monitor or tail the EVE log.

## 3. Local Detection Rules

The deployed local signature file is:

`/etc/suricata/rules/local.rules`

The repository reference copy is:

`suricata/local.rules`

Two custom Suricata signatures are deployed:

| SID | Detection | Purpose |
|---|---|---|
| `1000001` | ICMP Echo Request Burst | Detects five echo requests within ten seconds from one source |
| `1000002` | Suspicious HTTP URI | Matches `/nids-test-suspicious` on `192.168.56.10:8080` |

Both signatures use the `alert` action.

TCP port-sweep detection is implemented separately in Python by correlating Suricata TCP flow records using unique destination ports and a configurable time window.

## 4. Configuration Ownership

The authoritative deployed configuration is maintained on the Ubuntu guest:

- `/etc/suricata/suricata.yaml`
- `/etc/suricata/rules/local.rules`

The repository's `eve_config.yaml` is a reference note, not a complete standalone Suricata configuration.

The repository's `local.rules` is a version-controlled reference copy of the two deployed custom signatures. Changes to this file do not automatically update the Ubuntu sensor.

## 5. Validation Commands

Check the installed version:

```bash
suricata -V
```

Validate the deployed configuration:

```bash
sudo suricata -T \
    -c /etc/suricata/suricata.yaml \
    --init-errors-fatal
```

Check the service:

```bash
sudo systemctl status suricata --no-pager
```

Inspect the EVE log:

```bash
sudo ls -lh /var/log/suricata/eve.json
sudo wc -l /var/log/suricata/eve.json
```

Inspect recent alerts:

```bash
sudo tail -n 20 /var/log/suricata/eve.json
```

## 6. Safety Boundaries

- Capture only on the Ubuntu Host-only interface.
- Keep the sensor in passive IDS mode.
- Do not enable inline IPS or automatic packet dropping.
- Do not use `drop` or `reject` actions in the local laboratory signatures.
- Do not scan public IP addresses or unrelated physical LAN devices.
- Do not capture traffic on the NAT administration interface.
- Keep packet-payload logging disabled for the baseline project.

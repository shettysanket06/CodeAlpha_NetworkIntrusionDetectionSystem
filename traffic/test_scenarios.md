
# Controlled Traffic Scenarios — NIDS v2.0

## 1. Network Boundary

| Role | Address |
|---|---|
| Windows traffic generator | `192.168.56.1` |
| Ubuntu sensor and test target | `192.168.56.10` |

Use only the VirtualBox Host-only network.

The Ubuntu NAT address `10.0.2.15` is reserved for administration and updates. It must not be used as a test target.

## 2. T01 — TCP Port-Sweep Correlation

### Detection configuration

| Parameter | Value |
|---|---:|
| Source | `192.168.56.1` |
| Destination | `192.168.56.10` |
| Unique destination-port threshold | 10 |
| Correlation window | 30 seconds |
| Input evidence | Suricata EVE TCP flow records |

The Python correlator uses unique destination ports, source/target grouping and Suricata `flow.start` timestamps.

### Controlled Windows PowerShell probe

The following bounded helper attempts TCP connections to a specified list of ports. It reports the connection result but does not determine whether a timeout means a port is closed.

```powershell
function Invoke-BoundedTcpProbe {
    param(
        [string]$Target,
        [int[]]$Ports,
        [int]$TimeoutMs = 750
    )

    foreach ($Port in $Ports) {
        $Client = [System.Net.Sockets.TcpClient]::new()

        try {
            $Task = $Client.ConnectAsync($Target, $Port)
            $Completed = $Task.Wait($TimeoutMs)

            if ($Completed -and $Client.Connected) {
                $Result = "OPEN"
            }
            elseif ($Completed) {
                $Result = "NOT_CONNECTED"
            }
            else {
                $Result = "TIMEOUT"
            }
        }
        catch {
            $Result = "ERROR"
        }
        finally {
            $Client.Close()
        }

        [PSCustomObject]@{
            Target = $Target
            Port   = $Port
            Result = $Result
        }
    }
}
```

### Negative control

Run five bounded connection attempts:

```powershell
Invoke-BoundedTcpProbe `
    -Target "192.168.56.10" `
    -Ports @(21, 22, 23, 25, 80)
```

Expected result:

- Five unique destination ports.
- Five distinct flow identifiers in the recorded test.
- No Python port-sweep incident because the threshold is 10 unique ports.

### Positive control

Run 15 bounded connection attempts:

```powershell
Invoke-BoundedTcpProbe `
    -Target "192.168.56.10" `
    -Ports (30000..30014)
```

Expected result:

- Fifteen unique destination ports.
- Fifteen distinct flow identifiers in the recorded test.
- One Python port-sweep incident within the 30-second window.

### Important interpretation

A TCP connection timeout does not prove that the destination port is closed. Port state must not be inferred from a timeout alone.

The detected activity is a reconnaissance indicator, not proof of malicious intent or compromise.

## 3. T02 — ICMP Echo-Request Burst

### Detection configuration

| Parameter | Value |
|---|---:|
| Destination | `192.168.56.10` |
| Threshold | 5 echo requests |
| Window | 10 seconds |
| SID | `1000001` |

### Negative control

Run four echo requests:

```powershell
ping -n 4 192.168.56.10
```

Expected: no custom threshold alert.

### Positive control

Allow at least 15 seconds after the negative control, then run:

```powershell
ping -n 5 192.168.56.10
```

Expected: custom SID `1000001` alert.

The signature identifies an ICMP echo-request burst. It does not prove a denial-of-service event.

## 4. T03 — Suspicious HTTP URI

### Server setup on Ubuntu

In the Ubuntu SSH session:

```bash
mkdir -p /tmp/nids-http-test
cd /tmp/nids-http-test
python3 -m http.server 8080 --bind 192.168.56.10
```

The server listens only on the Ubuntu Host-only address.

Keep this terminal open while conducting the test.

### Negative controls from Windows

Request the root URI:

```powershell
curl.exe -i http://192.168.56.10:8080/
```

Request an ordinary nonexistent path:

```powershell
curl.exe -i http://192.168.56.10:8080/about
```

Expected: neither request triggers the custom HTTP signature.

### Positive control from Windows

Request the controlled marker:

```powershell
curl.exe -i http://192.168.56.10:8080/nids-test-suspicious
```

Expected: Suricata generates custom SID `1000002`.

A 404 response is acceptable. The signature matches the requested URI, not whether the server successfully returns a resource.

### Stop the temporary server

Return to the Ubuntu server terminal and press:

`Ctrl+C`

Do not leave the test service running unnecessarily.

## 5. Inspect Suricata Alerts

On Ubuntu, inspect the custom ICMP alert:

```bash
sudo jq '
select(
    .event_type == "alert"
    and .alert.signature_id == 1000001
)
' /var/log/suricata/eve.json
```

Inspect the HTTP alert:

```bash
sudo jq '
select(
    .event_type == "alert"
    and .alert.signature_id == 1000002
)
' /var/log/suricata/eve.json
```

## 6. Evidence and Reporting

For every scenario, preserve:

- Test date and local timestamp.
- Source and destination addresses.
- Controlled test parameters.
- Expected alert or correlation result.
- Observed result.
- Positive and negative control outcomes.

Detection evidence belongs under:

`evidence/detections/`

Representative EVE JSONL datasets belong under:

`evidence/test-data/`

Do not commit the entire raw Suricata EVE log.

## 7. Safety Restrictions

- Only test the Ubuntu Host-only address.
- Do not scan the NAT interface.
- Do not scan public IPs or unrelated devices.
- Do not use flooding tools.
- Do not enable IPS or automatic blocking.
- Do not modify firewall rules for these tests.
- Stop temporary services after testing.

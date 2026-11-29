# Detection 01 — ICMP Echo Request Burst

## Rule Information

- Name: LOCAL NIDS ICMP Echo Request Burst
- SID: 1000001
- Revision: 1
- Protocol: ICMP
- ICMP type: 8 (Echo Request)
- Threshold: 5 packets within 10 seconds
- Tracking: Source IP
- Destination: 192.168.56.10
- Classification: attempted-recon
- Severity: 2
- Action: Alert only; no blocking

## Custom Suricata Rule

`alert icmp any any -> 192.168.56.10 any (msg:"LOCAL NIDS ICMP Echo Request Burst"; itype:8; threshold: type threshold, track by_src, count 5, seconds 10; classtype:attempted-recon; sid:1000001; rev:1;)`

## Test Environment

- Sensor: Ubuntu 24.04.4 LTS
- Suricata: 8.0.8
- Capture interface: enp0s8
- Test source: Windows 11 host
- Source IP: 192.168.56.1
- Target IP: 192.168.56.10

## Test Results

| Test | Requests | Custom Alerts | Result |
|---|---:|---:|---|
| Negative threshold test | 4 | 0 | PASS |
| Positive threshold test | 5 | 1 | PASS |

The negative and positive tests were separated by a 15-second
wait, exceeding the configured 10-second threshold window.

## Positive Test Alert Evidence

- Timestamp: 2026-11-29 21:28:08.916 IST
- Signature ID: 1000001
- Signature: LOCAL NIDS ICMP Echo Request Burst
- Source: 192.168.56.1
- Destination: 192.168.56.10
- Protocol: ICMP
- ICMP type: 8
- Severity: 2
- Action: allowed

## Validation

- Suricata configuration test passed.
- Suricata service restarted successfully.
- Custom rule loaded successfully.
- Four-request negative test produced no matching alert.
- Five-request positive test produced one matching alert.
- Alert verified in /var/log/suricata/eve.json.

## Conclusion

Detection 01 passed the defined negative and positive test cases.

This is a threshold-based ICMP echo request burst detector.
It identifies traffic volume patterns and does not establish
that a successful attack or compromise has occurred.

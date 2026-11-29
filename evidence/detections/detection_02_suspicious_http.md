# Detection 02 — Suspicious HTTP URI

## Rule Information

- Name: LOCAL NIDS Suspicious HTTP URI Detected
- SID: 1000002
- Revision: 1
- Protocol: HTTP over TCP
- Destination IP: 192.168.56.10
- Destination port: 8080
- URI match: /nids-test-suspicious
- Matching: Case-insensitive
- Classification: web-application-attack
- Severity: 1
- Action: Alert only; no blocking

## Custom Suricata Rule

`alert http any any -> 192.168.56.10 8080 (msg:"LOCAL NIDS Suspicious HTTP URI Detected"; flow:established,to_server; http.uri; content:"/nids-test-suspicious"; nocase; classtype:web-application-attack; sid:1000002; rev:1;)`

## Test Environment

- Sensor: Ubuntu 24.04.4 LTS
- Suricata: 8.0.8
- Capture interface: enp0s8
- HTTP server: Python SimpleHTTPServer
- HTTP server address: 192.168.56.10:8080
- Test source: Windows 11 host
- Source IP: 192.168.56.1

## Test Results

| Test | URI | HTTP Status | SID 1000002 Alert | Result |
|---|---|---:|---|---|
| Negative 1 | / | 200 | No | PASS |
| Negative 2 | /about | 404 | No | PASS |
| Positive | /nids-test-suspicious | 404 | Yes | PASS |

HTTP 404 responses on the negative and positive nonexistent paths
were expected. Detection is based on the requested URI, not the
HTTP response status.

## Positive Test Alert Evidence

- Timestamp: 2026-11-29 21:41:26.701 IST
- Signature ID: 1000002
- Signature: LOCAL NIDS Suspicious HTTP URI Detected
- Source IP: 192.168.56.1
- Source port: 52417
- Destination IP: 192.168.56.10
- Destination port: 8080
- Protocol: TCP
- HTTP method: GET
- URI: /nids-test-suspicious
- HTTP status: 404
- Severity: 1
- Action: allowed

## Validation

- Custom rule added to /etc/suricata/rules/local.rules.
- Suricata configuration test passed.
- Suricata service restarted successfully.
- Root URI negative test produced no matching custom alert.
- /about negative test produced no matching custom alert.
- Suspicious URI positive test generated SID 1000002.
- Alert verified in /var/log/suricata/eve.json.

## Conclusion

Detection 02 passed the defined negative and positive tests.

The rule identifies a specific controlled suspicious HTTP URI.
A match is an indicator for analyst investigation, not proof
that the request successfully exploited a vulnerability.

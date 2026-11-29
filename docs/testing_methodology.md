# Testing methodology — v2.0

## Test boundary

The only traffic-generation source is the Windows host. The only permitted target is the Ubuntu.20 Host-only IP. The existing NAT adapter is for Ubuntu package downloads and SSH administration; do not scan its NAT IP. Do not use bridged networking or target any physical LAN/public address.

## Baseline scenarios

| ID | Scenario | Positive test | Negative/control test | Expected evidence |
|---|---|---|---|---|
| T01 | TCP port sweep | Probe a bounded list/range of TCP ports on Ubuntu Host-only IP from Windows | Probe one or two known service ports at a low rate | EVE flow records and Python incident with unique destination-port count |
| T02 | ICMP burst | Send a controlled burst of echo requests to Ubuntu Host-only IP | Send one or two ordinary pings | Suricata alert for burst; no alert for low-rate control |
| T03 | HTTP marker | Request the documented harmless test URI from a temporary server bound only to Ubuntu Host-only IP | Request `/` or another ordinary URI | HTTP EVE record and matching local-rule alert only for marker |
| T04 | Parser robustness | Parse valid representative EVE JSONL | Malformed line, incomplete final line, missing optional field | Parser does not crash; malformed line is counted/reported |
| T05 | Port-scan correlation | Distinct destination ports from one source/target pair within window | Duplicate event, few ports, or different source/target pairs | Correct unique-port count and no false incident below threshold |
| T06 | Persistence/reporting | Persist known events and create report | Empty DB and special characters in untrusted event strings | SQLite rows and safe HTML/CSV output |

## Execution rules

1. Record exact local timestamp, Windows source IP, Ubuntu Host-only target IP, command, expected event, and observed event.
2. Run one scenario at a time and wait for flow records to flush before evaluating scan correlation.
3. Keep test rates conservative. Do not flood the VM or exhaust host resources.
4. Preserve only relevant EVE excerpts and screenshots; avoid committing large raw logs or sensitive host details.
5. Mark a test PASS only when the expected signal is observed and the negative control behaves as expected.
6. Do not infer compromise, brute-force authentication, or denial of service from these lab indicators.

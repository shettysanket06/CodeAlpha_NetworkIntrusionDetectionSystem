# Testing methodology (planned)

## Principles
- Test only between Kali and Windows through the Ubuntu sensor on the two isolated VirtualBox Internal Networks.
- Establish a benign baseline before tuning rules.
- Run one scenario at a time and note exact timestamps, source, target, command, expected signal, and observed result.
- Do not use malware, exploit payloads, public targets, or the host/home network.

## Planned cases

| ID | Scenario | Positive condition | Negative/control condition |
|---|---|---|---|
| T01 | TCP port scan | One lab source probes a controlled range of ports on the lab target within the configured window | A small number of ordinary connections should not trigger scan incident |
| T02 | ICMP burst | Controlled ICMP echo burst exceeds configured threshold | Low-rate ping should remain below threshold |
| T03 | SSH connection burst | Controlled connection attempts to target TCP/22 exceed configured threshold | One ordinary SSH connection should not trigger burst alert |
| T04 | HTTP marker | Harmless test URI/header marker matches the custom rule | Ordinary HTTP request should not match the marker rule |
| T05 | Parser robustness | Valid EVE JSONL records parse correctly | Malformed and incomplete JSON lines are handled without crashing |
| T06 | Correlation | Unique destination ports from one source/target are counted within the time window | Duplicate events and unrelated source/target pairs do not inflate the count |

Record pass/fail only after running the test. Include false-positive observations and the exact Suricata/Python versions in final evidence.

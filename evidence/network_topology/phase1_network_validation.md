# Phase 1 — Network Lab Validation

**Validation date:** 2026-11-29

## Environment
- VirtualBox: 7.2.4
- Ubuntu: 24.04.4 LTS
- Ubuntu VM: Ubuntu.20

## Network Configuration

| Device | Interface | IPv4 Address |
|---|---|---|
| Windows host | Ethernet 2 | 192.168.56.1/24 |
| Ubuntu | enp0s3 (NAT) | 10.0.2.15/24 |
| Ubuntu | enp0s8 (Host-only) | 192.168.56.10/24 |

## Routing
- Ubuntu default gateway: 10.0.2.2 via enp0s3
- Host-only route: 192.168.56.0/24 via enp0s8
- Host-only connection has no default gateway.
- IPv4 forwarding: disabled (0).

## Connectivity Tests

| Test | Result |
|---|---|
| Ubuntu to Windows host (192.168.56.1) | 4/4 packets received |
| Windows host to Ubuntu (192.168.56.10) | 4/4 packets received |
| Windows to SSH forwarding (127.0.0.1:2222) | TcpTestSucceeded: True |

Packet loss: 0% in both ICMP tests.

## Isolation and Addressing
- Host-only network: 192.168.56.0/24
- Ubuntu static address: 192.168.56.10/24
- VirtualBox DHCP allocation range: 192.168.56.101–192.168.56.254
- No subnet overlap found with the inspected Wi-Fi or VMware networks.

## Conclusion

The Windows host and Ubuntu sensor communicate bidirectionally
over the VirtualBox Host-only network.

The original NAT interface and SSH administration connection
remain operational.

Phase 1 network connectivity validation passed.

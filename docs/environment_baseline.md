# Environment baseline — captured 2026-11-29

This document separates confirmed observations from assumptions. Re-run inspection commands before changing the VM.

## Confirmed

| Component | Observed value |
|---|---|
| Host VirtualBox | 7.2.4r170995 |
| Registered VM | `Ubuntu.20` only, at the time of inspection |
| Ubuntu guest | Ubuntu 24.04.4 LTS, x86-64 |
| Virtual CPU | 2 |
| Guest memory | 4096 MB |
| Adapter 1 | NAT |
| Adapter 2–8 | Disabled |
| Current guest NIC | `enp0s3` |
| Current guest IPv4 | `10.0.2.15/24` |
| Current NAT gateway | `10.0.2.2` |
| Guest network manager | NetworkManager active; systemd-networkd inactive |
| SSH | SSH login from Windows via `127.0.0.1:2222` succeeds as Linux user `san` |
| Host free disk | 148.76 GB on C: at inspection |
| Additional VM artifacts | Several old `.vbox` files exist; their corresponding Windows VDI files reported zero bytes. They are not part of v2 scope. No Kali VM was found in the inspected user-profile location. |

## Not yet confirmed

- Whether a VirtualBox Host-only network already exists.
- Windows host virtual adapter name/address.
- The name and IP of Ubuntu's future second interface.
- Suricata installation/version.
- Whether Windows Firewall permits the chosen host-to-guest test ports.

## Inspection commands

Windows PowerShell:

```powershell
$VBox = "$env:ProgramFiles\Oracle\VirtualBox\VBoxManage.exe"
& $VBox list hostonlynets
& $VBox list hostonlyifs
Get-NetAdapter -IncludeHidden | Format-Table -AutoSize
Get-NetIPConfiguration
```

Ubuntu SSH session:

```bash
ip -br link
ip -br -4 addr
ip route
sysctl net.ipv4.ip_forward
```

Do not create or attach a Host-only adapter until the output has been reviewed and any subnet conflict ruled out.

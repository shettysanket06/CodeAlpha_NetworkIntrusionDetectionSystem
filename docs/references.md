# Technical references

1. Oracle VirtualBox 7.2 — Virtual Networking: <https://docs.oracle.com/en/virtualization/virtualbox/7.2/user/networkingdetails.html>  
   Covers NAT, Internal, Bridged, and Host-only modes. Host-only connects the host and guest without connecting the segment to external networks.
2. Oracle VirtualBox 7.2 — VBoxManage command reference: <https://docs.oracle.com/en/virtualization/virtualbox/7.2/user/vboxmanage.html>  
   Covers `hostonlyif`, `hostonlynet`, and per-adapter `modifyvm` settings.
3. Suricata User Guide — Quickstart: <https://docs.suricata.io/en/latest/quickstart.html>  
   Covers Ubuntu stable package installation and basic setup.
4. Suricata User Guide — EVE JSON output: <https://docs.suricata.io/en/suricata-8.0.5/output/eve/eve-json-output.html>  
   Describes JSON event output including alerts and protocol/flow metadata.

Check documentation against the installed software version during P2; `/latest/` may change over time.

### Lab 8: IPv6 (RA + DHCPv6-PD), QoS (SQM/CAKE + HTB) & Telemetry (Verified)

> **Status:** Verified & Automated (2026-12-08) via `tests/vbox/test_suite.py` (`lab8_ipv6_qos_telemetry`) — verified IPv6 RA + `Debian Client` IPv6 ping, HTB/FQ-CoDel/IFB ingress & egress QoS qdiscs, live Prometheus `/metrics` HTTP 200 scrape, and SNMP configuration.

Standalone IPv6, QoS, and observability lab from a fresh `bramble-1` VM.

- **VMs:** `bramble-1` + `client1` (on `hyperv_private1` / `vb_private1`)
- **Wiring:** `eth0` → `hyperv_external`, `eth1` + `client1` → `hyperv_private1`

#### bramble-1 (Fresh VM)
```
configure
set system host-name bramble-1
set interfaces ethernet eth1 address fd00:10:10:1::1/64
set routing ipv6 ra eth1 prefix fd00:10:10:1::/64
set routing ipv6 dhcpv6-pd eth0 prefix-length 56

set service qos interface eth0 download 500
set service qos interface eth0 upload 100
set service qos interface eth0 overhead 18
set service qos interface eth0 host 10.10.1.100 download 50
set service qos interface eth0 host 10.10.1.100 ceil-download 100
set service qos interface eth0 host 10.10.1.100 upload 20

set service metrics enable true
set service metrics listen-address 0.0.0.0
set service metrics port 9100
set service snmp port 161
set service snmp community public
set service netflow collector <COLLECTOR_IP>:2055
set service netflow version ipfix
set service netflow interval 30
commit
```

#### Verify Lab 8
```
show qos
show metrics
show snmp
# From host: curl -s http://<BRAMBLE_IP>:9100/metrics | head -n 20
```

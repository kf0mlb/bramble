<p align="center">
  <img src="../../assets/mascot-config.png" alt="Otis Bramble" width="120" />
</p>

# Telemetry & Monitoring (SNMP, Prometheus, NetFlow, Netwatch)

Bramble ships four native, pure-Rust observability services inside `brambled` — no `snmpd`, `node_exporter`, or `softflowd` required.

---

## SNMPv2c & SNMPv3 (`service snmp`)

Read-only (`ro`) SNMP agent on UDP port `161`. (`SetRequest` PDUs are always answered `notWritable`.)

- **Security:** SNMPv2c community strings and SNMPv3 auth/privacy passwords are **redacted on all read paths** (`show configuration`, `show configuration commands`, audit logs, REST API). SNMPv3 strictly enforces each user's configured security level (`authPriv` / `authNoPriv`) as a floor per RFC 3414 §3.1 — downgrade requests are rejected.
- **Passwords:** SNMPv3 auth and privacy passwords must be at least **8 characters**. Privacy supports `aes128` or `none`; auth supports `sha256` or `sha1`.

```text
# SNMPv3 (recommended)
bramble# set service snmp v3 user monitor auth type sha256
bramble# set service snmp v3 user monitor auth password "StrongAuthPassword1"
bramble# set service snmp v3 user monitor privacy type aes128
bramble# set service snmp v3 user monitor privacy password "StrongPrivPassword1"

# Optional SNMPv2c restricted to monitoring subnet
bramble# set service snmp community ops-ro network 10.10.1.0/24
bramble# commit
```

Verify with `show snmp`.

---

## Prometheus Metrics (`service metrics`)

Exposes a Prometheus-compatible `/metrics` HTTP endpoint (interface counters, CPU/memory, firewall/service metrics) on `port` (default `9100`):

```text
bramble# set service metrics enable true
bramble# set service metrics listen-address 10.10.1.1
bramble# set service metrics port 9100
bramble# commit
```

Verify with `show metrics` and restrict access in `firewall policy from lan to local` to your Prometheus scraper's IP.

---

## NetFlow / IPFIX (`service netflow`)

Exports `nf_conntrack` flow records to external collectors (ElastiFlow, ntopng, Akvorado, Grafana Alloy):

```text
bramble# set service netflow collector 10.10.1.50:2055
bramble# set service netflow version ipfix
bramble# set service netflow interval 30
bramble# set service netflow engine-id 1
bramble# commit
```

Verify with `show netflow`.

---

## Netwatch (`service netwatch`)

Periodically probes arbitrary internal or external hosts via ICMP or TCP and tracks reachability, RTT, and up/down transition counts:

```text
bramble# set service netwatch host 1.1.1.1 mode icmp
bramble# set service netwatch host 1.1.1.1 interval 10
bramble# set service netwatch host 1.1.1.1 timeout 2
bramble# set service netwatch host 1.1.1.1 description "Cloudflare Anycast"
bramble# commit
```

Verify with `show netwatch`.

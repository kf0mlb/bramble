<p align="center">
  <img src="../../assets/mascot-config.png" alt="Otis Bramble" width="120" />
</p>

# QoS Traffic Shaping & Bandwidth Accounting

Bramble programs Linux kernel `tc` directly via netlink to provide:
1. **SQM / CAKE** on WAN interfaces — eliminates **bufferbloat** (latency spikes during uploads/downloads) using per-flow fair queuing and Active Queue Management (AQM).
2. **Per-Host HTB / FQ-CoDel** on LAN interfaces — enforces per-device or per-subnet guaranteed (`download`/`upload`) and burst ceiling (`ceil-download`/`ceil-upload`) caps, with live per-host throughput accounting in `show bandwidth`.

---

## How SQM / CAKE Tuning Works

- **Set rates to ~90–95% of your measured line speed:** For CAKE to own the bottleneck queue (instead of your ISP's bloated modem/ONT buffer), shape slightly below your real throughput (e.g. `475`/`95` Mbps on a `500`/`100` Mbps fiber line).
- **Ingress shaping uses an `ifb` redirect:** Configuring `download <mbps>` automatically redirects ingress traffic through a Linux Intermediate Functional Block (`ifb`) device so CAKE can shape inbound flows cleanly.
- **Link-layer `overhead`:** Tell CAKE the real wire framing overhead so small packets (VoIP, gaming, TCP ACKs) are accounted accurately:
  - Fiber / Ethernet / VLAN: `44` bytes (or `34`–`44` for PPPoE/VLAN)
  - Cable / DOCSIS: `18`–`32` bytes
- **`ack-filter enable`:** Drops redundant TCP ACKs on highly asymmetric links (e.g. `300/20` Mbps cable) so upload ACKs don't choke download speed.

> [!IMPORTANT]
> **QoS vs. `flowtable-offload`:** Linux `nf_tables` flowtable offload bypasses `tc` for established flows. If you enable SQM/CAKE or per-host HTB shaping, keep `firewall flowtable-offload off`.

---

## Configuration (`service qos`)

| Parameter | Values | Default | Explanation |
| :--- | :--- | :--- | :--- |
| `interface <ifname> download <mbps>` | `>= 1` | Unset | WAN ingress CAKE shaping rate in Mbps. |
| `interface <ifname> upload <mbps>` | `>= 1` | Unset | WAN egress CAKE shaping rate in Mbps. |
| `interface <ifname> overhead <bytes>` | `u16` | Unset | Link-layer framing overhead in bytes. |
| `interface <ifname> ack-filter <enable\|disable>` | Boolean | `false` | Enables CAKE TCP ACK filtering for asymmetric links. |
| `interface <ifname> host <ip\|cidr> download <mbps>` | `>= 1` | Unset | Guaranteed/base download rate for a LAN host or subnet. |
| `interface <ifname> host <ip\|cidr> ceil-download <mbps>` | `>= 1` | Unset | Maximum burst download ceiling for that host/subnet. |
| `interface <ifname> host <ip\|cidr> upload <mbps>` | `>= 1` | Unset | Guaranteed/base upload rate. |
| `interface <ifname> host <ip\|cidr> ceil-upload <mbps>` | `>= 1` | Unset | Maximum burst upload ceiling. |
| `interface <ifname> host <ip\|cidr> description <text>` | String | Unset | Friendly label shown in `show bandwidth`. |

### Example: 300/50 Mbps WAN SQM + Per-Host Media Box Cap

```text
# WAN SQM/CAKE on eth0
bramble# set service qos interface eth0 download 285
bramble# set service qos interface eth0 upload 47
bramble# set service qos interface eth0 overhead 32
bramble# set service qos interface eth0 ack-filter enable

# Per-host HTB/FQ-CoDel cap on LAN eth1
bramble# set service qos interface eth1 host 10.10.1.99/32 description "Media Box"
bramble# set service qos interface eth1 host 10.10.1.99/32 download 25
bramble# set service qos interface eth1 host 10.10.1.99/32 ceil-download 50
bramble# commit
```

---

## Verification

```text
bramble> show qos
bramble> show bandwidth
bramble> show bandwidth hosts
```

Run a bufferbloat test (or `speedtest wan`) before and after enabling SQM/CAKE to confirm loaded latency stays flat.

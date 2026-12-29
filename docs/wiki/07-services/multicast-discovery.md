<p align="center">
  <img src="../../assets/mascot-config.png" alt="Otis Bramble" width="120" />
</p>

# Multicast Discovery Reflectors (mDNS & SSDP)

Device discovery protocols like **Apple AirPlay / Bonjour (mDNS, `224.0.0.251` UDP/5353)** and **Chromecast / DLNA / UPnP (SSDP, `239.255.255.250` UDP/1900)** use link-local multicast (`TTL=1`) and are **never routed across VLANs** by normal IP routing or PIM-SM.

Bramble embeds pure-Rust **mDNS** (`service mdns`) and **SSDP** (`service ssdp-relay`) reflectors directly in `brambled` (no `avahi-daemon` needed) so phones and laptops on your **Trusted LAN** (`eth1.10`) can discover smart TVs, speakers, and printers isolated on your **IoT VLAN** (`eth1.20`).

---

## Configuration

### mDNS Repeater (`service mdns repeater`)

List every VLAN/interface that should participate in mDNS reflection:

```text
bramble# set service mdns repeater interface eth1.10
bramble# set service mdns repeater interface eth1.20
bramble# commit
```

### SSDP Relay (`service ssdp-relay`)

```text
bramble# set service ssdp-relay interface eth1.10
bramble# set service ssdp-relay interface eth1.20
bramble# commit
```

> [!IMPORTANT]
> **Remember your firewall policies!** Reflecting mDNS/SSDP lets devices *discover* each other across VLANs, but the actual media/casting connection is unicast traffic from LAN → IoT (and sometimes specific ports back). Ensure `firewall policy from lan to iot` permits connections from your Trusted LAN to IoT devices, while keeping `iot → lan default-action drop` (or `reject`) so compromised IoT devices cannot initiate connections into your LAN.

---

## Verification

```text
bramble> show mdns
bramble> show ssdp
```

Verify participating interfaces and incrementing relayed packet counters.

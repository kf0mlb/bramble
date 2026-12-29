<p align="center">
  <img src="../../assets/mascot-config.png" alt="Otis Bramble" width="120" />
</p>

# NHRP (Next Hop Resolution Protocol)

Bramble implements **NHRP (RFC 2332, IP protocol 54)** in pure Rust to support **DMVPN-style dynamic multipoint GRE overlays**. Instead of maintaining a full static mesh of tunnels between every branch office, spokes register their underlay (NBMA) address with a central Next Hop Server (NHS) and dynamically resolve direct spoke-to-spoke tunnels on demand.

---

## How NHRP Works

1. Each router runs a [GRE tunnel interface](../05-vpn-and-tunnels/gre.md) sharing a common overlay subnet (e.g. `172.16.54.0/24`) and NHRP `network-id`.
2. Spokes send **Registration Requests** to the hub's Next Hop Server (`nhs`), mapping their overlay IP to their current underlay NBMA IP.
3. When Spoke A sends traffic toward Spoke B through the hub, the hub (`redirect true`) signals Spoke A to issue an NHRP **Resolution Request**. With `shortcut true`, Spoke A installs a dynamic overlay → NBMA mapping and forwards traffic directly to Spoke B.

> [!NOTE]
> Bramble implements RFC 2332 NHRP directly over **IP protocol 54** (not GRE-encapsulated EtherType `0x2001` as used by FRR `nhrpd`).

---

## Configuration (`routing nhrp`)

| Parameter | Values | Explanation |
| :--- | :--- | :--- |
| `enable [true\|false]` | Boolean (`false`) | Enables the NHRP daemon. |
| `interface <ifname> network-id <u32>` | Integer (e.g. `1`) | Logical NHRP domain ID (must match across hub and spokes). |
| `interface <ifname> holdtime <sec>` | Seconds (e.g. `300`) | Registration lifetime advertised in NHRP messages. |
| `interface <ifname> authentication <secret>` | String | Shared NHRP authentication key (redacted on all read paths). |
| `interface <ifname> nhs <overlay-ip>` | IPv4 address | Overlay IP of the Next Hop Server (hub). |
| `interface <ifname> map <overlay-ip> <nbma-ip>` | Overlay IP + Underlay IP | Static mapping to reach the NHS (or static peer). |
| `interface <ifname> redirect [true\|false]` | Boolean | Sends NHRP Traffic Indication redirects (hub role). |
| `interface <ifname> shortcut [true\|false]` | Boolean | Installs dynamic spoke-to-spoke shortcut mappings. |

### Example: NHRP Spoke Over GRE

```text
bramble# set interfaces tunnel tun1 encapsulation gre
bramble# set interfaces tunnel tun1 local-ip 10.88.0.1
bramble# set interfaces tunnel tun1 remote-ip 10.88.0.2
bramble# set interfaces tunnel tun1 address 172.16.54.1/24

bramble# set routing nhrp enable true
bramble# set routing nhrp interface tun1 network-id 1
bramble# set routing nhrp interface tun1 holdtime 300
bramble# set routing nhrp interface tun1 authentication "BrambleNhrpKey"
bramble# set routing nhrp interface tun1 nhs 172.16.54.2
bramble# set routing nhrp interface tun1 map 172.16.54.2 10.88.0.2
bramble# set routing nhrp interface tun1 redirect true
bramble# set routing nhrp interface tun1 shortcut true
bramble# commit
```

---

## Verification

```text
bramble> show nhrp
```

Confirm static NHS mappings and any dynamically resolved spoke mappings appear cleanly, and verify `authentication` is redacted in `show configuration commands`.

---

## Further Reading

- [GRE Overlay Tunnels](../05-vpn-and-tunnels/gre.md)
- [Lab 15: NHRP Dynamic Multipoint Overlay](../../labs/lab_15_nhrp.md)

#!/usr/bin/env python3
"""Automated multi-router VirtualBox test suite for Bramble OS.

Runs against `bramble-r1` (10.100.0.11) and `bramble-r2` (10.100.0.12),
restoring their clean `baseline` snapshots before each test case.

Wiring:
  eth0: External-NAT (WAN)
  eth1: intnet `bramble-p2p` (inter-router point-to-point link)
  eth2: Host-Only 10.100.0.0/24 (out-of-band management)
  eth3: intnet `bramble-lan` (shared LAN / VRRP segment)
"""

from __future__ import annotations

import argparse
import re
import sys
import time
from typing import Callable

from vbox_lab import (
    BrambleRouter,
    LinuxHost,
    RouterOSRouter,
    restore_snapshot,
    stop_vm,
)

R1 = BrambleRouter(name="bramble-r1", mgmt_ip="10.100.0.11")
R2 = BrambleRouter(name="bramble-r2", mgmt_ip="10.100.0.12")
ROS = RouterOSRouter(name="routeros-r1", mgmt_ip="10.100.0.13")
CLIENT = LinuxHost(name="Debian Client", host="127.0.0.1", user="root", port=2221)


def reset_pair() -> None:
    print("  [reset] Restoring baseline snapshots on bramble-r1 and bramble-r2...")
    stop_vm(ROS.name, force=True)
    stop_vm(CLIENT.name, force=True)
    restore_snapshot(R1.name, "baseline", start=True)
    restore_snapshot(R2.name, "baseline", start=True)
    R1.wait_ssh(timeout=90)
    R2.wait_ssh(timeout=90)


def reset_pair_with_client() -> None:
    print("  [reset] Restoring baseline snapshots on bramble-r1, bramble-r2, and Debian Client...")
    stop_vm(ROS.name, force=True)
    restore_snapshot(R1.name, "baseline", start=True)
    restore_snapshot(R2.name, "baseline", start=True)
    restore_snapshot(CLIENT.name, "baseline", start=True)
    R1.wait_ssh(timeout=90)
    R2.wait_ssh(timeout=90)
    CLIENT.wait_ssh(timeout=60)


def reset_r1_with_client() -> None:
    print("  [reset] Restoring baseline snapshots on bramble-r1 and Debian Client...")
    stop_vm(R2.name, force=True)
    stop_vm(ROS.name, force=True)
    restore_snapshot(R1.name, "baseline", start=True)
    restore_snapshot(CLIENT.name, "baseline", start=True)
    R1.wait_ssh(timeout=90)
    CLIENT.wait_ssh(timeout=60)


def reset_bramble_ros() -> None:
    print("  [reset] Restoring baseline snapshots on bramble-r1 and routeros-r1 (live)...")
    stop_vm(R2.name, force=True)
    stop_vm(CLIENT.name, force=True)
    restore_snapshot(R1.name, "baseline", start=True)
    restore_snapshot(ROS.name, "baseline-live", start=True)
    R1.wait_ssh(timeout=90)
    ROS.wait_ssh(timeout=60)


def wait_until(desc: str, predicate: Callable[[], tuple[bool, str]], timeout: int = 45, interval: float = 2.0) -> str:
    deadline = time.time() + timeout
    last_out = ""
    while time.time() < deadline:
        ok, last_out = predicate()
        if ok:
            return last_out
        time.sleep(interval)
    raise AssertionError(f"Timed out waiting for: {desc}\nLast output:\n{last_out}")


def test_smoke_firewall() -> None:
    """Verify basic p2p forwarding and dynamic zone firewall drop/accept enforcement."""
    R1.configure([
        "delete interfaces ethernet eth1 address",
        "set interfaces ethernet eth1 address 10.99.0.1/30",
    ])
    # Install drop rule 5 BEFORE any ICMP conntrack entry exists (higher priority than default rule 40)
    R2.configure([
        "delete interfaces ethernet eth1 address",
        "set interfaces ethernet eth1 address 10.99.0.2/30",
        "set firewall policy from lan to local rule 5 action drop",
        "set firewall policy from lan to local rule 5 protocol icmp",
        "set firewall policy from lan to local rule 5 source address 10.99.0.1/32",
    ])

    ok, out = R1.ping("10.99.0.2", count=2)
    if ok:
        raise AssertionError(f"Expected ICMP to be dropped by rule 5, but ping succeeded:\n{out}")

    # Remove the drop rule and verify connectivity recovers
    R2.configure(["delete firewall policy from lan to local rule 5"])
    wait_until("recovered ping r1 -> r2", lambda: R1.ping("10.99.0.2", count=2), timeout=15)


def test_ospf() -> None:
    """Verify OSPFv2 adjacency, route exchange, and cross-router reachability."""
    R1.configure([
        "delete interfaces ethernet eth1 address",
        "set interfaces ethernet eth1 address 10.99.0.1/30",
        "set interfaces ethernet eth3 address 10.101.0.1/24",
        "set firewall zone lan interface eth3",
        "set firewall policy from lan to local default-action accept",
        "set routing ospf router-id 1.1.1.1",
        "set routing ospf passive-interface eth3",
        "set routing ospf area 0.0.0.0 network 10.99.0.0/30",
        "set routing ospf area 0.0.0.0 network 10.101.0.0/24",
    ])
    R2.configure([
        "delete interfaces ethernet eth1 address",
        "set interfaces ethernet eth1 address 10.99.0.2/30",
        "set interfaces ethernet eth3 address 10.102.0.1/24",
        "set firewall zone lan interface eth3",
        "set firewall policy from lan to local default-action accept",
        "set routing ospf router-id 2.2.2.2",
        "set routing ospf passive-interface eth3",
        "set routing ospf area 0.0.0.0 network 10.99.0.0/30",
        "set routing ospf area 0.0.0.0 network 10.102.0.0/24",
    ])

    def check_ospf() -> tuple[bool, str]:
        out = R1.exec("show ospf")
        return ("2.2.2.2" in out and "Full" in out), out

    ospf_out = wait_until("OSPF Full adjacency on r1", check_ospf, timeout=60, interval=3.0)
    print(f"  [ospf] r1 show ospf:\n{ospf_out.strip()}")

    def check_route() -> tuple[bool, str]:
        out = R1.exec("show routes")
        return ("10.102.0.0/24" in out), out

    wait_until("OSPF route 10.102.0.0/24 on r1", check_route, timeout=30)
    wait_until("ping r1 -> r2 OSPF subnet 10.102.0.1", lambda: R1.ping("10.102.0.1", count=2), timeout=20)


def test_bgp() -> None:
    """Verify eBGP peering (AS 65001 <-> AS 65002), prefix advertisement, and reachability."""
    R1.configure([
        "delete interfaces ethernet eth1 address",
        "set interfaces ethernet eth1 address 10.99.0.1/30",
        "set interfaces ethernet eth3 address 10.201.0.1/24",
        "set firewall zone lan interface eth3",
        "set firewall policy from lan to local default-action accept",
        "set routing bgp 65001 router-id 1.1.1.1",
        "set routing bgp 65001 network 10.201.0.0/24",
        "set routing bgp 65001 neighbor 10.99.0.2 remote-as 65002",
    ])
    R2.configure([
        "delete interfaces ethernet eth1 address",
        "set interfaces ethernet eth1 address 10.99.0.2/30",
        "set interfaces ethernet eth3 address 10.202.0.1/24",
        "set firewall zone lan interface eth3",
        "set firewall policy from lan to local default-action accept",
        "set routing bgp 65002 router-id 2.2.2.2",
        "set routing bgp 65002 network 10.202.0.0/24",
        "set routing bgp 65002 neighbor 10.99.0.1 remote-as 65001",
    ])

    def check_bgp() -> tuple[bool, str]:
        out = R1.exec("show bgp")
        return ("10.99.0.2" in out and "Established" in out), out

    bgp_out = wait_until("eBGP Established on r1", check_bgp, timeout=60, interval=3.0)
    print(f"  [bgp] r1 show bgp:\n{bgp_out.strip()}")

    def check_route() -> tuple[bool, str]:
        out = R1.exec("show routes")
        return ("10.202.0.0/24" in out), out

    wait_until("BGP route 10.202.0.0/24 on r1", check_route, timeout=30)
    wait_until("ping r1 -> r2 BGP subnet 10.202.0.1", lambda: R1.ping("10.202.0.1", count=2), timeout=20)


def test_vrrp() -> None:
    """Verify VRRP MASTER/BACKUP election on eth3 and failover when MASTER disables."""
    R1.configure([
        "set interfaces ethernet eth3 address 10.88.0.2/24",
        "set firewall zone lan interface eth3",
        "set firewall policy from lan to local default-action accept",
        "set service vrrp group LAN interface eth3",
        "set service vrrp group LAN vrid 50",
        "set service vrrp group LAN priority 150",
        "set service vrrp group LAN advertise-interval 1",
        "set service vrrp group LAN virtual-address 10.88.0.1/24",
    ])
    R2.configure([
        "set interfaces ethernet eth3 address 10.88.0.3/24",
        "set firewall zone lan interface eth3",
        "set firewall policy from lan to local default-action accept",
        "set service vrrp group LAN interface eth3",
        "set service vrrp group LAN vrid 50",
        "set service vrrp group LAN priority 100",
        "set service vrrp group LAN advertise-interval 1",
        "set service vrrp group LAN virtual-address 10.88.0.1/24",
    ])

    def check_initial() -> tuple[bool, str]:
        o1 = R1.exec("show vrrp")
        o2 = R2.exec("show vrrp")
        r1_master = any("LAN" in line and " master " in f" {line.lower()} " for line in o1.splitlines())
        r2_backup = any("LAN" in line and " backup " in f" {line.lower()} " for line in o2.splitlines())
        return (r1_master and r2_backup), f"--- R1 ---\n{o1}\n--- R2 ---\n{o2}"

    out = wait_until("VRRP R1=MASTER, R2=BACKUP", check_initial, timeout=30, interval=2.0)
    print(f"  [vrrp] Initial state:\n{out.strip()}")

    # Failover: disable VRRP on R1 and verify R2 takes over as MASTER
    R1.configure(["set service vrrp group LAN disable true"])

    def check_failover() -> tuple[bool, str]:
        o2 = R2.exec("show vrrp")
        r2_master = any("LAN" in line and " master " in f" {line.lower()} " for line in o2.splitlines())
        return r2_master, o2

    out2 = wait_until("VRRP failover R2=MASTER", check_failover, timeout=20, interval=1.5)
    print(f"  [vrrp] After failover (R2):\n{out2.strip()}")


def test_gre_overlay() -> None:
    """Verify GRE overlay tunnel between bramble-r1 and bramble-r2."""
    R1.configure([
        "delete interfaces ethernet eth1 address",
        "set interfaces ethernet eth1 address 10.99.0.1/30",
        "set firewall policy from lan to local default-action accept",
        "set interfaces tunnel tun0 encapsulation gre",
        "set interfaces tunnel tun0 local-ip 10.99.0.1",
        "set interfaces tunnel tun0 remote-ip 10.99.0.2",
        "set interfaces tunnel tun0 address 172.16.99.1/30",
        "set firewall zone lan interface tun0",
    ])
    R2.configure([
        "delete interfaces ethernet eth1 address",
        "set interfaces ethernet eth1 address 10.99.0.2/30",
        "set firewall policy from lan to local default-action accept",
        "set interfaces tunnel tun0 encapsulation gre",
        "set interfaces tunnel tun0 local-ip 10.99.0.2",
        "set interfaces tunnel tun0 remote-ip 10.99.0.1",
        "set interfaces tunnel tun0 address 172.16.99.2/30",
        "set firewall zone lan interface tun0",
    ])

    wait_until("underlay ping 10.99.0.2", lambda: R1.ping("10.99.0.2", count=2), timeout=20)
    wait_until("GRE overlay ping 172.16.99.2", lambda: R1.ping("172.16.99.2", count=3), timeout=25)


def test_ros_bgp() -> None:
    """Verify eBGP interop between Bramble (AS 65001) and MikroTik RouterOS 7 (AS 65002)."""
    R1.configure([
        "delete interfaces ethernet eth1 address",
        "set interfaces ethernet eth1 address 10.99.0.1/30",
        "set interfaces ethernet eth3 address 10.201.0.1/24",
        "set firewall zone lan interface eth3",
        "set firewall policy from lan to local default-action accept",
        "set routing bgp 65001 router-id 1.1.1.1",
        "set routing bgp 65001 network 10.201.0.0/24",
        "set routing bgp 65001 neighbor 10.99.0.2 remote-as 65002",
    ])
    ROS.exec(
        "/routing bgp connection remove [find]; "
        "/ip firewall address-list remove [find list=bgp-nets]; "
        "/interface bridge remove [find name=br-bgp]; "
        "/interface bridge add name=br-bgp; "
        "/ip address add address=10.99.0.2/30 interface=ether2; "
        "/ip address add address=10.202.0.1/24 interface=br-bgp; "
        "/ip firewall address-list add list=bgp-nets address=10.202.0.0/24; "
        "/routing bgp instance set [find name=bgp-default] as=65002 router-id=2.2.2.2; "
        "/routing bgp connection add name=to-bramble instance=bgp-default "
        "local.role=ebgp local.address=10.99.0.2 remote.address=10.99.0.1 remote.as=65001 "
        "connect=yes listen=yes output.network=bgp-nets"
    )

    def check_bgp() -> tuple[bool, str]:
        out = R1.exec("show bgp")
        return ("10.99.0.2" in out and "Established" in out), out

    bgp_out = wait_until("Bramble <-> RouterOS eBGP Established", check_bgp, timeout=60, interval=3.0)
    print(f"  [ros_bgp] r1 show bgp:\n{bgp_out.strip()}")

    wait_until("BGP route 10.202.0.0/24 on r1", lambda: ("10.202.0.0/24" in (o := R1.exec("show routes")), o), timeout=30)
    wait_until("ping r1 -> RouterOS 10.202.0.1", lambda: R1.ping("10.202.0.1", count=2), timeout=20)


def test_ros_ospf() -> None:
    """Verify OSPFv2 interop between Bramble (RID 1.1.1.1) and MikroTik RouterOS 7 (RID 2.2.2.2)."""
    R1.configure([
        "delete interfaces ethernet eth1 address",
        "set interfaces ethernet eth1 address 10.99.0.1/30",
        "set interfaces ethernet eth3 address 10.101.0.1/24",
        "set firewall zone lan interface eth3",
        "set firewall policy from lan to local default-action accept",
        "set routing ospf router-id 1.1.1.1",
        "set routing ospf passive-interface eth3",
        "set routing ospf area 0.0.0.0 network 10.99.0.0/30",
        "set routing ospf area 0.0.0.0 network 10.101.0.0/24",
    ])
    ROS.exec(
        "/routing ospf interface-template remove [find]; "
        "/routing ospf area remove [find]; "
        "/routing ospf instance remove [find]; "
        "/interface bridge remove [find name=br-stub]; "
        "/interface bridge add name=br-stub; "
        "/ip address add address=10.99.0.2/30 interface=ether2; "
        "/ip address add address=10.102.0.1/24 interface=br-stub; "
        "/routing ospf instance add name=ospf-v2 version=2 router-id=2.2.2.2; "
        "/routing ospf area add name=backbone area-id=0.0.0.0 instance=ospf-v2; "
        "/routing ospf interface-template add area=backbone interfaces=ether2 networks=10.99.0.0/30 type=broadcast; "
        "/routing ospf interface-template add area=backbone interfaces=br-stub networks=10.102.0.0/24 passive"
    )

    def check_ospf() -> tuple[bool, str]:
        out = R1.exec("show ospf")
        return ("2.2.2.2" in out and "Full" in out), out

    ospf_out = wait_until("Bramble <-> RouterOS OSPF Full", check_ospf, timeout=60, interval=3.0)
    print(f"  [ros_ospf] r1 show ospf:\n{ospf_out.strip()}")

    wait_until(
        "OSPF route 10.102.0.0/24 or 10.102.0.1/32 on r1",
        lambda: (
            ("10.102.0.0/24" in (o := R1.exec("show routes")) or "10.102.0.1/32" in o),
            o,
        ),
        timeout=30,
    )
    wait_until("ping r1 -> RouterOS 10.102.0.1", lambda: R1.ping("10.102.0.1", count=2), timeout=20)


def test_ros_vrrp() -> None:
    """Verify VRRP interop + failover between Bramble (prio 150) and RouterOS 7 (prio 100)."""
    R1.configure([
        "set interfaces ethernet eth3 address 10.88.0.2/24",
        "set firewall zone lan interface eth3",
        "set firewall policy from lan to local default-action accept",
        "set service vrrp group LAN interface eth3",
        "set service vrrp group LAN vrid 50",
        "set service vrrp group LAN priority 150",
        "set service vrrp group LAN advertise-interval 1",
        "set service vrrp group LAN virtual-address 10.88.0.1/24",
    ])
    ROS.exec(
        "/ip address add address=10.88.0.3/24 interface=ether4; "
        "/interface vrrp add name=vrrp1 interface=ether4 vrid=50 priority=100 version=2; "
        "/ip address add address=10.88.0.1/32 interface=vrrp1"
    )

    def check_initial() -> tuple[bool, str]:
        o1 = R1.exec("show vrrp")
        o2 = ROS.exec("/interface vrrp print")
        r1_master = any("LAN" in line and " master " in f" {line.lower()} " for line in o1.splitlines())
        ros_backup = " B " in o2 or "B " in o2
        return (r1_master and ros_backup), f"--- R1 ---\n{o1}\n--- ROS ---\n{o2}"

    out = wait_until("VRRP Bramble=MASTER, RouterOS=BACKUP", check_initial, timeout=30, interval=2.0)
    print(f"  [ros_vrrp] Initial state:\n{out.strip()}")

    R1.configure(["set service vrrp group LAN disable true"])

    def check_failover() -> tuple[bool, str]:
        o2 = ROS.exec("/interface vrrp print")
        return ("RM" in o2 or " M " in o2), o2

    out2 = wait_until("VRRP failover RouterOS=MASTER", check_failover, timeout=20, interval=1.5)
    print(f"  [ros_vrrp] After failover (ROS):\n{out2.strip()}")


def test_ros_gre() -> None:
    """Verify GRE overlay tunnel between Bramble and MikroTik RouterOS 7."""
    R1.configure([
        "delete interfaces ethernet eth1 address",
        "set interfaces ethernet eth1 address 10.99.0.1/30",
        "set firewall policy from lan to local default-action accept",
        "set interfaces tunnel tun0 encapsulation gre",
        "set interfaces tunnel tun0 local-ip 10.99.0.1",
        "set interfaces tunnel tun0 remote-ip 10.99.0.2",
        "set interfaces tunnel tun0 address 172.16.99.1/30",
        "set firewall zone lan interface tun0",
    ])
    ROS.exec(
        "/ip address add address=10.99.0.2/30 interface=ether2; "
        "/interface gre add name=gre1 local-address=10.99.0.2 remote-address=10.99.0.1; "
        "/ip address add address=172.16.99.2/30 interface=gre1"
    )

    wait_until("underlay ping r1 -> RouterOS 10.99.0.2", lambda: R1.ping("10.99.0.2", count=2), timeout=20)
    wait_until("GRE ping r1 -> RouterOS 172.16.99.2", lambda: R1.ping("172.16.99.2", count=3), timeout=25)


def test_client_vrrp() -> None:
    """Verify real LAN client connectivity to VRRP VIP before and after MASTER failover."""
    R1.configure([
        "set interfaces ethernet eth3 address 10.88.0.2/24",
        "set firewall zone lan interface eth3",
        "set firewall policy from lan to local default-action accept",
        "set service vrrp group LAN interface eth3",
        "set service vrrp group LAN vrid 50",
        "set service vrrp group LAN priority 150",
        "set service vrrp group LAN advertise-interval 1",
        "set service vrrp group LAN virtual-address 10.88.0.1/24",
    ])
    R2.configure([
        "set interfaces ethernet eth3 address 10.88.0.3/24",
        "set firewall zone lan interface eth3",
        "set firewall policy from lan to local default-action accept",
        "set service vrrp group LAN interface eth3",
        "set service vrrp group LAN vrid 50",
        "set service vrrp group LAN priority 100",
        "set service vrrp group LAN advertise-interval 1",
        "set service vrrp group LAN virtual-address 10.88.0.1/24",
    ])

    # Configure Debian Client enp0s8 on 10.88.0.50/24
    CLIENT.exec("ip link set enp0s8 up && ip addr replace 10.88.0.50/24 dev enp0s8")

    def check_vrrp_initial() -> tuple[bool, str]:
        o1 = R1.exec("show vrrp")
        o2 = R2.exec("show vrrp")
        ok = (
            any("LAN" in l and " master " in f" {l.lower()} " for l in o1.splitlines())
            and any("LAN" in l and " backup " in f" {l.lower()} " for l in o2.splitlines())
        )
        return ok, f"{o1}\n{o2}"

    wait_until("R1=MASTER, R2=BACKUP", check_vrrp_initial, timeout=30)
    wait_until("Debian Client ping VIP 10.88.0.1 (R1 master)", lambda: CLIENT.ping("10.88.0.1", count=2), timeout=20)

    # Trigger failover on R1
    R1.configure(["set service vrrp group LAN disable true"])

    def check_vrrp_failover() -> tuple[bool, str]:
        o2 = R2.exec("show vrrp")
        ok = any("LAN" in l and " master " in f" {l.lower()} " for l in o2.splitlines())
        return ok, o2

    wait_until("R2=MASTER after failover", check_vrrp_failover, timeout=20)
    # Flush ARP on client or let GARP update, then verify VIP stays reachable via R2
    wait_until("Debian Client ping VIP 10.88.0.1 (R2 master)", lambda: CLIENT.ping("10.88.0.1", count=2), timeout=20)


def test_client_dhcp_dns_nat() -> None:
    """Verify DHCP lease assignment, DNS forwarder + sinkhole, and LAN->WAN masquerade NAT."""
    R1.configure([
        "set interfaces ethernet eth3 address 10.77.0.1/24",
        "set firewall zone lan interface eth3",
        "set service dhcp-server network 10.77.0.0/24 range start 10.77.0.100",
        "set service dhcp-server network 10.77.0.0/24 range stop 10.77.0.150",
        "set service dhcp-server network 10.77.0.0/24 default-router 10.77.0.1",
        "set service dhcp-server network 10.77.0.0/24 dns-server 10.77.0.1",
        "set service dns-forwarder listen-address 10.77.0.1",
        "set service dns-forwarder block-domain blocked.test",
        "set nat source rule 20 outbound-interface eth0",
        "set nat source rule 20 source address 10.77.0.0/24",
        "set nat source rule 20 translation address masquerade",
    ])

    # Request a DHCP lease on Debian Client enp0s8 without clobbering enp0s3 mgmt route
    CLIENT.exec(
        "ip link set enp0s8 up; "
        "if command -v dhclient >/dev/null 2>&1; then dhclient -1 -v enp0s8; "
        "elif command -v dhcpcd >/dev/null 2>&1; then dhcpcd -1 -G enp0s8; "
        "else echo 'NO DHCP CLIENT'; exit 1; fi",
        timeout=30,
    )
    ip_out = CLIENT.exec("ip -4 -br addr show dev enp0s8").stdout.strip()
    print(f"  [dhcp] Debian Client enp0s8: {ip_out}")
    m = re.search(r"10\.77\.0\.(\d+)/24", ip_out)
    if not m or not (100 <= int(m.group(1)) <= 150):
        raise AssertionError(f"Expected DHCP IP in 10.77.0.100-150 on enp0s8, got: {ip_out}")

    # Verify Bramble sees the lease
    leases = R1.exec("show dhcp leases")
    print(f"  [dhcp] r1 show dhcp leases:\n{leases.strip()}")
    if f"10.77.0.{m.group(1)}" not in leases:
        raise AssertionError(f"Expected 10.77.0.{m.group(1)} in show dhcp leases:\n{leases}")

    # Verify DNS sinkhole (blocked.test -> 0.0.0.0)
    dig_blocked = CLIENT.exec("dig +short +time=3 +tries=2 @10.77.0.1 blocked.test").stdout.strip()
    print(f"  [dns] dig @10.77.0.1 blocked.test -> {dig_blocked!r}")
    if "0.0.0.0" not in dig_blocked:
        raise AssertionError(f"Expected DNS sinkhole 0.0.0.0 for blocked.test, got: {dig_blocked!r}")

    # Verify LAN -> WAN masquerade NAT by routing 10.50.0.0/24 (External-NAT WAN) via 10.77.0.1
    CLIENT.exec("ip route replace 10.50.0.0/24 via 10.77.0.1 dev enp0s8")
    wait_until("Debian Client NAT ping -> WAN gw 10.50.0.1", lambda: CLIENT.ping("10.50.0.1", count=2), timeout=20)


def _gen_wg_keys(router: BrambleRouter) -> tuple[str, str]:
    out = router.exec("generate wireguard keypair")
    priv = re.search(r"Private(?:\s+key)?:\s*([A-Za-z0-9+/=]{40,})", out, re.I)
    pub = re.search(r"Public(?:\s+key)?:\s*([A-Za-z0-9+/=]{40,})", out, re.I)
    if not priv or not pub:
        raise RuntimeError(f"Could not parse WireGuard keypair from {router.name}:\n{out}")
    return priv.group(1), pub.group(1)


def test_wireguard() -> None:
    """Verify WireGuard site-to-site tunnel keygen, handshake, and cross-tunnel ping."""
    r1_priv, r1_pub = _gen_wg_keys(R1)
    r2_priv, r2_pub = _gen_wg_keys(R2)

    R1.configure([
        "delete interfaces ethernet eth1 address",
        "set interfaces ethernet eth1 address 10.99.0.1/30",
        "set firewall policy from lan to local default-action accept",
        f"set interfaces wireguard wg0 private-key {r1_priv}",
        "set interfaces wireguard wg0 listen-port 51820",
        "set interfaces wireguard wg0 address 172.16.88.1/30",
        f"set interfaces wireguard wg0 peer r2 public-key {r2_pub}",
        "set interfaces wireguard wg0 peer r2 endpoint 10.99.0.2:51820",
        "set interfaces wireguard wg0 peer r2 allowed-ips 172.16.88.2/32",
        "set firewall zone lan interface wg0",
    ])
    R2.configure([
        "delete interfaces ethernet eth1 address",
        "set interfaces ethernet eth1 address 10.99.0.2/30",
        "set firewall policy from lan to local default-action accept",
        f"set interfaces wireguard wg0 private-key {r2_priv}",
        "set interfaces wireguard wg0 listen-port 51820",
        "set interfaces wireguard wg0 address 172.16.88.2/30",
        f"set interfaces wireguard wg0 peer r1 public-key {r1_pub}",
        "set interfaces wireguard wg0 peer r1 endpoint 10.99.0.1:51820",
        "set interfaces wireguard wg0 peer r1 allowed-ips 172.16.88.1/32",
        "set firewall zone lan interface wg0",
    ])

    wait_until("WireGuard underlay ping 10.99.0.2", lambda: R1.ping("10.99.0.2", count=2), timeout=20)
    wait_until("WireGuard tunnel ping 172.16.88.2", lambda: R1.ping("172.16.88.2", count=3), timeout=25)
    wg_out = R1.exec("show wireguard")
    print(f"  [wireguard] r1 show wireguard:\n{wg_out.strip()}")


def test_vlan() -> None:
    """Verify 802.1Q VLAN subinterfaces (vif 100 and vif 200) over bramble-p2p."""
    R1.configure([
        "delete interfaces ethernet eth1 address",
        "set interfaces ethernet eth1 vif 100 address 10.100.100.1/30",
        "set interfaces ethernet eth1 vif 200 address 10.200.200.1/30",
        "set firewall zone lan interface eth1.100",
        "set firewall zone lan interface eth1.200",
    ])
    R2.configure([
        "delete interfaces ethernet eth1 address",
        "set interfaces ethernet eth1 vif 100 address 10.100.100.2/30",
        "set interfaces ethernet eth1 vif 200 address 10.200.200.2/30",
        "set firewall zone lan interface eth1.100",
        "set firewall zone lan interface eth1.200",
    ])

    wait_until("VLAN 100 ping 10.100.100.2", lambda: R1.ping("10.100.100.2", count=2), timeout=20)
    wait_until("VLAN 200 ping 10.200.200.2", lambda: R1.ping("10.200.200.2", count=2), timeout=20)


def test_vxlan() -> None:
    """Verify VXLAN overlay tunnel (VNI 100) between bramble-r1 and bramble-r2."""
    R1.configure([
        "delete interfaces ethernet eth1 address",
        "set interfaces ethernet eth1 address 10.99.0.1/30",
        "set firewall policy from lan to local default-action accept",
        "set interfaces tunnel tun1 encapsulation vxlan",
        "set interfaces tunnel tun1 local-ip 10.99.0.1",
        "set interfaces tunnel tun1 remote-ip 10.99.0.2",
        "set interfaces tunnel tun1 vni 100",
        "set interfaces tunnel tun1 address 172.16.100.1/30",
        "set firewall zone lan interface tun1",
    ])
    R2.configure([
        "delete interfaces ethernet eth1 address",
        "set interfaces ethernet eth1 address 10.99.0.2/30",
        "set firewall policy from lan to local default-action accept",
        "set interfaces tunnel tun1 encapsulation vxlan",
        "set interfaces tunnel tun1 local-ip 10.99.0.2",
        "set interfaces tunnel tun1 remote-ip 10.99.0.1",
        "set interfaces tunnel tun1 vni 100",
        "set interfaces tunnel tun1 address 172.16.100.2/30",
        "set firewall zone lan interface tun1",
    ])

    wait_until("VXLAN underlay ping 10.99.0.2", lambda: R1.ping("10.99.0.2", count=2), timeout=20)
    wait_until("VXLAN overlay ping 172.16.100.2", lambda: R1.ping("172.16.100.2", count=3), timeout=25)


def test_rip() -> None:
    """Verify RIPv2 dynamic route exchange and cross-router reachability."""
    R1.configure([
        "delete interfaces ethernet eth1 address",
        "set interfaces ethernet eth1 address 10.99.0.1/30",
        "set interfaces ethernet eth3 address 10.111.0.1/24",
        "set firewall zone lan interface eth3",
        "set firewall policy from lan to local default-action accept",
        "set routing rip network 10.99.0.0/30",
        "set routing rip network 10.111.0.0/24",
        "set routing rip neighbor 10.99.0.2",
        "set routing rip passive-interface eth3",
        "set routing rip timers update 5",
    ])
    R2.configure([
        "delete interfaces ethernet eth1 address",
        "set interfaces ethernet eth1 address 10.99.0.2/30",
        "set interfaces ethernet eth3 address 10.112.0.1/24",
        "set firewall zone lan interface eth3",
        "set firewall policy from lan to local default-action accept",
        "set routing rip network 10.99.0.0/30",
        "set routing rip network 10.112.0.0/24",
        "set routing rip neighbor 10.99.0.1",
        "set routing rip passive-interface eth3",
        "set routing rip timers update 5",
    ])

    def check_route() -> tuple[bool, str]:
        out = R1.exec("show routes")
        return ("10.112.0.0/24" in out), out

    wait_until("RIPv2 route 10.112.0.0/24 on r1", check_route, timeout=45, interval=3.0)
    print(f"  [rip] r1 show rip:\n{R1.exec('show rip').strip()}")
    wait_until("ping r1 -> r2 RIP subnet 10.112.0.1", lambda: R1.ping("10.112.0.1", count=2), timeout=20)


def test_ipsec() -> None:
    """Verify site-to-site IPsec IKEv2 + ESP tunnel between bramble-r1 and bramble-r2."""
    common_groups = [
        "set vpn ipsec ike-group IKE-LAB key-exchange ikev2",
        "set vpn ipsec ike-group IKE-LAB proposal 1 encryption aes256",
        "set vpn ipsec ike-group IKE-LAB proposal 1 hash sha256",
        "set vpn ipsec ike-group IKE-LAB proposal 1 dh-group 19",
        "set vpn ipsec esp-group ESP-LAB proposal 1 encryption aes256",
        "set vpn ipsec esp-group ESP-LAB proposal 1 hash sha256",
    ]
    R1.configure([
        "delete interfaces ethernet eth1 address",
        "set interfaces ethernet eth1 address 10.99.0.1/30",
        "set interfaces ethernet eth3 address 10.121.0.1/24",
        "set firewall zone lan interface eth3",
        "set firewall policy from lan to local default-action accept",
        *common_groups,
        "set vpn ipsec site-to-site peer 10.99.0.2 local-address 10.99.0.1",
        "set vpn ipsec site-to-site peer 10.99.0.2 connection-type initiate",
        "set vpn ipsec site-to-site peer 10.99.0.2 ike-group IKE-LAB",
        "set vpn ipsec site-to-site peer 10.99.0.2 default-esp-group ESP-LAB",
        "set vpn ipsec site-to-site peer 10.99.0.2 authentication mode pre-shared-secret",
        "set vpn ipsec site-to-site peer 10.99.0.2 authentication pre-shared-secret BrambleLabSecret123",
        "set vpn ipsec site-to-site peer 10.99.0.2 tunnel 1 local prefix 10.121.0.0/24",
        "set vpn ipsec site-to-site peer 10.99.0.2 tunnel 1 remote prefix 10.122.0.0/24",
    ])
    R2.configure([
        "delete interfaces ethernet eth1 address",
        "set interfaces ethernet eth1 address 10.99.0.2/30",
        "set interfaces ethernet eth3 address 10.122.0.1/24",
        "set firewall zone lan interface eth3",
        "set firewall policy from lan to local default-action accept",
        *common_groups,
        "set vpn ipsec site-to-site peer 10.99.0.1 local-address 10.99.0.2",
        "set vpn ipsec site-to-site peer 10.99.0.1 connection-type respond",
        "set vpn ipsec site-to-site peer 10.99.0.1 ike-group IKE-LAB",
        "set vpn ipsec site-to-site peer 10.99.0.1 default-esp-group ESP-LAB",
        "set vpn ipsec site-to-site peer 10.99.0.1 authentication mode pre-shared-secret",
        "set vpn ipsec site-to-site peer 10.99.0.1 authentication pre-shared-secret BrambleLabSecret123",
        "set vpn ipsec site-to-site peer 10.99.0.1 tunnel 1 local prefix 10.122.0.0/24",
        "set vpn ipsec site-to-site peer 10.99.0.1 tunnel 1 remote prefix 10.121.0.0/24",
    ])

    def check_ipsec() -> tuple[bool, str]:
        out = R1.exec("show vpn ipsec")
        ok = any(
            "10.99.0.2" in line and ("established" in line.lower() or " up " in f" {line.lower()} ")
            for line in out.splitlines()
        )
        return ok, out

    ipsec_out = wait_until("IPsec IKEv2 SA established on r1", check_ipsec, timeout=45, interval=3.0)
    print(f"  [ipsec] r1 show vpn ipsec:\n{ipsec_out.strip()}")


def test_client_dnat() -> None:
    """Verify Destination NAT (port forwarding) from Debian Client through r1 to r2 TCP/22."""
    R1.configure([
        "delete interfaces ethernet eth1 address",
        "set interfaces ethernet eth1 address 10.99.0.1/30",
        "set interfaces ethernet eth3 address 10.77.0.1/24",
        "delete firewall zone lan interface eth1",
        "set firewall zone lan interface eth3",
        "set firewall zone dmz interface eth1",
        "set firewall policy from lan to dmz default-action accept",
        "set firewall policy from dmz to lan default-action accept",
        "set nat destination rule 10 inbound-interface eth3",
        "set nat destination rule 10 protocol tcp",
        "set nat destination rule 10 destination port 2222",
        "set nat destination rule 10 translation address 10.99.0.2",
        "set nat destination rule 10 translation port 22",
    ])
    R2.configure([
        "delete interfaces ethernet eth1 address",
        "set interfaces ethernet eth1 address 10.99.0.2/30",
        "set routing static route 10.77.0.0/24 next-hop 10.99.0.1",
    ])

    CLIENT.exec("ip link set enp0s8 up && ip addr replace 10.77.0.50/24 dev enp0s8")

    def check_dnat_banner() -> tuple[bool, str]:
        res = CLIENT.exec(
            "timeout 4 bash -c 'exec 3<>/dev/tcp/10.77.0.1/2222 && head -n 1 <&3'",
            timeout=10,
            check=False,
        )
        out = (res.stdout + res.stderr).strip()
        return ("SSH-2.0-" in out), out

    banner = wait_until("DNAT TCP/2222 -> r2 SSH banner", check_dnat_banner, timeout=25)
    print(f"  [dnat] Received r2 banner via r1 DNAT 10.77.0.1:2222 -> {banner!r}")


TESTS: dict[str, tuple[Callable[[], None], Callable[[], None]]] = {
    "smoke": (reset_pair, test_smoke_firewall),
    "ospf": (reset_pair, test_ospf),
    "bgp": (reset_pair, test_bgp),
    "rip": (reset_pair, test_rip),
    "vrrp": (reset_pair, test_vrrp),
    "gre": (reset_pair, test_gre_overlay),
    "wireguard": (reset_pair, test_wireguard),
    "ipsec": (reset_pair, test_ipsec),
    "vlan": (reset_pair, test_vlan),
    "vxlan": (reset_pair, test_vxlan),
    "client_vrrp": (reset_pair_with_client, test_client_vrrp),
    "client_dhcp_dns_nat": (reset_r1_with_client, test_client_dhcp_dns_nat),
    "client_dnat": (reset_pair_with_client, test_client_dnat),
    "ros_bgp": (reset_bramble_ros, test_ros_bgp),
    "ros_ospf": (reset_bramble_ros, test_ros_ospf),
    "ros_vrrp": (reset_bramble_ros, test_ros_vrrp),
    "ros_gre": (reset_bramble_ros, test_ros_gre),
}


def main() -> int:
    parser = argparse.ArgumentParser(description="Run automated Bramble VirtualBox tests")
    parser.add_argument(
        "tests",
        nargs="*",
        default=list(TESTS.keys()),
        help=f"Test names to run (default: all: {', '.join(TESTS.keys())})",
    )
    parser.add_argument("--keep-running", action="store_true", help="Leave VMs running after suite")
    args = parser.parse_args()

    for name in args.tests:
        if name not in TESTS:
            print(f"Unknown test: {name} (available: {', '.join(TESTS.keys())})", file=sys.stderr)
            return 2

    passed: list[str] = []
    failed: list[tuple[str, str]] = []

    try:
        for name in args.tests:
            print(f"\n=== TEST: {name} ===")
            t0 = time.time()
            try:
                reset_fn, test_fn = TESTS[name]
                reset_fn()
                test_fn()
                dt = time.time() - t0
                print(f"PASS: {name} ({dt:.1f}s)")
                passed.append(name)
            except Exception as exc:
                dt = time.time() - t0
                print(f"FAIL: {name} ({dt:.1f}s): {exc}")
                failed.append((name, str(exc)))
    finally:
        if not args.keep_running:
            print("\n[cleanup] Stopping test VMs...")
            stop_vm(R1.name, force=True)
            stop_vm(R2.name, force=True)
            stop_vm(ROS.name, force=True)
            stop_vm(CLIENT.name, force=True)

    print(f"\n=== SUMMARY: {len(passed)} passed, {len(failed)} failed ===")
    for name, err in failed:
        print(f"  FAIL {name}: {err}")
    return 0 if not failed else 1


if __name__ == "__main__":
    sys.exit(main())

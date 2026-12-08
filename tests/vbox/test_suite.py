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
import json
import re
import sys
import time
import urllib.error
import urllib.request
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


def reset_r1_only() -> None:
    print("  [reset] Restoring baseline snapshot on bramble-r1...")
    stop_vm(R2.name, force=True)
    stop_vm(ROS.name, force=True)
    stop_vm(CLIENT.name, force=True)
    restore_snapshot(R1.name, "baseline", start=True)
    R1.wait_ssh(timeout=90)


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


def test_ros_ripng() -> None:
    """Verify RIPng (RFC 2080) IPv6 interop between Bramble and MikroTik RouterOS 7."""
    R1.configure([
        "delete interfaces ethernet eth1 address",
        "set interfaces ethernet eth1 address fd00:99::1/64",
        "set interfaces ethernet eth3 address fd00:111::1/64",
        "set firewall zone lan interface eth3",
        "set firewall policy from lan to local default-action accept",
        "set routing ripng interface eth1",
        "set routing ripng network fd00:111::/64",
        "set routing ripng passive-interface eth3",
        "set routing ripng timers update 5",
    ])
    ROS.exec(
        "/routing rip interface-template remove [find]; "
        "/routing rip instance remove [find]; "
        "/interface bridge remove [find name=br-rip6]; "
        "/interface bridge add name=br-rip6; "
        "/ipv6 address add address=fd00:99::2/64 interface=ether2 advertise=no; "
        "/ipv6 address add address=fd00:112::1/64 interface=br-rip6 advertise=no; "
        "/routing rip instance add name=rip6 afi=ipv6 redistribute=connected; "
        "/routing rip interface-template add instance=rip6 interfaces=ether2"
    )

    def check_ripng() -> tuple[bool, str]:
        o = R1.exec("show ripng")
        return ("fd00:112::/64" in o), o

    out = wait_until("Bramble <-> RouterOS RIPng route fd00:112::/64", check_ripng, timeout=45, interval=3.0)
    print(f"  [ros_ripng] r1 show ripng:\n{out.strip()}")
    wait_until("IPv6 route fd00:112::/64 in r1 FIB", lambda: ("fd00:112::/64" in (o := R1.exec("show routes")), o), timeout=20)


def test_ros_mpls_ldp() -> None:
    """Verify MPLS / LDP (RFC 5036) discovery interop between Bramble and MikroTik RouterOS 7."""
    R1.configure([
        "delete interfaces ethernet eth1 address",
        "set interfaces ethernet eth1 address 10.99.0.1/30",
        "set firewall policy from lan to local default-action accept",
        "set routing mpls enable true",
        "set routing mpls interface eth1",
        "set routing mpls ldp enable true",
        "set routing mpls ldp router-id 1.1.1.1",
        "set routing mpls ldp transport-address 10.99.0.1",
    ])
    ROS.exec(
        "/mpls ldp interface remove [find]; "
        "/mpls ldp remove [find]; "
        "/ip address add address=10.99.0.2/30 interface=ether2; "
        "/mpls ldp add lsr-id=2.2.2.2 transport-addresses=10.99.0.2 disabled=no; "
        "/mpls ldp interface add interface=ether2 transport-addresses=10.99.0.2 disabled=no"
    )

    def check_ldp() -> tuple[bool, str]:
        o1 = R1.exec("show mpls")
        o2 = ROS.exec("/mpls ldp neighbor print", check=False)
        ok = ("2.2.2.2" in o1)
        return ok, f"--- R1 ---\n{o1}\n--- ROS ---\n{o2}"

    out = wait_until("Bramble <-> RouterOS LDP peer 2.2.2.2 discovered", check_ldp, timeout=40, interval=3.0)
    print(f"  [ros_mpls_ldp]\n{out.strip()}")


def test_ros_ospfv3() -> None:
    """Verify OSPFv3 (RFC 5340) IPv6 interop between Bramble and MikroTik RouterOS 7."""
    R1.configure([
        "delete interfaces ethernet eth1 address",
        "set interfaces ethernet eth1 address fd00:99::1/64",
        "set interfaces ethernet eth3 address fd00:101::1/64",
        "set firewall zone lan interface eth3",
        "set firewall policy from lan to local default-action accept",
        "set routing ospfv3 router-id 1.1.1.1",
        "set routing ospfv3 area 0.0.0.0 interface eth1",
        "set routing ospfv3 passive-interface eth3",
    ])
    ROS.exec(
        "/routing ospf interface-template remove [find]; "
        "/routing ospf area remove [find]; "
        "/routing ospf instance remove [find]; "
        "/interface bridge remove [find name=br-v6]; "
        "/interface bridge add name=br-v6; "
        "/ipv6 address add address=fd00:99::2/64 interface=ether2 advertise=no; "
        "/ipv6 address add address=fd00:102::1/64 interface=br-v6 advertise=no; "
        "/routing ospf instance add name=ospf-v3 version=3 router-id=2.2.2.2; "
        "/routing ospf area add name=backbone-v3 area-id=0.0.0.0 instance=ospf-v3; "
        "/routing ospf interface-template add area=backbone-v3 interfaces=ether2 type=broadcast; "
        "/routing ospf interface-template add area=backbone-v3 interfaces=br-v6 passive"
    )

    def check_v3() -> tuple[bool, str]:
        o1 = R1.exec("show ospfv3")
        o2 = ROS.exec("/routing ospf neighbor print", check=False)
        return ("2.2.2.2" in o1 and "Full" in o1), f"--- R1 ---\n{o1}\n--- ROS ---\n{o2}"

    out = wait_until("Bramble <-> RouterOS OSPFv3 Full adjacency", check_v3, timeout=70, interval=3.0)
    print(f"  [ros_ospfv3]\n{out.strip()}")


def test_ros_bfd() -> None:
    """Verify BFD (RFC 5880) + eBGP interop between Bramble and MikroTik RouterOS 7."""
    R1.configure([
        "delete interfaces ethernet eth1 address",
        "set interfaces ethernet eth1 address 10.99.0.1/30",
        "set firewall policy from lan to local default-action accept",
        "set routing bfd peer 10.99.0.2 min-tx 300",
        "set routing bfd peer 10.99.0.2 min-rx 300",
        "set routing bfd peer 10.99.0.2 multiplier 3",
        "set routing bgp 65001 router-id 1.1.1.1",
        "set routing bgp 65001 neighbor 10.99.0.2 remote-as 65002",
        "set routing bgp 65001 neighbor 10.99.0.2 bfd enable",
    ])
    ROS.exec(
        "/routing bfd configuration remove [find]; "
        "/routing bgp connection remove [find]; "
        "/ip address add address=10.99.0.2/30 interface=ether2; "
        "/routing bfd configuration add interfaces=ether2 min-rx=300ms min-tx=300ms multiplier=3; "
        "/routing bgp instance set [find name=bgp-default] as=65002 router-id=2.2.2.2; "
        "/routing bgp connection add name=to-bramble instance=bgp-default "
        "local.role=ebgp local.address=10.99.0.2 remote.address=10.99.0.1 remote.as=65001 "
        "use-bfd=yes connect=yes listen=yes"
    )

    def check_bfd() -> tuple[bool, str]:
        o1 = R1.exec("show bfd")
        o2 = ROS.exec("/routing bfd session print", check=False)
        ok = any("10.99.0.2" in l and "up" in l.lower() for l in o1.splitlines())
        return ok, f"--- R1 ---\n{o1}\n--- ROS ---\n{o2}"

    out = wait_until("Bramble <-> RouterOS BFD Up", check_bfd, timeout=45, interval=3.0)
    print(f"  [ros_bfd]\n{out.strip()}")


def test_ros_vxlan() -> None:
    """Verify VXLAN (RFC 7348, VNI 100) overlay tunnel between Bramble and MikroTik RouterOS 7."""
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
    ROS.exec(
        "/interface vxlan vteps remove [find]; "
        "/interface vxlan remove [find]; "
        "/ip address add address=10.99.0.2/30 interface=ether2; "
        "/interface vxlan add name=vxlan100 vni=100 port=4789 vteps-ip-version=ipv4; "
        "/interface vxlan vteps add interface=vxlan100 remote-ip=10.99.0.1; "
        "/ip address add address=172.16.100.2/30 interface=vxlan100"
    )

    wait_until("VXLAN underlay ping r1 -> RouterOS 10.99.0.2", lambda: R1.ping("10.99.0.2", count=2), timeout=20)
    wait_until("VXLAN overlay ping r1 -> RouterOS 172.16.100.2", lambda: R1.ping("172.16.100.2", count=3), timeout=25)


def test_ros_wireguard() -> None:
    """Verify WireGuard site-to-site interop between Bramble and MikroTik RouterOS 7."""
    r1_priv, r1_pub = _gen_wg_keys(R1)
    ROS.exec(
        "/interface wireguard peers remove [find]; "
        "/interface wireguard remove [find]; "
        "/ip address add address=10.99.0.2/30 interface=ether2; "
        "/interface wireguard add name=wg0 listen-port=51820; "
        "/ip address add address=172.16.88.2/30 interface=wg0; "
        f'/interface wireguard peers add interface=wg0 public-key="{r1_pub}" '
        "endpoint-address=10.99.0.1 endpoint-port=51820 allowed-address=172.16.88.1/32"
    )
    ros_wg_info = ROS.exec("/interface wireguard print detail")
    m = re.search(r'public-key="([A-Za-z0-9+/=]{40,})"', ros_wg_info)
    if not m:
        raise RuntimeError(f"Could not parse RouterOS WireGuard public key:\n{ros_wg_info}")
    ros_pub = m.group(1)

    R1.configure([
        "delete interfaces ethernet eth1 address",
        "set interfaces ethernet eth1 address 10.99.0.1/30",
        "set firewall policy from lan to local default-action accept",
        f"set interfaces wireguard wg0 private-key {r1_priv}",
        "set interfaces wireguard wg0 listen-port 51820",
        "set interfaces wireguard wg0 address 172.16.88.1/30",
        f"set interfaces wireguard wg0 peer ros public-key {ros_pub}",
        "set interfaces wireguard wg0 peer ros endpoint 10.99.0.2:51820",
        "set interfaces wireguard wg0 peer ros allowed-ips 172.16.88.2/32",
        "set firewall zone lan interface wg0",
    ])

    wait_until("WireGuard underlay ping r1 -> RouterOS 10.99.0.2", lambda: R1.ping("10.99.0.2", count=2), timeout=20)
    wait_until("WireGuard tunnel ping r1 -> RouterOS 172.16.88.2", lambda: R1.ping("172.16.88.2", count=3), timeout=25)
    print(f"  [ros_wireguard] r1 show wireguard:\n{R1.exec('show wireguard').strip()}")


def test_frr_isis() -> None:
    """Verify IS-IS (ISO/IEC 10589) third-party interop between Bramble (eth3) and FRR isisd (enp0s8)."""
    R1.configure([
        "set interfaces ethernet eth3 address 10.88.0.1/24",
        "set firewall zone lan interface eth3",
        "set firewall policy from lan to local default-action accept",
        "set routing isis enable true",
        "set routing isis net 49.0001.0000.0000.0001.00",
        "set routing isis level level-1-2",
        "set routing isis multi-topology true",
        "set routing isis interface eth3 metric 10",
    ])
    CLIENT.exec(
        "ip link set enp0s8 up && ip addr replace 10.88.0.2/24 dev enp0s8 && "
        "ip addr replace 10.188.0.1/24 dev lo && "
        "sed -i 's/^isisd=no/isisd=yes/' /etc/frr/daemons && "
        "cat > /etc/frr/frr.conf <<'EOF'\n"
        "frr defaults traditional\n"
        "hostname frr-lab\n"
        "interface enp0s8\n"
        " ip router isis LAB\n"
        " isis circuit-type level-1-2\n"
        "!\n"
        "interface lo\n"
        " ip router isis LAB\n"
        " isis passive\n"
        "!\n"
        "router isis LAB\n"
        " net 49.0001.0000.0000.0002.00\n"
        " is-type level-1-2\n"
        " metric-style wide\n"
        "!\n"
        "EOF\n"
        "chown frr:frr /etc/frr/frr.conf && systemctl restart frr"
    )

    def check_isis() -> tuple[bool, str]:
        o1 = R1.exec("show isis")
        o2 = CLIENT.exec('vtysh -c "show isis neighbor"', check=False).stdout
        ok = ("0000.0000.0002" in o1 and "up" in o1.lower()) and ("Up" in o2)
        return ok, f"--- BRAMBLE ---\n{o1}\n--- FRR ---\n{o2}"

    out = wait_until("Bramble <-> FRR IS-IS adjacency Up on both sides", check_isis, timeout=50, interval=3.0)
    print(f"  [frr_isis]\n{out.strip()}")


def test_frr_babel() -> None:
    """Verify Babel (RFC 8966) third-party interop between Bramble (eth3) and FRR babeld (enp0s8)."""
    R1.configure([
        "set interfaces ethernet eth3 address 10.88.0.1/24",
        "set interfaces ethernet eth3 address fd00:88::1/64",
        "set firewall zone lan interface eth3",
        "set firewall policy from lan to local default-action accept",
        "set routing babel enable true",
        "set routing babel redistribute-connected true",
        "set routing babel ipv4-via-ipv6 true",
        "set routing babel interface eth3 wired true",
        "set routing babel interface eth3 hello-interval-ms 1000",
        "set routing babel interface eth3 update-interval-ms 4000",
    ])
    CLIENT.exec(
        "ip link set enp0s8 up && ip addr replace 10.88.0.2/24 dev enp0s8 && "
        "ip -6 addr replace fd00:88::2/64 dev enp0s8 && "
        "ip addr replace 10.188.0.1/24 dev lo && "
        "sed -i 's/^babeld=no/babeld=yes/' /etc/frr/daemons && "
        "cat > /etc/frr/frr.conf <<'EOF'\n"
        "frr defaults traditional\n"
        "hostname frr-lab\n"
        "interface enp0s8\n"
        " babel wired\n"
        " babel hello-interval 1000\n"
        " babel update-interval 4000\n"
        "!\n"
        "router babel\n"
        " network enp0s8\n"
        " redistribute ipv4 connected\n"
        "!\n"
        "EOF\n"
        "chown frr:frr /etc/frr/frr.conf && systemctl restart frr"
    )

    def check_babel() -> tuple[bool, str]:
        o1 = R1.exec("show babel")
        o2 = CLIENT.exec('vtysh -c "show babel neighbor"', check=False).stdout
        ok = ("fe80::" in o1) and ("fe80::" in o2)
        return ok, f"--- BRAMBLE ---\n{o1}\n--- FRR ---\n{o2}"

    out = wait_until("Bramble <-> FRR Babel neighbors on both sides", check_babel, timeout=45, interval=3.0)
    print(f"  [frr_babel]\n{out.strip()}")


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


def _http_json(
    url: str,
    *,
    method: str = "GET",
    body: dict | None = None,
    token: str | None = None,
) -> tuple[int, str]:
    data = json.dumps(body).encode("utf-8") if body is not None else None
    headers = {"Content-Type": "application/json"}
    if token:
        headers["Authorization"] = f"Bearer {token}"
    req = urllib.request.Request(url, data=data, headers=headers, method=method)
    try:
        with urllib.request.urlopen(req, timeout=10) as resp:
            return resp.status, resp.read().decode("utf-8", errors="replace")
    except urllib.error.HTTPError as e:
        return e.code, e.read().decode("utf-8", errors="replace")


def test_api_rbac_redaction() -> None:
    """Verify REST API login, secret redaction in GET /api/v1/config, viewer 403, and last-admin guard."""
    priv_key, _ = _gen_wg_keys(R1)
    R1.configure([
        "set service api enable true",
        "set service api listen-address 10.100.0.11",
        "set service api port 8080",
        "set firewall policy from lan to local rule 15 action accept",
        "set firewall policy from lan to local rule 15 protocol tcp",
        "set firewall policy from lan to local rule 15 destination port 8080",
        "set system login user viewer password viewerpass",
        "set system login user viewer level read-only",
        f"set interfaces wireguard wg0 private-key {priv_key}",
        "set interfaces wireguard wg0 address 172.16.77.1/30",
    ])

    base = "http://10.100.0.11:8080"

    def login_admin() -> tuple[bool, str]:
        try:
            code, text = _http_json(
                f"{base}/api/v1/auth/login",
                method="POST",
                body={"username": "admin", "password": "bramble"},
            )
            return (code == 200 and "token" in text), f"{code}: {text}"
        except Exception as exc:
            return False, str(exc)

    login_out = wait_until("API admin login", login_admin, timeout=25)
    admin_token = json.loads(login_out.split(": ", 1)[1])["token"]

    # 1. Verify GET /api/v1/config redacts secrets (no WireGuard private key, no password hash)
    code, cfg_text = _http_json(f"{base}/api/v1/config", token=admin_token)
    if code != 200:
        raise AssertionError(f"GET /api/v1/config failed ({code}): {cfg_text}")
    if priv_key in cfg_text:
        raise AssertionError("WireGuard private key leaked in GET /api/v1/config!")
    if "$argon2" in cfg_text or "$6$" in cfg_text:
        raise AssertionError("Password hash leaked in GET /api/v1/config!")

    # 2. Verify viewer login succeeds and write API returns 403
    code, v_text = _http_json(
        f"{base}/api/v1/auth/login",
        method="POST",
        body={"username": "viewer", "password": "viewerpass"},
    )
    if code != 200:
        raise AssertionError(f"Viewer login failed ({code}): {v_text}")
    viewer_token = json.loads(v_text)["token"]

    code, set_text = _http_json(
        f"{base}/api/v1/config/set",
        method="POST",
        body={"path": ["system", "host-name", "pwned"]},
        token=viewer_token,
    )
    if code != 403:
        raise AssertionError(f"Expected HTTP 403 for viewer POST /api/v1/config/set, got {code}: {set_text}")

    # 3. Verify last-admin guard rejects demoting the only admin
    try:
        R1.configure(["set system login user admin level read-only"])
    except RuntimeError as exc:
        print(f"  [rbac] Last-admin guard rejected demotion as expected: {str(exc).splitlines()[0]}")
    else:
        raise AssertionError("Expected last-admin guard to reject demoting `admin` to read-only!")


def test_vti() -> None:
    """Verify VTI overlay tunnel interface creation and addressing on both routers."""
    R1.configure([
        "delete interfaces ethernet eth1 address",
        "set interfaces ethernet eth1 address 10.99.0.1/30",
        "set firewall policy from lan to local default-action accept",
        "set interfaces tunnel vti0 encapsulation vti",
        "set interfaces tunnel vti0 local-ip 10.99.0.1",
        "set interfaces tunnel vti0 remote-ip 10.99.0.2",
        "set interfaces tunnel vti0 key 42",
        "set interfaces tunnel vti0 address 172.16.98.1/30",
        "set firewall zone lan interface vti0",
    ])
    R2.configure([
        "delete interfaces ethernet eth1 address",
        "set interfaces ethernet eth1 address 10.99.0.2/30",
        "set firewall policy from lan to local default-action accept",
        "set interfaces tunnel vti0 encapsulation vti",
        "set interfaces tunnel vti0 local-ip 10.99.0.2",
        "set interfaces tunnel vti0 remote-ip 10.99.0.1",
        "set interfaces tunnel vti0 key 42",
        "set interfaces tunnel vti0 address 172.16.98.2/30",
        "set firewall zone lan interface vti0",
    ])
    out1 = R1.exec("show interfaces")
    out2 = R2.exec("show interfaces")
    if "vti0" not in out1 or "172.16.98.1/30" not in out1:
        raise AssertionError(f"vti0 not up on r1:\n{out1}")
    if "vti0" not in out2 or "172.16.98.2/30" not in out2:
        raise AssertionError(f"vti0 not up on r2:\n{out2}")


def test_bridge() -> None:
    """Verify Layer-2 bridge (br0 with STP) bridging eth1 (bramble-p2p) and eth3 (bramble-lan)."""
    R1.configure([
        "delete interfaces ethernet eth1 address",
        "delete firewall zone lan interface eth1",
        "set interfaces bridge br0 stp true",
        "set interfaces bridge br0 member eth1",
        "set interfaces bridge br0 member eth3",
        "set interfaces bridge br0 address 10.66.0.1/24",
        "set firewall zone lan interface br0",
    ])
    R2.configure([
        "delete interfaces ethernet eth1 address",
        "set interfaces ethernet eth1 address 10.66.0.2/24",
    ])
    CLIENT.exec("ip link set enp0s8 up && ip addr replace 10.66.0.50/24 dev enp0s8")

    # Wait for STP forwarding (~15-35s) and verify L2 bridged ping from Debian Client -> bramble-r2
    wait_until("L2 bridged ping Debian Client -> r1 br0 10.66.0.1", lambda: CLIENT.ping("10.66.0.1", count=2), timeout=45)
    wait_until("L2 bridged ping r2 -> r1 br0 10.66.0.1", lambda: R2.ping("10.66.0.1", count=2), timeout=45)
    wait_until("L2 bridged ping Debian Client -> r2 eth1 10.66.0.2", lambda: CLIENT.ping("10.66.0.2", count=2), timeout=45)


def test_client_hairpin_nat() -> None:
    """Verify Hairpin NAT: Debian Client (LAN) reaches its own TCP/22 via r1's WAN IP:2222."""
    R1.configure([
        "delete interfaces ethernet eth1 address",
        "delete firewall zone lan interface eth1",
        "set interfaces ethernet eth1 address 10.99.0.1/30",
        "set firewall zone wan interface eth1",
        "set interfaces ethernet eth3 address 10.77.0.1/24",
        "set firewall zone lan interface eth3",
        "set firewall policy from lan to lan default-action accept",
        "set nat destination rule 10 inbound-interface eth1",
        "set nat destination rule 10 protocol tcp",
        "set nat destination rule 10 destination port 2222",
        "set nat destination rule 10 translation address 10.77.0.50",
        "set nat destination rule 10 translation port 22",
        "set nat destination rule 10 hairpin true",
    ])
    CLIENT.exec(
        "ip link set enp0s8 up && ip addr replace 10.77.0.50/24 dev enp0s8 && "
        "ip route replace 10.99.0.0/30 via 10.77.0.1 dev enp0s8"
    )

    def check_hairpin() -> tuple[bool, str]:
        res = CLIENT.exec(
            "timeout 4 bash -c 'exec 3<>/dev/tcp/10.99.0.1/2222 && head -n 1 <&3'",
            timeout=10,
            check=False,
        )
        out = (res.stdout + res.stderr).strip()
        return ("SSH-2.0-" in out), out

    banner = wait_until("Hairpin NAT TCP/2222 -> Debian Client SSH banner", check_hairpin, timeout=25)
    print(f"  [hairpin] Received own SSH banner via r1 WAN IP 10.99.0.1:2222 -> {banner!r}")


def test_lab5_multiwan_pbr() -> None:
    """Lab 5: Dual-WAN failover, Netwatch ICMP probe, and Policy-Based Routing (PBR table 100)."""
    # Configure r2 first so WAN2 probe target 10.99.0.2 is immediately reachable
    R2.configure([
        "delete interfaces ethernet eth1 address",
        "set interfaces ethernet eth1 address 10.99.0.2/30",
        "set interfaces ethernet eth3 address 10.222.0.1/24",
        "set firewall zone lan interface eth3",
        "set routing static route 10.77.0.0/24 next-hop 10.99.0.1",
    ])
    R1.configure([
        "delete interfaces ethernet eth1 address",
        "delete firewall zone lan interface eth1",
        "set interfaces ethernet eth1 address 10.99.0.1/30",
        "set firewall zone wan interface eth1",
        "set interfaces ethernet eth3 address 10.77.0.1/24",
        "set firewall zone lan interface eth3",
        "set routing wan-failover enable true",
        "set routing wan-failover interface eth0 priority 10",
        "set routing wan-failover interface eth0 next-hop 10.50.0.1",
        "set routing wan-failover interface eth0 probe-mode tcp",
        "set routing wan-failover interface eth0 probe-port 443",
        "set routing wan-failover interface eth0 probe-target 1.1.1.1",
        "set routing wan-failover interface eth0 interval 2",
        "set routing wan-failover interface eth0 rise-count 1",
        "set routing wan-failover interface eth0 fall-count 3",
        "set routing wan-failover interface eth1 priority 20",
        "set routing wan-failover interface eth1 next-hop 10.99.0.2",
        "set routing wan-failover interface eth1 probe-mode icmp",
        "set routing wan-failover interface eth1 probe-target 10.99.0.2",
        "set routing wan-failover interface eth1 interval 2",
        "set routing wan-failover interface eth1 rise-count 1",
        "set routing wan-failover interface eth1 fall-count 3",
        "set service netwatch host 10.99.0.2 mode icmp",
        "set service netwatch host 10.99.0.2 interval 2",
        "set routing table 100 route 10.222.0.0/24 next-hop 10.99.0.2",
        "set routing policy rule 10 source 10.77.0.50/32",
        "set routing policy rule 10 inbound-interface eth3",
        "set routing policy rule 10 table 100",
    ])
    CLIENT.exec(
        "ip link set enp0s8 up && ip addr replace 10.77.0.50/24 dev enp0s8 && "
        "ip route replace 10.222.0.0/24 via 10.77.0.1 dev enp0s8"
    )

    def check_wf() -> tuple[bool, str]:
        o = R1.exec("show wan-failover")
        return ("eth0" in o and "eth1" in o and "up" in o.lower()), o

    wf = wait_until("show wan-failover reports eth0 & eth1 up", check_wf, timeout=30)
    print(f"  [lab5] show wan-failover:\n{wf.strip()}")

    def check_nw() -> tuple[bool, str]:
        o = R1.exec("show netwatch")
        return ("10.99.0.2" in o and "up" in o.lower()), o

    nw = wait_until("show netwatch reports 10.99.0.2 up", check_nw, timeout=25)
    print(f"  [lab5] show netwatch:\n{nw.strip()}")

    wait_until("PBR table 100 ping Debian Client -> 10.222.0.1", lambda: CLIENT.ping("10.222.0.1", count=2), timeout=25)


def test_lab6_bfd_bgp_policy_ospfv3() -> None:
    """Lab 6: BFD liveness, BGP prefix-list/route-map filtering, and OSPFv3 (IPv6)."""
    R1.configure([
        "delete interfaces ethernet eth1 address",
        "set interfaces ethernet eth1 address 10.99.0.1/30",
        "set interfaces ethernet eth1 address fd00:99::1/64",
        "set interfaces ethernet eth3 address 10.201.0.1/24",
        "set interfaces ethernet eth3 address fd00:101::1/64",
        "set firewall zone lan interface eth3",
        "set firewall policy from lan to local default-action accept",
        "set routing bfd peer 10.99.0.2 min-tx 300",
        "set routing bfd peer 10.99.0.2 min-rx 300",
        "set routing bfd peer 10.99.0.2 multiplier 3",
        "set routing prefix-list ALLOW-202 rule 10 action permit",
        "set routing prefix-list ALLOW-202 rule 10 prefix 10.202.0.0/24",
        "set routing route-map IN-R2 rule 10 action permit",
        "set routing route-map IN-R2 rule 10 match prefix-list ALLOW-202",
        "set routing route-map IN-R2 rule 10 set local-preference 200",
        "set routing bgp 65001 router-id 1.1.1.1",
        "set routing bgp 65001 network 10.201.0.0/24",
        "set routing bgp 65001 neighbor 10.99.0.2 remote-as 65002",
        "set routing bgp 65001 neighbor 10.99.0.2 bfd enable",
        "set routing bgp 65001 neighbor 10.99.0.2 route-map-in IN-R2",
        "set routing ospfv3 router-id 1.1.1.1",
        "set routing ospfv3 area 0.0.0.0 interface eth1",
        "set routing ospfv3 passive-interface eth3",
    ])
    R2.configure([
        "delete interfaces ethernet eth1 address",
        "set interfaces ethernet eth1 address 10.99.0.2/30",
        "set interfaces ethernet eth1 address fd00:99::2/64",
        "set interfaces ethernet eth3 address 10.202.0.1/24",
        "set interfaces ethernet eth3 address 10.203.0.1/24",
        "set interfaces ethernet eth3 address fd00:102::1/64",
        "set firewall zone lan interface eth3",
        "set firewall policy from lan to local default-action accept",
        "set routing bfd peer 10.99.0.1 min-tx 300",
        "set routing bfd peer 10.99.0.1 min-rx 300",
        "set routing bfd peer 10.99.0.1 multiplier 3",
        "set routing bgp 65002 router-id 2.2.2.2",
        "set routing bgp 65002 network 10.202.0.0/24",
        "set routing bgp 65002 network 10.203.0.0/24",
        "set routing bgp 65002 neighbor 10.99.0.1 remote-as 65001",
        "set routing bgp 65002 neighbor 10.99.0.1 bfd enable",
        "set routing ospfv3 router-id 2.2.2.2",
        "set routing ospfv3 area 0.0.0.0 interface eth1",
        "set routing ospfv3 passive-interface eth3",
    ])

    def check_bfd() -> tuple[bool, str]:
        o = R1.exec("show bfd")
        return any("10.99.0.2" in l and "up" in l.lower() for l in o.splitlines()), o

    bfd_out = wait_until("BFD session Up with 10.99.0.2", check_bfd, timeout=30)
    print(f"  [lab6] show bfd:\n{bfd_out.strip()}")

    def check_bgp() -> tuple[bool, str]:
        o = R1.exec("show bgp")
        return ("10.99.0.2" in o and "Established" in o), o

    wait_until("BGP Established with route-map", check_bgp, timeout=45)

    def check_routes() -> tuple[bool, str]:
        o = R1.exec("show routes")
        return ("10.202.0.0/24" in o), o

    rt = wait_until("Permitted prefix 10.202.0.0/24 installed", check_routes, timeout=30)
    if "10.203.0.0/24" in rt:
        raise AssertionError(f"Expected 10.203.0.0/24 to be filtered by ALLOW-202 prefix-list:\n{rt}")
    print("  [lab6] Prefix-list ALLOW-202 verified (10.202.0.0/24 accepted, 10.203.0.0/24 filtered).")

    def check_ospfv3() -> tuple[bool, str]:
        o = R1.exec("show ospfv3")
        return ("2.2.2.2" in o and "Full" in o), o

    v3 = wait_until("OSPFv3 Full adjacency with 2.2.2.2", check_ospfv3, timeout=65, interval=3.0)
    print(f"  [lab6] show ospfv3:\n{v3.strip()}")


def test_lab7_firewall_groups_security() -> None:
    """Lab 7: Address/port groups, security hardening flags, invalid-group refusals, and stats."""
    R1.configure([
        "delete interfaces ethernet eth1 address",
        "set interfaces ethernet eth1 address 10.99.0.1/30",
    ])
    R2.configure([
        "delete interfaces ethernet eth1 address",
        "set interfaces ethernet eth1 address 10.99.0.2/30",
        "set firewall flowtable-offload software",
        "set firewall syn-flood-protection enable",
        "set firewall wan-bogon-protection enable",
        "set firewall group address-group blocked_peers address 10.99.0.1/32",
        "set firewall group port-group mgmt_ports port 22",
        "set firewall policy from lan to local rule 5 action drop",
        "set firewall policy from lan to local rule 5 protocol icmp",
        "set firewall policy from lan to local rule 5 source address @blocked_peers",
    ])

    ok, out = R1.ping("10.99.0.2", count=2)
    if ok:
        raise AssertionError(f"Expected @blocked_peers rule 5 to drop ICMP, but ping succeeded:\n{out}")

    R2.configure(["delete firewall policy from lan to local rule 5"])
    wait_until("ICMP recovers after deleting @blocked_peers rule", lambda: R1.ping("10.99.0.2", count=2), timeout=15)

    # Verify undefined group is rejected at commit
    try:
        R2.configure([
            "set firewall policy from lan to local rule 6 action drop",
            "set firewall policy from lan to local rule 6 source address @nosuchgroup",
        ])
    except RuntimeError as exc:
        print(f"  [lab7] Undefined group rejected as expected: {str(exc).splitlines()[0]}")
    else:
        raise AssertionError("Expected undefined group @nosuchgroup to fail commit!")

    # Verify nested address-group is rejected at commit
    try:
        R2.configure(["set firewall group address-group outer address @blocked_peers"])
    except RuntimeError as exc:
        print(f"  [lab7] Nested group rejected as expected: {str(exc).splitlines()[0]}")
    else:
        raise AssertionError("Expected nested address-group to fail commit!")

    stats = R2.exec("show firewall statistics")
    if not stats.strip():
        raise AssertionError("show firewall statistics returned empty output")


def test_lab8_ipv6_qos_telemetry() -> None:
    """Lab 8: IPv6 RA addressing, SQM/CAKE + per-host HTB QoS, Prometheus /metrics, and SNMP."""
    R1.configure([
        "set interfaces ethernet eth3 address fd00:77::1/64",
        "set interfaces ethernet eth3 address 10.77.0.1/24",
        "set firewall zone lan interface eth3",
        "set firewall policy from lan to local default-action accept",
        "set routing ipv6 ra eth3 prefix fd00:77::/64",
        "set service qos interface eth0 download 500",
        "set service qos interface eth0 upload 100",
        "set service qos interface eth0 overhead 18",
        "set service qos interface eth0 host 10.77.0.50 download 50",
        "set service qos interface eth0 host 10.77.0.50 ceil-download 100",
        "set service qos interface eth0 host 10.77.0.50 upload 20",
        "set service metrics enable true",
        "set service metrics listen-address 10.100.0.11",
        "set service metrics port 9100",
        "set service snmp port 161",
        "set service snmp community public",
    ])

    qos_out = R1.exec("show qos")
    print(f"  [lab8] show qos:\n{qos_out.strip()}")
    if "eth0" not in qos_out:
        raise AssertionError(f"Expected eth0 in show qos:\n{qos_out}")

    # Verify Prometheus /metrics endpoint live over HTTP
    def scrape_metrics() -> tuple[bool, str]:
        try:
            with urllib.request.urlopen("http://10.100.0.11:9100/metrics", timeout=5) as resp:
                body = resp.read().decode("utf-8", errors="replace")
                return (resp.status == 200 and "# HELP" in body), body[:400]
        except Exception as exc:
            return False, str(exc)

    metrics_sample = wait_until("Prometheus /metrics HTTP 200", scrape_metrics, timeout=25)
    print(f"  [lab8] Prometheus /metrics sample:\n{metrics_sample.splitlines()[0]}")

    # Verify IPv6 connectivity from Debian Client to r1 eth3
    CLIENT.exec("ip link set enp0s8 up && ip -6 addr replace fd00:77::50/64 dev enp0s8")
    wait_until(
        "IPv6 ping Debian Client -> r1 fd00:77::1",
        lambda: (
            (res := CLIENT.exec("ping -6 -c 2 -W 2 fd00:77::1", check=False)).returncode == 0,
            res.stdout + res.stderr,
        ),
        timeout=20,
    )


def test_m14_ripng() -> None:
    """Milestone 14: RIPng (RFC 2080) IPv6 route exchange over ff02::9 UDP/521."""
    R1.configure([
        "delete interfaces ethernet eth1 address",
        "set interfaces ethernet eth1 address fd00:99::1/64",
        "set interfaces ethernet eth3 address fd00:111::1/64",
        "set firewall zone lan interface eth3",
        "set firewall policy from lan to local default-action accept",
        "set routing ripng interface eth1",
        "set routing ripng network fd00:111::/64",
        "set routing ripng passive-interface eth3",
        "set routing ripng timers update 5",
    ])
    R2.configure([
        "delete interfaces ethernet eth1 address",
        "set interfaces ethernet eth1 address fd00:99::2/64",
        "set interfaces ethernet eth3 address fd00:112::1/64",
        "set firewall zone lan interface eth3",
        "set firewall policy from lan to local default-action accept",
        "set routing ripng interface eth1",
        "set routing ripng network fd00:112::/64",
        "set routing ripng passive-interface eth3",
        "set routing ripng timers update 5",
    ])

    def check_ripng() -> tuple[bool, str]:
        o = R1.exec("show ripng")
        return ("fd00:112::/64" in o), o

    ripng_out = wait_until("RIPng route fd00:112::/64 on r1", check_ripng, timeout=35, interval=3.0)
    print(f"  [m14_ripng] r1 show ripng:\n{ripng_out.strip()}")
    wait_until("IPv6 route fd00:112::/64 in r1 FIB", lambda: ("fd00:112::/64" in (o := R1.exec("show routes")), o), timeout=20)


def test_m14_babel() -> None:
    """Milestone 14: Babel (RFC 8966/8967/9229) with HMAC-SHA256 authentication."""
    R1.configure([
        "delete interfaces ethernet eth1 address",
        "set interfaces ethernet eth1 address 10.99.0.1/30",
        "set interfaces ethernet eth1 address fd00:99::1/64",
        "set interfaces ethernet eth3 address 10.131.0.1/24",
        "set firewall zone lan interface eth3",
        "set firewall policy from lan to local default-action accept",
        "set routing babel enable true",
        "set routing babel redistribute-connected true",
        "set routing babel hmac-key BrambleBabelSecret",
        "set routing babel ipv4-via-ipv6 true",
        "set routing babel interface eth1 wired true",
        "set routing babel interface eth1 hello-interval-ms 1000",
        "set routing babel interface eth1 update-interval-ms 4000",
    ])
    R2.configure([
        "delete interfaces ethernet eth1 address",
        "set interfaces ethernet eth1 address 10.99.0.2/30",
        "set interfaces ethernet eth1 address fd00:99::2/64",
        "set interfaces ethernet eth3 address 10.132.0.1/24",
        "set firewall zone lan interface eth3",
        "set firewall policy from lan to local default-action accept",
        "set routing babel enable true",
        "set routing babel redistribute-connected true",
        "set routing babel hmac-key BrambleBabelSecret",
        "set routing babel ipv4-via-ipv6 true",
        "set routing babel interface eth1 wired true",
        "set routing babel interface eth1 hello-interval-ms 1000",
        "set routing babel interface eth1 update-interval-ms 4000",
    ])

    def check_babel() -> tuple[bool, str]:
        o = R1.exec("show babel")
        return ("fe80::" in o and "10.132.0.0/24" in o), o

    babel_out = wait_until("Babel neighbor & route 10.132.0.0/24 on r1", check_babel, timeout=35, interval=3.0)
    print(f"  [m14_babel] r1 show babel:\n{babel_out.strip()}")
    # Verify hmac-key is redacted in show configuration commands
    cfg = R1.exec("show configuration commands")
    if "BrambleBabelSecret" in cfg:
        raise AssertionError("Babel hmac-key leaked in show configuration commands!")


def test_m14_isis() -> None:
    """Milestone 14: IS-IS (ISO/IEC 10589 / RFC 5308) over 802.3 LLC between r1 and r2."""
    R1.configure([
        "delete interfaces ethernet eth1 address",
        "set interfaces ethernet eth1 address 10.99.0.1/30",
        "set interfaces ethernet eth3 address 10.141.0.1/24",
        "set firewall zone lan interface eth3",
        "set firewall policy from lan to local default-action accept",
        "set routing isis enable true",
        "set routing isis net 49.0001.0000.0000.0001.00",
        "set routing isis level level-1-2",
        "set routing isis multi-topology true",
        "set routing isis interface eth1 metric 10",
        "set routing isis interface eth3 passive true",
    ])
    R2.configure([
        "delete interfaces ethernet eth1 address",
        "set interfaces ethernet eth1 address 10.99.0.2/30",
        "set interfaces ethernet eth3 address 10.142.0.1/24",
        "set firewall zone lan interface eth3",
        "set firewall policy from lan to local default-action accept",
        "set routing isis enable true",
        "set routing isis net 49.0001.0000.0000.0002.00",
        "set routing isis level level-1-2",
        "set routing isis multi-topology true",
        "set routing isis interface eth1 metric 10",
        "set routing isis interface eth3 passive true",
    ])

    def check_isis() -> tuple[bool, str]:
        o = R1.exec("show isis")
        return ("0000.0000.0002" in o and "up" in o.lower()), o

    isis_out = wait_until("IS-IS adjacency Up with 0000.0000.0002", check_isis, timeout=45, interval=3.0)
    print(f"  [m14_isis] r1 show isis:\n{isis_out.strip()}")


def test_m14_mpls_ldp() -> None:
    """Milestone 14: MPLS / LDP (RFC 5036) neighbor discovery and session establishment."""
    R1.configure([
        "delete interfaces ethernet eth1 address",
        "set interfaces ethernet eth1 address 10.99.0.1/30",
        "set firewall policy from lan to local default-action accept",
        "set routing mpls enable true",
        "set routing mpls interface eth1",
        "set routing mpls ldp enable true",
        "set routing mpls ldp router-id 1.1.1.1",
        "set routing mpls ldp transport-address 10.99.0.1",
    ])
    R2.configure([
        "delete interfaces ethernet eth1 address",
        "set interfaces ethernet eth1 address 10.99.0.2/30",
        "set firewall policy from lan to local default-action accept",
        "set routing mpls enable true",
        "set routing mpls interface eth1",
        "set routing mpls ldp enable true",
        "set routing mpls ldp router-id 2.2.2.2",
        "set routing mpls ldp transport-address 10.99.0.2",
    ])

    def check_mpls() -> tuple[bool, str]:
        o = R1.exec("show mpls")
        return ("2.2.2.2" in o or "10.99.0.2" in o), o

    mpls_out = wait_until("MPLS/LDP peer 2.2.2.2 discovered on r1", check_mpls, timeout=40, interval=3.0)
    print(f"  [m14_mpls_ldp] r1 show mpls:\n{mpls_out.strip()}")


TESTS: dict[str, tuple[Callable[[], None], Callable[[], None]]] = {
    "smoke": (reset_pair, test_smoke_firewall),
    "ospf": (reset_pair, test_ospf),
    "bgp": (reset_pair, test_bgp),
    "rip": (reset_pair, test_rip),
    "vrrp": (reset_pair, test_vrrp),
    "gre": (reset_pair, test_gre_overlay),
    "vti": (reset_pair, test_vti),
    "wireguard": (reset_pair, test_wireguard),
    "ipsec": (reset_pair, test_ipsec),
    "vlan": (reset_pair, test_vlan),
    "vxlan": (reset_pair, test_vxlan),
    "bridge": (reset_pair_with_client, test_bridge),
    "api_rbac_redaction": (reset_r1_only, test_api_rbac_redaction),
    "client_vrrp": (reset_pair_with_client, test_client_vrrp),
    "client_dhcp_dns_nat": (reset_r1_with_client, test_client_dhcp_dns_nat),
    "client_dnat": (reset_pair_with_client, test_client_dnat),
    "client_hairpin_nat": (reset_r1_with_client, test_client_hairpin_nat),
    "lab5_multiwan_pbr": (reset_pair_with_client, test_lab5_multiwan_pbr),
    "lab6_bfd_bgp_policy_ospfv3": (reset_pair, test_lab6_bfd_bgp_policy_ospfv3),
    "lab7_firewall_groups_security": (reset_pair, test_lab7_firewall_groups_security),
    "lab8_ipv6_qos_telemetry": (reset_r1_with_client, test_lab8_ipv6_qos_telemetry),
    "m14_ripng": (reset_pair, test_m14_ripng),
    "m14_babel": (reset_pair, test_m14_babel),
    "m14_isis": (reset_pair, test_m14_isis),
    "m14_mpls_ldp": (reset_pair, test_m14_mpls_ldp),
    "ros_bgp": (reset_bramble_ros, test_ros_bgp),
    "ros_ospf": (reset_bramble_ros, test_ros_ospf),
    "ros_ospfv3": (reset_bramble_ros, test_ros_ospfv3),
    "ros_ripng": (reset_bramble_ros, test_ros_ripng),
    "ros_bfd": (reset_bramble_ros, test_ros_bfd),
    "ros_mpls_ldp": (reset_bramble_ros, test_ros_mpls_ldp),
    "ros_vrrp": (reset_bramble_ros, test_ros_vrrp),
    "ros_gre": (reset_bramble_ros, test_ros_gre),
    "ros_vxlan": (reset_bramble_ros, test_ros_vxlan),
    "ros_wireguard": (reset_bramble_ros, test_ros_wireguard),
    "frr_isis": (reset_r1_with_client, test_frr_isis),
    "frr_babel": (reset_r1_with_client, test_frr_babel),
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

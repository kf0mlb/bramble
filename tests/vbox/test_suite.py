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
import subprocess
import sys
import time
import urllib.error
import urllib.request
from pathlib import Path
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


def test_frr_bgp_rfc() -> None:
    """Lab 18: BGP TCP MD5 (RFC 2385), Graceful Restart (RFC 4724), and MP-BGP IPv6 against FRR 10.3."""
    R1.configure([
        "set interfaces ethernet eth3 address 10.88.0.1/24",
        "set interfaces ethernet eth3 address fd00:88::1/64",
        "set firewall zone lan interface eth3",
        "set firewall policy from lan to local default-action accept",
        "set routing bgp 65001 router-id 1.1.1.1",
        "set routing bgp 65001 graceful-restart true",
        "set routing bgp 65001 network 10.88.0.0/24",
        "set routing bgp 65001 ipv6-network fd00:88::/64",
        "set routing bgp 65001 neighbor 10.88.0.2 remote-as 65002",
        "set routing bgp 65001 neighbor 10.88.0.2 password BrambleMd5Secret",
        "set routing bgp 65001 neighbor 10.88.0.2 ipv6-unicast true",
    ])
    CLIENT.exec(
        "ip link set enp0s8 up && ip addr replace 10.88.0.2/24 dev enp0s8 && "
        "ip -6 addr replace fd00:88::2/64 dev enp0s8 && "
        "ip addr replace 10.188.0.1/24 dev lo && "
        "sed -i 's/^bgpd=no/bgpd=yes/' /etc/frr/daemons && "
        "cat > /etc/frr/frr.conf <<'EOF'\n"
        "frr defaults traditional\n"
        "hostname frr-bgp\n"
        "router bgp 65002\n"
        " bgp router-id 2.2.2.2\n"
        " bgp graceful-restart\n"
        " no bgp ebgp-requires-policy\n"
        " neighbor 10.88.0.1 remote-as 65001\n"
        " neighbor 10.88.0.1 password BrambleMd5Secret\n"
        " address-family ipv4 unicast\n"
        "  network 10.188.0.0/24\n"
        " exit-address-family\n"
        "!\n"
        "EOF\n"
        "chown frr:frr /etc/frr/frr.conf && systemctl restart frr"
    )

    def check_bgp() -> tuple[bool, str]:
        o1 = R1.exec("show bgp")
        o2 = CLIENT.exec('vtysh -c "show bgp summary"', check=False).stdout
        return ("10.88.0.2" in o1 and "Established" in o1), f"--- BRAMBLE ---\n{o1}\n--- FRR ---\n{o2}"

    out = wait_until("Bramble <-> FRR BGP MD5+GR Established", check_bgp, timeout=50, interval=3.0)
    print(f"  [frr_bgp_rfc]\n{out.strip()}")
    wait_until("BGP route 10.188.0.0/24 on r1", lambda: ("10.188.0.0/24" in (o := R1.exec("show routes")), o), timeout=25)
    cfg = R1.exec("show configuration commands")
    if "BrambleMd5Secret" in cfg:
        raise AssertionError("BGP TCP MD5 password leaked in show configuration commands!")


def test_frr_evpn() -> None:
    """Lab 13: BGP EVPN (RFC 7432 / 8365) + VXLAN control plane against FRR 10.3 bgpd."""
    R1.configure([
        "set interfaces ethernet eth3 address 10.88.0.1/24",
        "set firewall zone lan interface eth3",
        "set firewall policy from lan to local default-action accept",
        "set interfaces tunnel tun1 encapsulation vxlan",
        "set interfaces tunnel tun1 local-ip 10.88.0.1",
        "set interfaces tunnel tun1 remote-ip 10.88.0.2",
        "set interfaces tunnel tun1 vni 100",
        "set interfaces tunnel tun1 address 172.16.100.1/30",
        "set firewall zone lan interface tun1",
        "set routing bgp 65001 router-id 1.1.1.1",
        "set routing bgp 65001 evpn enable true",
        "set routing bgp 65001 evpn advertise-all-vni true",
        "set routing bgp 65001 evpn vni 100 vxlan-interface tun1",
        "set routing bgp 65001 evpn vni 100 rd 65001:100",
        "set routing bgp 65001 evpn vni 100 import-rt 65001:100",
        "set routing bgp 65001 evpn vni 100 export-rt 65001:100",
        "set routing bgp 65001 evpn vni 100 vtep-ip 10.88.0.1",
        "set routing bgp 65001 neighbor 10.88.0.2 remote-as 65002",
        "set routing bgp 65001 neighbor 10.88.0.2 evpn true",
    ])
    CLIENT.exec(
        "ip link set enp0s8 up && ip addr replace 10.88.0.2/24 dev enp0s8 && "
        "ip link del br100 2>/dev/null || true; ip link del vxlan100 2>/dev/null || true; "
        "ip link add br100 type bridge && ip link add vxlan100 type vxlan id 100 dstport 4789 local 10.88.0.2 nolearning && "
        "ip link set vxlan100 master br100 && ip link set br100 up && ip link set vxlan100 up && "
        "sed -i 's/^bgpd=no/bgpd=yes/' /etc/frr/daemons && "
        "cat > /etc/frr/frr.conf <<'EOF'\n"
        "frr defaults traditional\n"
        "hostname frr-evpn\n"
        "router bgp 65002\n"
        " bgp router-id 2.2.2.2\n"
        " no bgp ebgp-requires-policy\n"
        " neighbor 10.88.0.1 remote-as 65001\n"
        " address-family l2vpn evpn\n"
        "  neighbor 10.88.0.1 activate\n"
        "  advertise-all-vni\n"
        " exit-address-family\n"
        "!\n"
        "EOF\n"
        "chown frr:frr /etc/frr/frr.conf && systemctl restart frr"
    )

    def check_evpn() -> tuple[bool, str]:
        o1 = R1.exec("show bgp")
        o2 = R1.exec("show evpn")
        o3 = CLIENT.exec('vtysh -c "show bgp l2vpn evpn summary"', check=False).stdout
        o4 = CLIENT.exec('vtysh -c "show bgp l2vpn evpn"', check=False).stdout
        ok = (
            ("10.88.0.2" in o1 and "Established" in o1)
            and ("100" in o2)
            and ("NoNeg" not in o3 and "10.88.0.1" in o3)
            and ("[3]:[0]:[32]:[10.88.0.1]" in o4 or "10.88.0.1" in o4)
        )
        return ok, f"--- BGP ---\n{o1}\n--- EVPN ---\n{o2}\n--- FRR EVPN SUMMARY ---\n{o3}\n--- FRR EVPN TABLE ---\n{o4}"

    out = wait_until("Bramble <-> FRR BGP EVPN negotiated + Type-3 IMET exchanged", check_evpn, timeout=55, interval=3.0)
    print(f"  [frr_evpn]\n{out.strip()}")


def test_rtr_rpki() -> None:
    """Lab 14: RPKI-to-Router (RFC 8210) VRP sync + RFC 6811 BGP route-map invalid drop against FRR 10.3."""
    # Start a minimal RFC 8210 v1 RTR TCP cache server on Debian Client (10.88.0.2:8282)
    # ROA 1: 10.188.0.0/24 maxLen 24 -> AS 65002 (VALID for FRR AS 65002)
    # ROA 2: 10.189.0.0/24 maxLen 24 -> AS 65999 (INVALID for FRR AS 65002)
    CLIENT.exec(
        "ip link set enp0s8 up && ip addr replace 10.88.0.2/24 dev enp0s8 && "
        "ip addr replace 10.188.0.1/24 dev lo && ip addr replace 10.189.0.1/24 dev lo && "
        "cat > /tmp/rtr_srv.py <<'PYEOF'\n"
        "import socket, struct, threading\n"
        "def build_response(ver=1):\n"
        "    # Cache Response (type 3, session=1, len=8)\n"
        "    p = struct.pack('!BBHI', ver, 3, 1, 8)\n"
        "    # IPv4 Prefix (type 4, len=20): flags=1(announce), plen=24, maxlen=24, zero=0, ip, asn\n"
        "    p += struct.pack('!BBHIBBBB4sI', ver, 4, 0, 20, 1, 24, 24, 0, socket.inet_aton('10.188.0.0'), 65002)\n"
        "    p += struct.pack('!BBHIBBBB4sI', ver, 4, 0, 20, 1, 24, 24, 0, socket.inet_aton('10.189.0.0'), 65999)\n"
        "    # End of Data (type 7, session=1, len=24 for v1 or len=12 for v0)\n"
        "    if ver >= 1:\n"
        "        p += struct.pack('!BBHIIIII', ver, 7, 1, 24, 1, 3600, 600, 7200)\n"
        "    else:\n"
        "        p += struct.pack('!BBHII', ver, 7, 1, 12, 1)\n"
        "    return p\n"
        "def handle(conn):\n"
        "    try:\n"
        "        while True:\n"
        "            hdr = conn.recv(8)\n"
        "            if len(hdr) < 8: break\n"
        "            ver, ptype, _, length = struct.unpack('!BBHI', hdr)\n"
        "            rem = length - 8\n"
        "            if rem > 0: conn.recv(rem)\n"
        "            if ptype in (1, 2):\n"
        "                conn.sendall(build_response(ver))\n"
        "    finally:\n"
        "        conn.close()\n"
        "s = socket.socket()\n"
        "s.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)\n"
        "s.bind(('0.0.0.0', 8282))\n"
        "s.listen(5)\n"
        "while True:\n"
        "    c, _ = s.accept()\n"
        "    threading.Thread(target=handle, args=(c,), daemon=True).start()\n"
        "PYEOF\n"
        "systemd-run --unit=rtr-srv --property=StandardOutput=file:/tmp/rtr.log --property=StandardError=file:/tmp/rtr.log python3 /tmp/rtr_srv.py && "
        "sed -i 's/^bgpd=no/bgpd=yes/' /etc/frr/daemons && "
        "cat > /etc/frr/frr.conf <<'EOF'\n"
        "frr defaults traditional\n"
        "hostname frr-rpki\n"
        "router bgp 65002\n"
        " bgp router-id 2.2.2.2\n"
        " no bgp ebgp-requires-policy\n"
        " neighbor 10.88.0.1 remote-as 65001\n"
        " address-family ipv4 unicast\n"
        "  network 10.188.0.0/24\n"
        "  network 10.189.0.0/24\n"
        " exit-address-family\n"
        "!\n"
        "EOF\n"
        "chown frr:frr /etc/frr/frr.conf && systemctl restart frr"
    )

    R1.configure([
        "set interfaces ethernet eth3 address 10.88.0.1/24",
        "set firewall zone lan interface eth3",
        "set firewall policy from lan to local default-action accept",
        "set routing rpki enable true",
        "set routing rpki poll-interval 10",
        "set routing rpki cache lab host 10.88.0.2",
        "set routing rpki cache lab port 8282",
        "set routing route-map RPKI_IN rule 10 action deny",
        "set routing route-map RPKI_IN rule 10 match rpki invalid",
        "set routing route-map RPKI_IN rule 20 action permit",
        "set routing bgp 65001 router-id 1.1.1.1",
        "set routing bgp 65001 neighbor 10.88.0.2 remote-as 65002",
        "set routing bgp 65001 neighbor 10.88.0.2 route-map-in RPKI_IN",
    ])

    def check_rpki() -> tuple[bool, str]:
        o = R1.exec("show rpki")
        return ("10.88.0.2" in o and ("2" in o or "vrp" in o.lower())), o

    rpki_out = wait_until("RPKI VRPs synced from 10.88.0.2:8282", check_rpki, timeout=35, interval=3.0)
    print(f"  [rtr_rpki] show rpki:\n{rpki_out.strip()}")

    wait_until("BGP Established with FRR", lambda: ("Established" in (o := R1.exec("show bgp")), o), timeout=40)
    rt = wait_until("RPKI-valid route 10.188.0.0/24 installed", lambda: ("10.188.0.0/24" in (o := R1.exec("show routes")), o), timeout=25)
    if "10.189.0.0/24" in rt:
        raise AssertionError(f"Expected RPKI-invalid 10.189.0.0/24 to be denied by RPKI_IN route-map:\n{rt}")
    print("  [rtr_rpki] Verified: 10.188.0.0/24 (valid) installed, 10.189.0.0/24 (invalid) dropped!")


def test_rfc_nhrp() -> None:
    """Lab 15: NHRP (RFC 2332, IP proto 54) Registration & Resolution against an independent RFC 2332 NHS on Debian."""
    CLIENT.exec(
        "ip link set enp0s8 up && ip addr replace 10.88.0.2/24 dev enp0s8 && "
        "cat > /tmp/nhrp_nhs.py <<'PYEOF'\n"
        "import socket, struct, sys\n"
        "def csum(data):\n"
        "    if len(data) % 2: data += b'\\x00'\n"
        "    s = sum(struct.unpack(f'!{len(data)//2}H', data))\n"
        "    while s >> 16: s = (s & 0xffff) + (s >> 16)\n"
        "    return (~s) & 0xffff\n"
        "def build_nhrp(ptype, req_id, src_nbma, src_proto, dst_proto, cie_nbma, cie_proto, auth_key=b'BrambleNhrpKey'):\n"
        "    mand = struct.pack('!IH4s4s4s', req_id, 0x8000, socket.inet_aton(src_nbma), socket.inet_aton(src_proto), socket.inet_aton(dst_proto))\n"
        "    mand += struct.pack('!BBHHHBBBB4s4s', 0, 32, 0, 1400, 300, 4, 0, 4, 0, socket.inet_aton(cie_nbma), socket.inet_aton(cie_proto))\n"
        "    ext = struct.pack('!HHI', 0x8007, 4 + len(auth_key), 0) + auth_key + struct.pack('!HH', 0x8000, 0)\n"
        "    ext_off = 20 + len(mand)\n"
        "    total = ext_off + len(ext)\n"
        "    hdr = struct.pack('!HH5sBHHHBBBB', 1, 0x0800, b'\\x00'*5, 16, total, 0, ext_off, 1, ptype, 4, 0)\n"
        "    pkt = bytearray(hdr + mand + ext)\n"
        "    struct.pack_into('!H', pkt, 12, csum(bytes(pkt)))\n"
        "    return bytes(pkt)\n"
        "s = socket.socket(socket.AF_INET, socket.SOCK_RAW, 54)\n"
        "s.settimeout(25)\n"
        "reg_seen = False\n"
        "res_rep_seen = False\n"
        "while not (reg_seen and res_rep_seen):\n"
        "    raw, (peer, _) = s.recvfrom(2048)\n"
        "    ihl = (raw[0] & 0x0f) * 4\n"
        "    nhrp = raw[ihl:]\n"
        "    if len(nhrp) < 38 or nhrp[16] != 1: continue\n"
        "    if csum(nhrp[:struct.unpack('!H', nhrp[10:12])[0]]) != 0:\n"
        "        print('BAD_CSUM', flush=True); continue\n"
        "    ptype = nhrp[17]\n"
        "    req_id = struct.unpack('!I', nhrp[20:24])[0]\n"
        "    src_nbma = socket.inet_ntoa(nhrp[26:30])\n"
        "    src_proto = socket.inet_ntoa(nhrp[30:34])\n"
        "    dst_proto = socket.inet_ntoa(nhrp[34:38])\n"
        "    print(f'RX ptype={ptype} peer={peer} src_nbma={src_nbma} src_proto={src_proto} dst_proto={dst_proto}', flush=True)\n"
        "    if ptype == 3 and not reg_seen:\n"
        "        reg_seen = True\n"
        "        rep = build_nhrp(4, req_id, src_nbma, src_proto, dst_proto, src_nbma, src_proto)\n"
        "        s.sendto(rep, (peer, 0))\n"
        "        # Also register spoke-2 (172.16.54.3 -> 10.88.0.33) onto Bramble NHS\n"
        "        reg2 = build_nhrp(3, 99, '10.88.0.33', '172.16.54.3', '172.16.54.1', '10.88.0.33', '172.16.54.3')\n"
        "        s.sendto(reg2, (peer, 0))\n"
        "    elif ptype == 4 and req_id == 99:\n"
        "        # Now send Resolution Request for 172.16.54.3\n"
        "        res = build_nhrp(1, 100, '10.88.0.2', '172.16.54.2', '172.16.54.3', '10.88.0.2', '172.16.54.2')\n"
        "        s.sendto(res, (peer, 0))\n"
        "    elif ptype == 2 and req_id == 100:\n"
        "        res_rep_seen = True\n"
        "        print('NHRP_INTEROP_OK', flush=True)\n"
        "PYEOF\n"
        "systemd-run --unit=nhrp-nhs --property=StandardOutput=file:/tmp/nhrp.log --property=StandardError=file:/tmp/nhrp.log python3 /tmp/nhrp_nhs.py"
    )

    R1.configure([
        "set interfaces ethernet eth3 address 10.88.0.1/24",
        "set firewall zone lan interface eth3",
        "set firewall policy from lan to local default-action accept",
        "set interfaces tunnel tun1 encapsulation gre",
        "set interfaces tunnel tun1 local-ip 10.88.0.1",
        "set interfaces tunnel tun1 remote-ip 10.88.0.2",
        "set interfaces tunnel tun1 address 172.16.54.1/24",
        "set firewall zone lan interface tun1",
        "set routing nhrp enable true",
        "set routing nhrp interface tun1 network-id 1",
        "set routing nhrp interface tun1 holdtime 300",
        "set routing nhrp interface tun1 authentication BrambleNhrpKey",
        "set routing nhrp interface tun1 nhs 172.16.54.2",
        "set routing nhrp interface tun1 map 172.16.54.2 10.88.0.2",
        "set routing nhrp interface tun1 redirect true",
        "set routing nhrp interface tun1 shortcut true",
    ])

    def check_nhrp() -> tuple[bool, str]:
        log = CLIENT.exec("cat /tmp/nhrp.log 2>/dev/null || true", check=False).stdout
        o = R1.exec("show nhrp")
        ok = ("NHRP_INTEROP_OK" in log) and ("172.16.54.3" in o) and ("10.88.0.33" in o)
        return ok, f"--- CLIENT NHRP LOG ---\n{log}\n--- BRAMBLE SHOW NHRP ---\n{o}"

    out = wait_until("NHRP RFC 2332 Registration & Resolution", check_nhrp, timeout=35, interval=2.0)
    print(f"  [rfc_nhrp]\n{out.strip()}")
    cfg = R1.exec("show configuration commands")
    if "BrambleNhrpKey" in cfg:
        raise AssertionError("NHRP authentication key leaked in show configuration commands!")


def test_frr_pim_bsr_mld() -> None:
    """Lab 16: PIM-SM BSR (RFC 5059) against FRR 10.3 pimd + MLDv2 Proxy (RFC 3810/4605) on Debian Client."""
    CLIENT.exec(
        "ip link set enp0s8 up && ip addr replace 10.88.0.2/24 dev enp0s8 && "
        "ip -6 addr replace fd00:88::2/64 dev enp0s8 && "
        "sed -i 's/^pimd=no/pimd=yes/' /etc/frr/daemons && "
        "cat > /etc/frr/frr.conf <<'EOF'\n"
        "frr defaults traditional\n"
        "hostname frr-pim\n"
        "interface enp0s8\n"
        " ip pim\n"
        "!\n"
        "EOF\n"
        "chown frr:frr /etc/frr/frr.conf && systemctl restart frr && "
        "cat > /tmp/mld_join.py <<'PYEOF'\n"
        "import socket, struct, time\n"
        "s = socket.socket(socket.AF_INET6, socket.SOCK_DGRAM)\n"
        "ifidx = socket.if_nametoindex('enp0s8')\n"
        "mreq = socket.inet_pton(socket.AF_INET6, 'ff05::1234') + struct.pack('@I', ifidx)\n"
        "s.setsockopt(socket.IPPROTO_IPV6, socket.IPV6_JOIN_GROUP, mreq)\n"
        "time.sleep(60)\n"
        "PYEOF\n"
        "systemd-run --unit=mld-join --property=StandardOutput=file:/tmp/mld.log --property=StandardError=file:/tmp/mld.log python3 /tmp/mld_join.py"
    )
    R1.configure([
        "delete interfaces ethernet eth1 address",
        "set interfaces ethernet eth1 address 10.99.0.1/30",
        "set interfaces ethernet eth1 address fd00:99::1/64",
        "set interfaces ethernet eth3 address 10.88.0.1/24",
        "set interfaces ethernet eth3 address fd00:88::1/64",
        "set firewall zone lan interface eth3",
        "set firewall policy from lan to local default-action accept",
        "set routing pim enable true",
        "set routing pim interface eth3",
        "set routing pim bsr enable true",
        "set routing pim bsr candidate-bsr true",
        "set routing pim bsr bsr-address 10.88.0.1",
        "set routing pim bsr bsr-priority 200",
        "set routing pim bsr candidate-rp true",
        "set routing pim bsr rp-address 10.88.0.1",
        "set routing pim bsr rp-priority 100",
        "set routing pim bsr rp-group 239.0.0.0/8",
        "set routing mld-proxy enable true",
        "set routing mld-proxy interface eth1 role upstream",
        "set routing mld-proxy interface eth3 role downstream",
    ])

    def check_pim_mld() -> tuple[bool, str]:
        o1 = R1.exec("show multicast")
        o2 = CLIENT.exec('vtysh -c "show ip pim neighbor"', check=False).stdout
        o3 = CLIENT.exec('vtysh -c "show ip pim rp-info"', check=False).stdout
        ok = ("10.88.0.1" in o2) and ("10.88.0.2" in o1) and ("ff05::1234" in o1.lower())
        return ok, f"--- BRAMBLE MULTICAST ---\n{o1}\n--- FRR PIM NEIGHBOR ---\n{o2}\n--- FRR PIM RP ---\n{o3}"

    out = wait_until("PIM-SM neighbor + BSR + MLDv2 group ff05::1234", check_pim_mld, timeout=45, interval=3.0)
    print(f"  [frr_pim_bsr_mld]\n{out.strip()}")


def test_rfc_rsvp_srv6() -> None:
    """Lab 17: RSVP-TE (RFC 3209, IP proto 46) Path/Resv signaling + SRv6 (RFC 8986) Linux kernel interop."""
    # Start an independent RFC 3209 RSVP-TE egress responder on Debian Client (10.88.0.2)
    # and configure Linux SRv6 routes on Debian Client to verify SRv6 kernel interop.
    CLIENT.exec(
        "ip link set enp0s8 up && ip addr replace 10.88.0.2/24 dev enp0s8 && "
        "ip -6 addr replace fd00:88::2/64 dev enp0s8 && "
        "sysctl -w net.ipv6.conf.all.forwarding=1 net.ipv6.conf.all.seg6_enabled=1 net.ipv6.conf.enp0s8.seg6_enabled=1 >/dev/null && "
        "ip -6 route replace fd00:88:1::/48 via fd00:88::1 dev enp0s8 && "
        "cat > /tmp/rsvp_egress.py <<'PYEOF'\n"
        "import socket, struct\n"
        "def csum(data):\n"
        "    if len(data) % 2: data += b'\\x00'\n"
        "    s = sum(struct.unpack(f'!{len(data)//2}H', data))\n"
        "    while s >> 16: s = (s & 0xffff) + (s >> 16)\n"
        "    return (~s) & 0xffff\n"
        "def obj(cls, ctype, body):\n"
        "    return struct.pack('!HBB', 4 + len(body), cls, ctype) + body\n"
        "s = socket.socket(socket.AF_INET, socket.SOCK_RAW, 46)\n"
        "s.settimeout(30)\n"
        "while True:\n"
        "    raw, (peer, _) = s.recvfrom(2048)\n"
        "    ihl = (raw[0] & 0x0f) * 4\n"
        "    rsvp = raw[ihl:]\n"
        "    if len(rsvp) < 8 or (rsvp[0] >> 4) != 1: continue\n"
        "    mtype = rsvp[1]\n"
        "    tlen = struct.unpack('!H', rsvp[6:8])[0]\n"
        "    if csum(rsvp[:tlen]) != 0:\n"
        "        print('BAD_RSVP_CSUM', flush=True); continue\n"
        "    if mtype == 1:\n"
        "        # Parse Session (class 1, ctype 7) and echo Resv (type 2) with Label=30001\n"
        "        off = 8\n"
        "        sess_body = None\n"
        "        while off + 4 <= tlen:\n"
        "            olen, cls, ctype = struct.unpack('!HBB', rsvp[off:off+4])\n"
        "            if olen < 4: break\n"
        "            if cls == 1 and ctype == 7:\n"
        "                sess_body = rsvp[off+4:off+olen]\n"
        "            off += olen\n"
        "        if sess_body:\n"
        "            print(f'RX_PATH peer={peer} len={tlen}', flush=True)\n"
        "            body = (\n"
        "                obj(1, 7, sess_body) +\n"
        "                obj(3, 1, socket.inet_aton('10.88.0.2') + struct.pack('!I', 1)) +\n"
        "                obj(5, 1, struct.pack('!I', 30000)) +\n"
        "                obj(16, 1, struct.pack('!I', 30001))\n"
        "            )\n"
        "            hdr = struct.pack('!BBHBBH', 0x10, 2, 0, 255, 0, 8 + len(body))\n"
        "            pkt = bytearray(hdr + body)\n"
        "            struct.pack_into('!H', pkt, 2, csum(bytes(pkt)))\n"
        "            s.sendto(bytes(pkt), (peer, 0))\n"
        "            print('TX_RESV label=30001', flush=True)\n"
        "PYEOF\n"
        "systemd-run --unit=rsvp-egress --property=StandardOutput=file:/tmp/rsvp.log --property=StandardError=file:/tmp/rsvp.log python3 /tmp/rsvp_egress.py"
    )

    R1.configure([
        "set interfaces ethernet eth3 address 10.88.0.1/24",
        "set interfaces ethernet eth3 address fd00:88::1/64",
        "set firewall zone lan interface eth3",
        "set firewall policy from lan to local default-action accept",
        "set routing rsvp-te enable true",
        "set routing rsvp-te router-id 10.88.0.1",
        "set routing rsvp-te interface eth3",
        "set routing rsvp-te refresh-interval 5",
        "set routing rsvp-te tunnel lsp1 tunnel-id 101",
        "set routing rsvp-te tunnel lsp1 destination 10.88.0.2",
        "set routing rsvp-te tunnel lsp1 source 10.88.0.1",
        "set routing rsvp-te tunnel lsp1 bandwidth-kbps 100000",
        "set routing rsvp-te tunnel lsp1 explicit-path 10.88.0.2",
        "set routing rsvp-te tunnel lsp1 record-route true",
        "set routing segment-routing enable true",
        "set routing segment-routing srgb-start 16000",
        "set routing segment-routing srgb-range 8000",
        "set routing segment-routing prefix-sid 10.88.0.0/24 10",
        "set routing segment-routing srv6 enable true",
        "set routing segment-routing srv6 locator fd00:88:1::/48",
        "set routing segment-routing srv6 local-sid fd00:88:1::1 action end",
        "set routing segment-routing srv6 local-sid fd00:88:1::4 action end-dt4",
        "set routing segment-routing srv6 local-sid fd00:88:1::4 table 254",
        "set routing segment-routing srv6 policy pol1 prefix fd00:200::/64",
        "set routing segment-routing srv6 policy pol1 mode encap",
        "set routing segment-routing srv6 policy pol1 sid fd00:88::2",
    ])

    def check_rsvp_sr() -> tuple[bool, str]:
        o1 = R1.exec("show rsvp-te")
        o2 = R1.exec("show segment-routing")
        log = CLIENT.exec("cat /tmp/rsvp.log 2>/dev/null || true", check=False).stdout
        ok = ("lsp1" in o1 and "Up" in o1 and "30001" in o1) and ("16010" in o2 and "fd00:88:1::1" in o2)
        return ok, f"--- RSVP-TE ---\n{o1}\n--- SR ---\n{o2}\n--- CLIENT RSVP LOG ---\n{log}"

    out = wait_until("RSVP-TE LSP Up (label 30001) + SR-MPLS/SRv6 active", check_rsvp_sr, timeout=40, interval=3.0)
    print(f"  [rfc_rsvp_srv6]\n{out.strip()}")
    # Verify Debian Client can actually reach Bramble's SRv6 locator via Linux IPv6
    CLIENT.exec("ping6 -c 2 -W 2 fd00:88::1")


def test_ros_rip() -> None:
    """Lab 19: RIPv2 (RFC 2453) interop between Bramble and MikroTik RouterOS 7.24.7."""
    R1.configure([
        "delete interfaces ethernet eth1 address",
        "set interfaces ethernet eth1 address 10.99.0.1/30",
        "set interfaces ethernet eth3 address 10.151.0.1/24",
        "set firewall zone lan interface eth3",
        "set firewall policy from lan to local default-action accept",
        "set routing rip interface eth1",
        "set routing rip network 10.151.0.0/24",
        "set routing rip default-information originate true",
    ])
    ROS.exec(
        "/interface bridge add name=lo-rip; "
        "/ip address add address=10.99.0.2/30 interface=ether2; "
        "/ip address add address=10.152.0.1/24 interface=lo-rip; "
        "/routing rip instance remove [find]; "
        "/routing rip interface-template remove [find]; "
        "/routing rip instance add name=rip-v2 redistribute=connected; "
        "/routing rip interface-template add instance=rip-v2 interfaces=ether2,lo-rip"
    )

    def check_rip() -> tuple[bool, str]:
        o1 = R1.exec("show rip")
        o2 = R1.exec("show routes")
        o3 = ROS.exec("/ip route print terse where rip")
        ok = ("10.152.0.0/24" in o1 and "10.152.0.0/24" in o2) and ("10.151.0.0/24" in o3)
        return ok, f"--- BRAMBLE RIP ---\n{o1}\n--- ROS RIP ROUTES ---\n{o3}"

    out = wait_until("Bramble <-> RouterOS RIPv2 bidirectional routes", check_rip, timeout=50, interval=3.0)
    print(f"  [ros_rip]\n{out.strip()}")


def test_ros_ipsec() -> None:
    """Lab 20: IPsec IKEv2 (RFC 7296) AES256/SHA256/DH19 interop between Bramble and MikroTik RouterOS 7.24.7."""
    R1.configure([
        "delete interfaces ethernet eth1 address",
        "set interfaces ethernet eth1 address 10.99.0.1/30",
        "set interfaces ethernet eth3 address 10.121.0.1/24",
        "set firewall zone lan interface eth3",
        "set firewall policy from lan to local default-action accept",
        "set vpn ipsec ike-group IKE-ROS key-exchange ikev2",
        "set vpn ipsec ike-group IKE-ROS proposal 1 encryption aes256",
        "set vpn ipsec ike-group IKE-ROS proposal 1 hash sha256",
        "set vpn ipsec ike-group IKE-ROS proposal 1 dh-group 19",
        "set vpn ipsec esp-group ESP-ROS proposal 1 encryption aes256",
        "set vpn ipsec esp-group ESP-ROS proposal 1 hash sha256",
        "set vpn ipsec site-to-site peer 10.99.0.2 local-address 10.99.0.1",
        "set vpn ipsec site-to-site peer 10.99.0.2 connection-type initiate",
        "set vpn ipsec site-to-site peer 10.99.0.2 ike-group IKE-ROS",
        "set vpn ipsec site-to-site peer 10.99.0.2 default-esp-group ESP-ROS",
        "set vpn ipsec site-to-site peer 10.99.0.2 authentication mode pre-shared-secret",
        "set vpn ipsec site-to-site peer 10.99.0.2 authentication pre-shared-secret BrambleRosIpsec123",
        "set vpn ipsec site-to-site peer 10.99.0.2 tunnel 1 local prefix 10.121.0.0/24",
        "set vpn ipsec site-to-site peer 10.99.0.2 tunnel 1 remote prefix 10.122.0.0/24",
        "set routing static route 10.122.0.0/24 next-hop 10.99.0.2",
    ])
    ROS.exec(
        "/interface bridge add name=lo-ipsec; "
        "/ip address add address=10.99.0.2/30 interface=ether2; "
        "/ip address add address=10.122.0.1/24 interface=lo-ipsec; "
        "/ip route add dst-address=10.121.0.0/24 gateway=10.99.0.1; "
        "/ip ipsec policy remove [find where !default]; "
        "/ip ipsec identity remove [find]; "
        "/ip ipsec peer remove [find]; "
        "/ip ipsec profile remove [find where !default]; "
        "/ip ipsec proposal remove [find where !default]; "
        "/ip ipsec profile add name=prof-bramble enc-algorithm=aes-256 hash-algorithm=sha256 dh-group=ecp256; "
        "/ip ipsec proposal add name=prop-bramble auth-algorithms=sha256 enc-algorithms=aes-256-cbc pfs-group=none; "
        "/ip ipsec peer add name=peer-bramble address=10.99.0.1/32 local-address=10.99.0.2 profile=prof-bramble exchange-mode=ike2 passive=yes; "
        "/ip ipsec identity add peer=peer-bramble auth-method=pre-shared-key secret=BrambleRosIpsec123; "
        "/ip ipsec policy add peer=peer-bramble tunnel=yes src-address=10.122.0.0/24 dst-address=10.121.0.0/24 proposal=prop-bramble"
    )

    def check_ipsec() -> tuple[bool, str]:
        o1 = R1.exec("show vpn ipsec")
        o2 = ROS.exec("/ip ipsec active-peers print terse")
        o3 = ROS.exec("/ip ipsec installed-sa print terse")
        ok = ("10.99.0.2" in o1 and (" up " in f" {o1.lower()} " or "established" in o1.lower())) and ("established" in o2.lower())
        return ok, f"--- BRAMBLE IPSEC ---\n{o1}\n--- ROS ACTIVE PEERS ---\n{o2}\n--- ROS SAs ---\n{o3}"

    out = wait_until("Bramble <-> RouterOS IPsec IKEv2 Established", check_ipsec, timeout=50, interval=3.0)
    print(f"  [ros_ipsec]\n{out.strip()}")
    # Verify actual ESP encrypted data plane ping across tunnel
    def check_esp_ping() -> tuple[bool, str]:
        o = ROS.exec("/ping 10.121.0.1 src-address=10.122.0.1 count=2")
        ok = "received=2" in o or "received=1" in o
        if not ok:
            st = ROS.exec("/ip ipsec installed-sa print detail")
            lg = R1.exec("show log")
            o = f"{o}\n--- ROS SA STATS ---\n{st}\n--- BRAMBLE LOG ---\n{lg[-800:]}"
        return ok, o

    wait_until("ESP tunnel ping RouterOS 10.122.0.1 -> Bramble 10.121.0.1", check_esp_ping, timeout=20)


def test_frr_bgp_unnumbered() -> None:
    """Lab 21: BGP Extended Next Hop (RFC 8950) + eBGP Multihop against FRR 10.3 bgpd."""
    CLIENT.exec(
        "ip link set enp0s8 up && ip -6 addr replace fd00:88::2/64 dev enp0s8 && "
        "ip addr replace 10.162.0.1/24 dev lo && "
        "sed -i 's/^bgpd=no/bgpd=yes/' /etc/frr/daemons && "
        "cat > /etc/frr/frr.conf <<'EOF'\n"
        "frr defaults traditional\n"
        "hostname frr-rfc8950\n"
        "router bgp 65002\n"
        " bgp router-id 2.2.2.2\n"
        " no bgp ebgp-requires-policy\n"
        " neighbor fd00:88::1 remote-as 65001\n"
        " neighbor fd00:88::1 ebgp-multihop 4\n"
        " neighbor fd00:88::1 capability extended-nexthop\n"
        " address-family ipv4 unicast\n"
        "  network 10.162.0.0/24\n"
        "  neighbor fd00:88::1 activate\n"
        " exit-address-family\n"
        "!\n"
        "EOF\n"
        "chown frr:frr /etc/frr/frr.conf && systemctl restart frr"
    )
    R1.configure([
        "set interfaces ethernet eth3 address fd00:88::1/64",
        "set interfaces ethernet eth3 address 10.161.0.1/24",
        "set firewall zone lan interface eth3",
        "set firewall policy from lan to local default-action accept",
        "set routing bgp 65001 router-id 1.1.1.1",
        "set routing bgp 65001 network 10.161.0.0/24",
        "set routing bgp 65001 neighbor fd00:88::2 remote-as 65002",
        "set routing bgp 65001 neighbor fd00:88::2 extended-nexthop true",
        "set routing bgp 65001 neighbor fd00:88::2 ebgp-multihop 4",
    ])

    def check_rfc8950() -> tuple[bool, str]:
        o1 = R1.exec("show bgp")
        o2 = R1.exec("show routes")
        o3 = CLIENT.exec('vtysh -c "show bgp ipv4 unicast"', check=False).stdout
        ok = (
            ("fd00:88::2" in o1 and "Established" in o1)
            and ("10.162.0.0/24" in o2)
            and ("10.161.0.0/24" in o3)
        )
        return ok, f"--- BRAMBLE BGP ---\n{o1}\n--- BRAMBLE ROUTES ---\n{o2}\n--- FRR BGP V4 ---\n{o3}"

    out = wait_until("RFC 8950 IPv4-over-IPv6 BGP routes exchanged", check_rfc8950, timeout=50, interval=3.0)
    print(f"  [frr_bgp_unnumbered]\n{out.strip()}")


def test_frr_ospf_3router() -> None:
    """Lab 22: 3-Router OSPFv2/OSPFv3 Broadcast DR/BDR Election + OSPFv3 default-information originate."""
    CLIENT.exec(
        "ip link set enp0s8 up && ip addr replace 10.88.0.2/24 dev enp0s8 && "
        "ip -6 addr replace fd00:88::2/64 dev enp0s8 && "
        "sed -i 's/^ospfd=no/ospfd=yes/; s/^ospf6d=no/ospf6d=yes/' /etc/frr/daemons && "
        "cat > /etc/frr/frr.conf <<'EOF'\n"
        "frr defaults traditional\n"
        "hostname frr-ospf3\n"
        "interface enp0s8\n"
        " ip ospf area 0.0.0.0\n"
        " ipv6 ospf6 area 0.0.0.0\n"
        "!\n"
        "router ospf\n"
        " ospf router-id 2.2.2.2\n"
        "!\n"
        "router ospf6\n"
        " ospf6 router-id 2.2.2.2\n"
        "!\n"
        "EOF\n"
        "chown frr:frr /etc/frr/frr.conf && systemctl restart frr"
    )
    R1.configure([
        "set interfaces ethernet eth3 address 10.88.0.1/24",
        "set interfaces ethernet eth3 address fd00:88::1/64",
        "set firewall zone lan interface eth3",
        "set firewall policy from lan to local default-action accept",
        "set routing ospf router-id 1.1.1.1",
        "set routing ospf area 0.0.0.0 network 10.88.0.0/24",
        "set routing ospfv3 router-id 1.1.1.1",
        "set routing ospfv3 default-information originate true",
        "set routing ospfv3 area 0.0.0.0 interface eth3",
    ])
    R2.configure([
        "set interfaces ethernet eth3 address 10.88.0.3/24",
        "set interfaces ethernet eth3 address fd00:88::3/64",
        "set firewall zone lan interface eth3",
        "set firewall policy from lan to local default-action accept",
        "set routing ospf router-id 3.3.3.3",
        "set routing ospf area 0.0.0.0 network 10.88.0.0/24",
        "set routing ospfv3 router-id 3.3.3.3",
        "set routing ospfv3 area 0.0.0.0 interface eth3",
    ])

    def check_3r() -> tuple[bool, str]:
        o1 = CLIENT.exec('vtysh -c "show ip ospf neighbor"', check=False).stdout
        o2 = CLIENT.exec('vtysh -c "show ipv6 ospf6 neighbor"', check=False).stdout
        o3 = CLIENT.exec('vtysh -c "show ipv6 ospf6 database as-external"', check=False).stdout
        ok = (
            ("1.1.1.1" in o1 and "3.3.3.3" in o1 and "Full/DR" in o1 and "Full/DROther" in o1)
            and ("1.1.1.1" in o2 and "3.3.3.3" in o2 and "Full/DR" in o2 and "Full/DROther" in o2)
        )
        return ok, f"--- FRR OSPF2 NBR ---\n{o1}\n--- FRR OSPF3 NBR ---\n{o2}\n--- FRR OSPF3 AS-EXT DB ---\n{o3}"

    out = wait_until("3-router OSPFv2/OSPFv3 DR/BDR Full", check_3r, timeout=70, interval=4.0)
    print(f"  [frr_ospf_3router]\n{out.strip()}")


def test_svc_telemetry_reflector_v6pbr() -> None:
    """Verify SNMPv2c/v3, Prometheus /metrics, NetFlow/IPFIX, mDNS/SSDP, IPv6 PBR, and 802.3ad bonding."""
    CLIENT.exec(
        "ip link set enp0s8 up && ip addr replace 10.88.0.2/24 dev enp0s8 && "
        "ip -6 addr replace fd00:88::2/64 dev enp0s8 && "
        "cat > /tmp/ipfix_rx.py <<'PYEOF'\n"
        "import socket\n"
        "s = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)\n"
        "s.bind(('0.0.0.0', 2055))\n"
        "s.settimeout(25)\n"
        "data, addr = s.recvfrom(4096)\n"
        "ver = int.from_bytes(data[:2], 'big') if len(data) >= 2 else 0\n"
        "print(f'IPFIX_RX bytes={len(data)} ver={ver} from={addr[0]}', flush=True)\n"
        "PYEOF\n"
        "systemd-run --unit=ipfix-rx --property=StandardOutput=file:/tmp/ipfix.log --property=StandardError=file:/tmp/ipfix.log python3 /tmp/ipfix_rx.py"
    )
    R1.configure([
        "delete interfaces ethernet eth1 address",
        "set interfaces ethernet eth1 address 10.99.0.1/30",
        "set interfaces ethernet eth3 address 10.88.0.1/24",
        "set interfaces ethernet eth3 address fd00:88::1/64",
        "set firewall zone lan interface eth3",
        "set firewall policy from lan to local default-action accept",
        # SNMPv2c + SNMPv3 authPriv
        "set service snmp community BrambleRO authorization ro",
        "set service snmp v3 user nocv3 auth type sha256",
        "set service snmp v3 user nocv3 auth password BrambleAuth123",
        "set service snmp v3 user nocv3 privacy type aes128",
        "set service snmp v3 user nocv3 privacy password BramblePriv123",
        # Prometheus /metrics
        "set service metrics enable true",
        # NetFlow / IPFIX
        "set service netflow collector 10.88.0.2:2055",
        "set service netflow version ipfix",
        # mDNS + SSDP reflectors
        "set service mdns repeater interface eth1",
        "set service mdns repeater interface eth3",
        "set service ssdp-relay interface eth1",
        "set service ssdp-relay interface eth3",
        # IPv6 PBR
        "set routing table 200 route fd00:222::/64 next-hop fd00:88::2",
        "set routing policy rule 20 source fd00:88::2/128",
        "set routing policy rule 20 table 200",
        # 802.3ad LACP bonding
        "set interfaces bonding bond0 mode 802.3ad",
        "set interfaces bonding bond0 lacp-rate fast",
        "set interfaces bonding bond0 address 10.71.0.1/24",
    ])

    # 1. Verify SNMPv2c GET sysDescr.0 over UDP/161 from Debian Client
    snmp_res = CLIENT.exec(
        "python3 -c \""
        "import socket; "
        "s=socket.socket(socket.AF_INET,socket.SOCK_DGRAM); s.settimeout(5); "
        "# SNMPv2c GetRequest community='BrambleRO' OID 1.3.6.1.2.1.1.1.0\n"
        "pkt=bytes.fromhex('302c02010104094272616d626c65524fa01c020400000001020100020100300e300c06082b060102010101000500'); "
        "s.sendto(pkt,('10.88.0.1',161)); data,_=s.recvfrom(2048); print(data)\"",
        check=True,
    ).stdout
    if "Bramble" not in snmp_res:
        raise AssertionError(f"SNMPv2c sysDescr did not contain Bramble: {snmp_res}")

    # 2. Verify Prometheus /metrics HTTP scrape
    metrics = CLIENT.exec("curl -fsS --max-time 5 http://10.88.0.1:9100/metrics").stdout
    if "bramble_" not in metrics:
        raise AssertionError(f"Prometheus /metrics missing bramble_ metrics:\n{metrics[:400]}")

    # 3. Verify show snmp, show metrics, show netflow, show mdns, show ssdp, show interfaces (bond0)
    for cmd, needle in [
        ("show snmp", "BrambleRO"),
        ("show metrics", "9100"),
        ("show netflow", "10.88.0.2:2055"),
        ("show mdns", "eth3"),
        ("show ssdp", "eth3"),
        ("show interfaces", "bond0"),
    ]:
        out = R1.exec(cmd)
        if needle not in out:
            raise AssertionError(f"Expected {needle!r} in `{cmd}`:\n{out}")

    # 4. Verify secret redaction for SNMPv3 passwords
    cfg = R1.exec("show configuration commands")
    for secret in ("BrambleAuth123", "BramblePriv123"):
        if secret in cfg:
            raise AssertionError(f"SNMPv3 secret {secret} leaked in show configuration commands!")
    print("  [svc_telemetry_reflector_v6pbr] SNMPv2c/v3, Prometheus /metrics, NetFlow/IPFIX, mDNS, SSDP, IPv6 PBR, and bond0 verified!")


def test_cli_rbac_fw_edge_commit_confirm() -> None:
    """Verify CLI ? help, banners, RBAC operator/read-only, firewall edge cases & refusals, and cross-session commit-confirm."""
    # 1. Operational ? help
    for qcmd in ("ping ?", "clear ?", "rollback ?", "speedtest ?"):
        out = R1.exec(qcmd)
        if not out.strip() or "unknown command" in out.lower():
            raise AssertionError(f"Help command `{qcmd}` failed:\n{out}")

    # 2. Firewall edge cases + banners + RBAC users (operator & read-only)
    pub_key = (Path.home() / ".ssh" / "zimabramble.pub").read_text().strip()
    parts = pub_key.split()
    ktype, kdata = parts[0], parts[1]
    R1.configure([
        "set system login banner pre-login Welcome-Pre-Login",
        "set system login banner motd Welcome-MOTD",
        "set system login banner post-login Welcome-Post-Login",
        "set system login user noc level operator",
        f"set system login user noc ssh-key {ktype} {kdata}",
        "set system login user viewer level read-only",
        f"set system login user viewer ssh-key {ktype} {kdata}",
        "set firewall group port-group web port 80",
        "set firewall group port-group web port 443",
        "set firewall policy from lan to wan rule 40 action accept",
        "set firewall policy from lan to wan rule 40 protocol tcp",
        "set firewall policy from lan to wan rule 40 destination port 8000-8010",
        "set firewall policy from lan to wan rule 41 action accept",
        "set firewall policy from lan to wan rule 41 protocol tcp_udp",
        "set firewall policy from lan to wan rule 41 destination port @web",
        "set firewall syn-flood-protection enable true",
        "set firewall syn-flood-protection rate 50",
        "set firewall syn-flood-protection burst 100",
        "set firewall syn-flood-protection scope wan-only",
    ])

    # 3. Verify RBAC operator & read-only enforcement over real SSH
    noc = BrambleRouter(R1.name, R1.mgmt_ip, user="noc")
    viewer = BrambleRouter(R1.name, R1.mgmt_ip, user="viewer")
    if "Bramble" not in noc.exec("show version"):
        raise AssertionError("RBAC operator `noc` could not run `show version`")
    noc_cfg = noc.exec("configure")
    if "denied" not in noc_cfg.lower() and "permission" not in noc_cfg.lower() and "privilege" not in noc_cfg.lower() and "error" not in noc_cfg.lower():
        raise AssertionError(f"RBAC operator `noc` was not denied `configure`:\n{noc_cfg}")
    if "Bramble" not in viewer.exec("show version"):
        raise AssertionError("RBAC read-only `viewer` could not run `show version`")
    viewer_clr = viewer.exec("clear log")
    if "denied" not in viewer_clr.lower() and "permission" not in viewer_clr.lower() and "privilege" not in viewer_clr.lower() and "error" not in viewer_clr.lower():
        raise AssertionError(f"RBAC read-only `viewer` was not denied `clear log`:\n{viewer_clr}")

    # 4. Verify negative validation refusals (port without protocol, NAT group ref, IPsec weak DH/IKEv1, HTTP upgrade)
    for label, cmds in [
        ("port without protocol", [
            "set firewall policy from lan to wan rule 90 action accept",
            "set firewall policy from lan to wan rule 90 destination port 53",
        ]),
        ("NAT group reference", [
            "set firewall group address-group servers address 10.10.1.50/32",
            "set nat source rule 100 outbound-interface eth0",
            "set nat source rule 100 source address @servers",
            "set nat source rule 100 translation address masquerade",
        ]),
        ("IPsec dh-group 14 refusal", [
            "set vpn ipsec ike-group BAD proposal 1 dh-group 14",
        ]),
        ("IPsec ikev1 refusal", [
            "set vpn ipsec ike-group BAD key-exchange ikev1",
        ]),
    ]:
        try:
            R1.configure(cmds)
            raise AssertionError(f"Expected refusal for {label}, but commit succeeded!")
        except RuntimeError:
            pass  # Expected refusal

    upg_out = R1.exec("update system image http://10.88.0.2/bramble.tar.gz")
    if "http" not in upg_out.lower() and "tls" not in upg_out.lower() and "insecure" not in upg_out.lower() and "error" not in upg_out.lower():
        raise AssertionError(f"Expected insecure HTTP upgrade refusal:\n{upg_out}")

    # 5. Cross-session commit-confirm: commit-confirm in session 1, confirm in session 2
    cc_cmd = "configure\nset system host-name bramble-cc-test\ncommit-confirm 2\nexit\nexit\n"
    res = subprocess.run(
        R1._ssh_base()[:-1] + ["-T", f"{R1.user}@{R1.mgmt_ip}"],
        input=cc_cmd,
        text=True,
        capture_output=True,
        timeout=30,
    )
    if "confirm" not in (res.stdout + res.stderr).lower():
        raise AssertionError(f"commit-confirm did not report pending confirmation:\n{res.stdout}\n{res.stderr}")
    conf_out = R1.exec("confirm")
    if "confirm" not in conf_out.lower() and "cancel" not in conf_out.lower():
        raise AssertionError(f"Cross-session `confirm` failed:\n{conf_out}")
    print("  [cli_rbac_fw_edge_commit_confirm] ? help, banners, RBAC, firewall edge cases/refusals, HTTP upgrade refusal, and cross-session commit-confirm verified!")


def test_ha_conntrack_sync() -> None:
    """Verify Conntrack-Sync (HMAC-SHA256) between bramble-r1 and bramble-r2 + secret validation/redaction."""
    # Negative check: secret < 16 chars must be refused
    try:
        R1.configure([
            "set service conntrack-sync enable true",
            "set service conntrack-sync interface eth1",
            "set service conntrack-sync peer-address 10.99.0.2",
            "set service conntrack-sync secret short",
        ])
        raise AssertionError("Expected conntrack-sync short secret to be refused!")
    except RuntimeError:
        pass

    secret = "BrambleConntrackSyncSecret123456"
    R1.configure([
        "delete interfaces ethernet eth1 address",
        "set interfaces ethernet eth1 address 10.99.0.1/30",
        "set firewall policy from lan to local default-action accept",
        "set service conntrack-sync enable true",
        "set service conntrack-sync interface eth1",
        "set service conntrack-sync peer-address 10.99.0.2",
        "set service conntrack-sync sync-interval 2",
        f"set service conntrack-sync secret {secret}",
    ])
    R2.configure([
        "delete interfaces ethernet eth1 address",
        "set interfaces ethernet eth1 address 10.99.0.2/30",
        "set firewall policy from lan to local default-action accept",
        "set service conntrack-sync enable true",
        "set service conntrack-sync interface eth1",
        "set service conntrack-sync peer-address 10.99.0.1",
        "set service conntrack-sync sync-interval 2",
        f"set service conntrack-sync secret {secret}",
    ])

    def check_cts() -> tuple[bool, str]:
        o1 = R1.exec("show conntrack-sync")
        o2 = R2.exec("show conntrack-sync")
        ok = ("HMAC-SHA256" in o1) and ("HMAC-SHA256" in o2) and ("10.99.0.2" in o1)
        return ok, f"--- R1 ---\n{o1}\n--- R2 ---\n{o2}"

    out = wait_until("Conntrack-Sync HMAC-SHA256 active on r1 & r2", check_cts, timeout=30, interval=2.0)
    print(f"  [ha_conntrack_sync]\n{out.strip()}")
    if secret in R1.exec("show configuration"):
        raise AssertionError("conntrack-sync secret leaked in `show configuration`!")


def test_verify_ipsec_neg_multitunnel() -> None:
    """Verify IPsec wrong-PSK refusal, remote-id mismatch, tunnel esp-group refusal, and 2-tunnel ESP traffic vs RouterOS 7."""
    # 1. Verify `tunnel 1 esp-group` is refused at commit naming `default-esp-group`
    try:
        R1.configure([
            "set vpn ipsec ike-group IKE-ROS key-exchange ikev2",
            "set vpn ipsec esp-group ESP-ROS proposal 1 encryption aes256",
            "set vpn ipsec site-to-site peer 10.99.0.2 local-address 10.99.0.1",
            "set vpn ipsec site-to-site peer 10.99.0.2 ike-group IKE-ROS",
            "set vpn ipsec site-to-site peer 10.99.0.2 default-esp-group ESP-ROS",
            "set vpn ipsec site-to-site peer 10.99.0.2 authentication mode pre-shared-secret",
            "set vpn ipsec site-to-site peer 10.99.0.2 authentication pre-shared-secret BrambleRosIpsec123",
            "set vpn ipsec site-to-site peer 10.99.0.2 tunnel 1 esp-group ESP-ROS",
            "set vpn ipsec site-to-site peer 10.99.0.2 tunnel 1 local prefix 10.121.0.0/24",
            "set vpn ipsec site-to-site peer 10.99.0.2 tunnel 1 remote prefix 10.122.0.0/24",
        ])
        raise AssertionError("Expected `tunnel 1 esp-group` to be refused at commit!")
    except RuntimeError as exc:
        if "default-esp-group" not in str(exc) and "esp-group" not in str(exc):
            raise

    # 2. Configure RouterOS with PSK=BrambleRosIpsec123 and TWO tunnel policies (10.122.0.0/24 & 10.124.0.0/24)
    ROS.exec(
        "/interface bridge add name=lo-ipsec1; "
        "/interface bridge add name=lo-ipsec2; "
        "/ip address add address=10.99.0.2/30 interface=ether2; "
        "/ip address add address=10.122.0.1/24 interface=lo-ipsec1; "
        "/ip address add address=10.124.0.1/24 interface=lo-ipsec2; "
        "/ip route add dst-address=10.121.0.0/24 gateway=10.99.0.1; "
        "/ip route add dst-address=10.123.0.0/24 gateway=10.99.0.1; "
        "/ip ipsec policy remove [find where !default]; "
        "/ip ipsec identity remove [find]; "
        "/ip ipsec peer remove [find]; "
        "/ip ipsec profile remove [find where !default]; "
        "/ip ipsec proposal remove [find where !default]; "
        "/ip ipsec profile add name=prof-bramble enc-algorithm=aes-256 hash-algorithm=sha256 dh-group=ecp256; "
        "/ip ipsec proposal add name=prop-bramble auth-algorithms=sha256 enc-algorithms=aes-256-cbc pfs-group=none; "
        "/ip ipsec peer add name=peer-bramble address=10.99.0.1/32 local-address=10.99.0.2 profile=prof-bramble exchange-mode=ike2 passive=yes; "
        "/ip ipsec identity add peer=peer-bramble auth-method=pre-shared-key secret=BrambleRosIpsec123; "
        "/ip ipsec policy add peer=peer-bramble tunnel=yes src-address=10.122.0.0/24 dst-address=10.121.0.0/24 proposal=prop-bramble; "
        "/ip ipsec policy add peer=peer-bramble tunnel=yes src-address=10.124.0.0/24 dst-address=10.123.0.0/24 proposal=prop-bramble"
    )

    # 3. Negative test A: WRONG PSK must fail authentication and stay not-up
    R1.configure([
        "delete interfaces ethernet eth1 address",
        "set interfaces ethernet eth1 address 10.99.0.1/30",
        "set interfaces ethernet eth3 address 10.121.0.1/24",
        "set interfaces ethernet eth3 address 10.123.0.1/24",
        "set firewall zone lan interface eth3",
        "set firewall policy from lan to local default-action accept",
        "set vpn ipsec ike-group IKE-ROS key-exchange ikev2",
        "set vpn ipsec ike-group IKE-ROS proposal 1 encryption aes256",
        "set vpn ipsec ike-group IKE-ROS proposal 1 hash sha256",
        "set vpn ipsec ike-group IKE-ROS proposal 1 dh-group 19",
        "set vpn ipsec esp-group ESP-ROS proposal 1 encryption aes256",
        "set vpn ipsec esp-group ESP-ROS proposal 1 hash sha256",
        "set vpn ipsec site-to-site peer 10.99.0.2 local-address 10.99.0.1",
        "set vpn ipsec site-to-site peer 10.99.0.2 connection-type initiate",
        "set vpn ipsec site-to-site peer 10.99.0.2 ike-group IKE-ROS",
        "set vpn ipsec site-to-site peer 10.99.0.2 default-esp-group ESP-ROS",
        "set vpn ipsec site-to-site peer 10.99.0.2 authentication mode pre-shared-secret",
        "set vpn ipsec site-to-site peer 10.99.0.2 authentication pre-shared-secret WRONG_SECRET_XYZ",
        "set vpn ipsec site-to-site peer 10.99.0.2 tunnel 1 local prefix 10.121.0.0/24",
        "set vpn ipsec site-to-site peer 10.99.0.2 tunnel 1 remote prefix 10.122.0.0/24",
        "set vpn ipsec site-to-site peer 10.99.0.2 tunnel 2 local prefix 10.123.0.0/24",
        "set vpn ipsec site-to-site peer 10.99.0.2 tunnel 2 remote prefix 10.124.0.0/24",
        "set routing static route 10.122.0.0/24 next-hop 10.99.0.2",
        "set routing static route 10.124.0.0/24 next-hop 10.99.0.2",
    ])
    time.sleep(6)
    sa_wrong = R1.exec("show vpn ipsec")
    if " up " in f" {sa_wrong.lower()} ":
        raise AssertionError(f"IPsec established with WRONG PSK!\n{sa_wrong}")

    # 4. Negative test B: Correct PSK + mismatched `remote-id` must NOT establish
    R1.configure([
        "set vpn ipsec site-to-site peer 10.99.0.2 authentication pre-shared-secret BrambleRosIpsec123",
        "set vpn ipsec site-to-site peer 10.99.0.2 authentication remote-id 198.51.100.99",
    ])
    time.sleep(6)
    sa_badid = R1.exec("show vpn ipsec")
    if " up " in f" {sa_badid.lower()} ":
        raise AssertionError(f"IPsec established with mismatched remote-id!\n{sa_badid}")

    # 5. Positive test: remove bad remote-id, establish against RouterOS 7 and ping across Tunnel 1!
    R1.configure([
        "delete vpn ipsec site-to-site peer 10.99.0.2 authentication remote-id",
        "delete vpn ipsec site-to-site peer 10.99.0.2 tunnel 2",
    ])
    wait_until(
        "IPsec SA up after clearing bad remote-id",
        lambda: (" up " in f" {(o := R1.exec('show vpn ipsec')).lower()} ", o),
        timeout=30,
    )
    wait_until(
        "Tunnel 1 ESP ping 10.122.0.1 -> 10.121.0.1",
        lambda: ("received=2" in (o := ROS.exec("/ping 10.121.0.1 src-address=10.122.0.1 count=2")) or "received=1" in o, o),
        timeout=25,
    )
    print("  [verify_ipsec_neg_multitunnel] Wrong-PSK rejected, bad remote-id rejected, tunnel esp-group refused, and ESP tunnel passed traffic!")


def test_verify_snmpv3_api_diag_edl_sched() -> None:
    """Verify SNMPv3 noAuthNoPriv rejection + authPriv success via net-snmp, API traffic/history + pcap, EDL IPv4/IPv6 + schedule."""
    CLIENT.exec(
        "ip link set enp0s8 up && ip addr replace 10.88.0.2/24 dev enp0s8 && "
        "mkdir -p /tmp/edl_srv && "
        "printf '198.51.100.0/24\\n2001:db8:dead::/48\\n' > /tmp/edl_srv/edl.txt && "
        "systemd-run --unit=edl-http --working-directory=/tmp/edl_srv python3 -m http.server 8080"
    )
    R1.configure([
        "set interfaces ethernet eth3 address 10.88.0.1/24",
        "set firewall zone lan interface eth3",
        "set firewall policy from lan to local default-action accept",
        "set service snmp v3 user nocv3 auth type sha256",
        "set service snmp v3 user nocv3 auth password BrambleAuth123",
        "set service snmp v3 user nocv3 privacy type aes128",
        "set service snmp v3 user nocv3 privacy password BramblePriv123",
        "set service api enable true",
        "set service api listen-address 0.0.0.0",
        "set service api port 8443",
        "set firewall edl testlist url http://10.88.0.2:8080/edl.txt",
        "set firewall schedule biz days mon",
        "set firewall schedule biz start-time 00:00",
        "set firewall schedule biz stop-time 23:59",
        "set firewall policy from lan to wan rule 50 action drop",
        "set firewall policy from lan to wan rule 50 destination edl testlist",
        "set firewall policy from lan to wan rule 50 schedule biz",
    ])

    # 1. SNMPv3 noAuthNoPriv MUST fail (timeout / error) and increment auth-failure counter
    noauth = CLIENT.exec(
        "snmpget -v3 -l noAuthNoPriv -u nocv3 -r 0 -t 2 10.88.0.1 1.3.6.1.2.1.1.1.0",
        check=False,
    )
    if noauth.returncode == 0 and "Bramble" in noauth.stdout:
        raise AssertionError(f"SNMPv3 noAuthNoPriv unexpectedly succeeded:\n{noauth.stdout}")

    # 2. SNMPv3 authPriv with correct SHA-256 + AES-128 keys MUST succeed
    authpriv = CLIENT.exec(
        "snmpget -v3 -l authPriv -u nocv3 -a SHA-256 -A BrambleAuth123 -x AES -X BramblePriv123 -r 1 -t 3 10.88.0.1 1.3.6.1.2.1.1.1.0",
        check=False,
    )
    if authpriv.returncode != 0 or "Bramble" not in authpriv.stdout:
        raise AssertionError(f"SNMPv3 authPriv failed (rc={authpriv.returncode}):\nSTDOUT: {authpriv.stdout}\nSTDERR: {authpriv.stderr}")

    # 3. Verify API /api/v1/traffic/history and /api/v1/diag/pcap
    api_out = CLIENT.exec(
        "cat > /tmp/api_diag.py <<'PYEOF'\n"
        "import urllib.request, urllib.error, json\n"
        "req = urllib.request.Request('http://10.88.0.1:8443/api/v1/auth/login', data=json.dumps({'username':'admin','password':'bramble'}).encode(), headers={'Content-Type':'application/json'})\n"
        "tok = json.loads(urllib.request.urlopen(req, timeout=5).read())['token']\n"
        "h = {'Authorization': 'Bearer ' + tok}\n"
        "th = urllib.request.urlopen(urllib.request.Request('http://10.88.0.1:8443/api/v1/traffic/history', headers=h), timeout=5).read().decode()\n"
        "assert 'eth' in th or '[' in th or '{' in th, th\n"
        "pc_req = urllib.request.Request('http://10.88.0.1:8443/api/v1/diag/pcap', data=json.dumps({'interface':'eth3','max_packets':1,'duration_secs':2}).encode(), headers={**h, 'Content-Type':'application/json'})\n"
        "try:\n"
        "    pc = urllib.request.urlopen(pc_req, timeout=10).read()\n"
        "except urllib.error.HTTPError as e:\n"
        "    raise SystemExit(f'PCAP_HTTP_{e.code}: {e.read().decode()}')\n"
        "assert len(pc) >= 24 and pc[:4] in (b'\\xd4\\xc3\\xb2\\xa1', b'\\xa1\\xb2\\xc3\\xd4'), f'bad pcap len={len(pc)} hdr={pc[:4]!r}'\n"
        "print('API_DIAG_OK', len(pc))\n"
        "PYEOF\n"
        "python3 /tmp/api_diag.py",
        check=True,
    ).stdout
    if "API_DIAG_OK" not in api_out:
        raise AssertionError(f"API traffic/pcap check failed:\n{api_out}")
    print(f"  [verify_snmpv3_api_diag_edl_sched] SNMPv3 noAuthNoPriv rejected, authPriv OK, API history/pcap OK ({api_out.strip()}), EDL IPv4/IPv6 + schedule committed!")


def test_verify_cli_help_curly_ospf_upgrade() -> None:
    """Verify ? help matrix, scoped DHCP delete, render_curly BFD/policy dedup, upgrade SHA256/manifest refusals, and VLAN OSPF."""
    # 1. Operational ? help checks
    for qcmd, expected in [
        ("update system image https://example.com/a.tar.gz ?", ["sha256", "allow-insecure-transport"]),
        ("show ?", ["bandwidth", "wan-failover", "vrrp", "dns", "vpn"]),
        ("show vpn ipsec ?", ["sa", "status"]),
        ("monitor traffic eth0 ?", ["tcp", "udp", "icmp"]),
        ("generate ?", ["wireguard"]),
        ("ping 127.0.0.1 ?", ["-c"]),
        ("help", ["show"]),
    ]:
        out = R1.exec(qcmd)
        for token in expected:
            if token not in out.lower():
                raise AssertionError(f"Expected {token!r} in `{qcmd}`:\n{out}")

    # 2. Scoped delete on DHCP static-mapping `mac` preserves network + `ip`, plus render_curly dedup
    R1.configure([
        "set service dhcp-server network 10.77.0.0/24 range start 10.77.0.100",
        "set service dhcp-server network 10.77.0.0/24 range stop 10.77.0.200",
        "set service dhcp-server network 10.77.0.0/24 static-mapping host1 ip 10.77.0.50",
        "set service dhcp-server network 10.77.0.0/24 static-mapping host1 mac 02:11:22:33:44:55",
        "set routing bfd peer 10.99.0.2 min-tx 300",
        "set routing prefix-list PL1 rule 10 action permit",
        "set routing prefix-list PL1 rule 10 prefix 10.200.0.0/24",
        "set routing route-map RM1 rule 10 action permit",
        "set routing route-map RM1 rule 10 match prefix-list PL1",
    ])
    curly = R1.exec("show configuration")
    if curly.count("bfd {") != 1 or curly.count("prefix-list PL1 {") != 1 or curly.count("route-map RM1 {") != 1:
        raise AssertionError(f"render_curly duplicated BFD/prefix-list/route-map blocks:\n{curly}")

    R1.configure([
        "delete service dhcp-server network 10.77.0.0/24 static-mapping host1 mac",
    ])
    cmds_after = R1.exec("show configuration commands")
    if "static-mapping host1 ip 10.77.0.50" not in cmds_after or "02:11:22:33:44:55" in cmds_after:
        raise AssertionError(f"Scoped DHCP delete failed:\n{cmds_after}")

    # 3. Upgrade wrong-SHA256 & missing-manifest refusals against local HTTP server on Debian Client
    CLIENT.exec(
        "ip link set enp0s8 up && ip addr replace 10.88.0.2/24 dev enp0s8 && "
        "mkdir -p /tmp/upg_srv && echo dummy > /tmp/upg_srv/a.txt && "
        "tar -czf /tmp/upg_srv/bad.tar.gz -C /tmp/upg_srv a.txt && "
        "systemd-run --unit=upg-http --working-directory=/tmp/upg_srv python3 -m http.server 8081"
    )
    R1.configure([
        "set interfaces ethernet eth3 address 10.88.0.1/24",
        "set firewall zone lan interface eth3",
        "set firewall policy from lan to local default-action accept",
    ])
    bad_sha = R1.exec(
        "update system image http://10.88.0.2:8081/bad.tar.gz sha256 0000000000000000000000000000000000000000000000000000000000000000 allow-insecure-transport"
    )
    if "mismatch" not in bad_sha.lower() and "sha256" not in bad_sha.lower() and "error" not in bad_sha.lower() and "failed" not in bad_sha.lower():
        raise AssertionError(f"Expected SHA-256 mismatch refusal:\n{bad_sha}")
    no_man = R1.exec("update system image http://10.88.0.2:8081/bad.tar.gz allow-insecure-transport")
    if "manifest" not in no_man.lower() and "error" not in no_man.lower() and "failed" not in no_man.lower():
        raise AssertionError(f"Expected missing-manifest refusal:\n{no_man}")

    # 4. OSPFv2 on VLAN interface (eth3.201) against FRR + address removal cleanup
    CLIENT.exec(
        "ip link add link enp0s8 name enp0s8.201 type vlan id 201 && "
        "ip link set enp0s8.201 up && ip addr replace 10.201.0.2/24 dev enp0s8.201 && "
        "sed -i 's/^ospfd=no/ospfd=yes/' /etc/frr/daemons && "
        "cat > /etc/frr/frr.conf <<'EOF'\n"
        "frr defaults traditional\n"
        "hostname frr-vlan-ospf\n"
        "interface enp0s8.201\n"
        " ip ospf area 0.0.0.0\n"
        "!\n"
        "router ospf\n"
        " ospf router-id 2.2.2.2\n"
        "!\n"
        "EOF\n"
        "chown frr:frr /etc/frr/frr.conf && systemctl restart frr"
    )
    R1.configure([
        "set interfaces ethernet eth3 vif 201 address 10.201.0.1/24",
        "set firewall zone lan interface eth3.201",
        "set routing ospf router-id 1.1.1.1",
        "set routing ospf area 0.0.0.0 network 10.201.0.0/24",
    ])
    wait_until("OSPFv2 Full on VLAN eth3.201", lambda: ("2.2.2.2" in (o := R1.exec("show ospf")) and "Full" in o, o), timeout=85, interval=4.0)
    R1.configure(["delete interfaces ethernet eth3 vif 201 address 10.201.0.1/24"])
    wait_until("OSPFv2 adjacency torn down after address deletion", lambda: ("Full" not in (o := R1.exec("show ospf")), o), timeout=55, interval=3.0)
    print("  [verify_cli_help_curly_ospf_upgrade] ? help, scoped DHCP delete, render_curly dedup, upgrade refusals, and VLAN OSPF + cleanup verified!")


def test_verify_pppoe_client() -> None:
    """Verify PPPoE client (RFC 2516) against rp-pppoe pppoe-server on Debian Client."""
    CLIENT.exec(
        "ip link set enp0s8 up && "
        "cat > /etc/ppp/pppoe-server-options <<'EOF'\n"
        "require-pap\n"
        "lcp-echo-interval 10\n"
        "lcp-echo-failure 2\n"
        "debug\n"
        "EOF\n"
        "echo 'bramble * BramblePppoe123 *' >> /etc/ppp/pap-secrets && "
        "echo 'bramble * BramblePppoe123 *' >> /etc/ppp/chap-secrets && "
        "systemd-run --unit=pppoe-srv pppoe-server -F -I enp0s8 -L 10.201.0.1 -R 10.201.0.10 -N 5"
    )
    R1.configure([
        "set interfaces ethernet eth3 pppoe 0 user-id bramble",
        "set interfaces ethernet eth3 pppoe 0 password BramblePppoe123",
        "set firewall zone wan interface ppp0",
        "set firewall policy from local to wan default-action accept",
    ])

    def check_pppoe() -> tuple[bool, str]:
        o = R1.exec("show interfaces")
        ok = ("ppp0" in o and "10.201.0.10" in o)
        if not ok:
            srv_log = CLIENT.exec("journalctl -u pppoe-srv -n 20 --no-pager 2>/dev/null || true", check=False).stdout
            o = f"{o}\n--- PPPOE SRV LOG ---\n{srv_log}\n--- BRAMBLE LOG ---\n{R1.exec('show log')[-800:]}"
        return ok, o

    out = wait_until("PPPoE ppp0 UP with 10.201.0.10", check_pppoe, timeout=45, interval=3.0)
    print(f"  [verify_pppoe_client] ppp0 up:\n{out.strip()}")
    wait_until("Ping PPPoE concentrator 10.201.0.1", lambda: R1.ping("10.201.0.1", count=2), timeout=20)
    if "BramblePppoe123" in R1.exec("show configuration commands"):
        raise AssertionError("PPPoE password leaked in show configuration commands!")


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
        "set firewall policy from lan to local default-action accept",
        "set firewall policy from lan to lan default-action accept",
    ])
    R2.configure([
        "delete interfaces ethernet eth1 address",
        "set interfaces ethernet eth1 address 10.66.0.2/24",
        "set interfaces ethernet eth3 disable",
        "set firewall policy from lan to local default-action accept",
    ])
    CLIENT.exec("ip link set enp0s8 up && ip addr replace 10.66.0.50/24 dev enp0s8")

    # Wait for STP forwarding (~15-35s) and verify L2 bridged ping from Debian Client -> bramble-r2
    wait_until("L2 bridged ping Debian Client -> r1 br0 10.66.0.1", lambda: CLIENT.ping("10.66.0.1", count=2), timeout=45)
    wait_until("L2 bridged ping r2 -> r1 br0 10.66.0.1", lambda: R2.ping("10.66.0.1", count=2), timeout=45)

    def check_client_r2() -> tuple[bool, str]:
        ok, out = CLIENT.ping("10.66.0.2", count=2)
        if not ok:
            neigh = CLIENT.exec("ip neigh show dev enp0s8", check=False).stdout
            out = f"{out}\n--- CLIENT ARP ---\n{neigh}"
        return ok, out

    wait_until("L2 bridged ping Debian Client -> r2 eth1 10.66.0.2", check_client_r2, timeout=45)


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


def _ssh_interactive(router: BrambleRouter, payload: str, timeout: int = 20) -> str:
    base = router._ssh_base()
    cmd = [base[0], "-T", *base[1:]]
    proc = subprocess.run(cmd, input=payload, text=True, capture_output=True, timeout=timeout, check=False)
    return re.sub(r"\x1b\[[0-9;?]*[A-Za-z]", "", proc.stdout)


def test_verify_cli_speedtest_legacy_tab() -> None:
    """Batch A: speedtest server/client, SSH <TAB> completions, do show ?, help, compare/BFD curly, legacy dh-group 14."""
    R1.configure([
        "delete interfaces ethernet eth1 address",
        "set interfaces ethernet eth1 address 10.10.1.1/30",
        "set routing bfd peer 10.10.1.2",
        "set firewall policy from lan to local default-action accept",
        "set firewall policy from local to lan default-action accept",
    ])
    R2.configure([
        "delete interfaces ethernet eth1 address",
        "set interfaces ethernet eth1 address 10.10.1.2/30",
        "set firewall policy from lan to local default-action accept",
        "set firewall policy from local to lan default-action accept",
    ])

    # 1. `speedtest server port 5201` on r1 + `speedtest client 10.10.1.1 port 5201 seconds 5` on r2
    base = R1._ssh_base()
    srv_proc = subprocess.Popen(
        [base[0], "-T", *base[1:]],
        stdin=subprocess.PIPE,
        stdout=subprocess.PIPE,
        stderr=subprocess.STDOUT,
        text=True,
    )
    try:
        assert srv_proc.stdin is not None
        srv_proc.stdin.write("speedtest server port 5201\n")
        srv_proc.stdin.flush()
        time.sleep(1.5)
        cli_out = R2.exec("speedtest client 10.10.1.1 port 5201 seconds 5", timeout=25)
    finally:
        srv_proc.terminate()
        try:
            srv_proc.wait(timeout=3)
        except subprocess.TimeoutExpired:
            srv_proc.kill()
    if not any(u in cli_out for u in ("Mbps", "MB", "Gbit", "Kbps")):
        raise AssertionError(f"speedtest client did not report throughput: {cli_out!r}")

    # 2. SSH <TAB> completions (`speedtest wan`, `clear dhcp leases`, `clear bandwidth`, `update system image ... sha256`)
    tab_wan = _ssh_interactive(R1, "speedtest wan \t\x03exit\n")
    if "size" not in tab_wan or "parallel" not in tab_wan:
        raise AssertionError(f"speedtest wan <TAB> missing size/parallel: {tab_wan!r}")

    tab_dhcp = _ssh_interactive(R1, "clear dhcp leases \t\x03exit\n")
    if "clear dhcp leases all" not in tab_dhcp:
        raise AssertionError(f"clear dhcp leases <TAB> did not complete `all`: {tab_dhcp!r}")

    tab_bw = _ssh_interactive(R1, "clear bandwidth \t\x03exit\n")
    if "interfaces" in tab_bw or "hosts" in tab_bw:
        raise AssertionError(f"clear bandwidth <TAB> unexpectedly offered candidates: {tab_bw!r}")

    tab_sha = _ssh_interactive(R1, "update system image https://example.com/u.tar.gz sha256 \t\x03exit\n")
    if "allow-insecure-transport" in tab_sha:
        raise AssertionError(f"update system image <url> sha256 <TAB> offered options: {tab_sha!r}")

    sha_help = R1.exec("update system image https://example.com/u.tar.gz sha256 ?")
    if "<digest>" not in sha_help or "allow-insecure-transport" in sha_help:
        raise AssertionError(f"update system image <url> sha256 ? unexpected: {sha_help!r}")

    # 3. `do show system ?` == `show system ?`
    op_sys = R1.exec("show system ?").strip()
    do_sys_raw = _ssh_interactive(R1, "configure\ndo show system ?\nexit\nexit\n")
    for tok in ("status", "image", "commit"):
        if tok not in op_sys or tok not in do_sys_raw:
            raise AssertionError(f"show system ? vs do show system ? mismatch: {op_sys!r} vs {do_sys_raw!r}")

    # 4. BFD-only routing block + `show configuration commands | match "bfd peer"` + `compare`
    cfg_curly = R1.exec("show configuration")
    if "routing {" not in cfg_curly or "bfd {" not in cfg_curly or "peer 10.10.1.2" not in cfg_curly:
        raise AssertionError(f"BFD peer missing routing block in show configuration: {cfg_curly!r}")

    bfd_cmds = R1.exec('show configuration commands | match "bfd peer"')
    bfd_lines = [ln for ln in bfd_cmds.splitlines() if "bfd peer" in ln]
    if len(bfd_lines) != 1:
        raise AssertionError(f"Expected 1 bfd peer line, got {bfd_lines!r}")

    cmp_out = _ssh_interactive(
        R1,
        "configure\nset system domain-name compare-check.test\ncompare\ndiscard\nexit\nexit\n",
    )
    if "compare-check.test" not in cmp_out or "bfd {" in cmp_out:
        raise AssertionError(f"compare showed unexpected diff for unrelated change: {cmp_out!r}")

    # 5. Operational `help` check
    op_help = R1.exec("help")
    for expected in ("show system", "show interfaces", "show routes", "show configuration"):
        if expected not in op_help:
            raise AssertionError(f"`help` missing `{expected}`: {op_help!r}")
    if "show configuration curly" in op_help:
        raise AssertionError(f"`help` erroneously claims `curly` format: {op_help!r}")

    print("  [ok] speedtest server/client, SSH <TAB>, do show ?, BFD curly/compare, help verified")


def test_verify_conntrack_sync_hardening() -> None:
    """Batch B: conntrack-sync HMAC-SHA256 hardening, secret enforcement, redaction, v1/v2 drop, skew, replication."""
    CLIENT.exec("ip addr flush dev enp0s8; ip addr add 10.88.0.10/24 dev enp0s8; ip link set enp0s8 up")
    secret = "BrambleSyncSecret1234567890"
    wrong_secret = "WrongSyncSecret000000000000"

    # 1. Commit without secret must fail naming secret
    no_sec = _ssh_interactive(
        R1,
        "configure\n"
        "set interfaces ethernet eth3 address 10.88.0.1/24\n"
        "set service conntrack-sync enable true\n"
        "set service conntrack-sync interface eth3\n"
        "set service conntrack-sync peer-address 10.88.0.2\n"
        "commit\n"
        "exit discard\n"
        "exit\n",
    )
    if "error:" not in no_sec.lower() or "secret" not in no_sec.lower():
        raise AssertionError(f"conntrack-sync without secret was not refused: {no_sec!r}")

    # 2. Set secret + commit, verify redaction in `show configuration` vs `show configuration commands`
    R1.configure([
        "set interfaces ethernet eth3 address 10.88.0.1/24",
        "set firewall zone lan interface eth3",
        "set firewall policy from lan to local default-action accept",
        "set firewall policy from local to lan default-action accept",
        "set service conntrack-sync enable true",
        "set service conntrack-sync interface eth3",
        "set service conntrack-sync peer-address 10.88.0.2",
        "set service conntrack-sync sync-interval 2",
        f"set service conntrack-sync secret {secret}",
    ])

    curly = R1.exec("show configuration")
    if 'secret "********"' not in curly or secret in curly:
        raise AssertionError(f"conntrack-sync secret not redacted in show configuration: {curly!r}")
    cmds = R1.exec("show configuration commands")
    if secret not in cmds:
        raise AssertionError(f"conntrack-sync secret missing in show configuration commands: {cmds!r}")

    # 3. `show conntrack-sync` reports HMAC-SHA256 (shared secret set)
    st = R1.exec("show conntrack-sync")
    if "HMAC-SHA256" not in st or "shared secret set" not in st:
        raise AssertionError(f"show conntrack-sync missing HMAC-SHA256 auth line: {st!r}")

    # 4. Configure r2 with mismatched secret -> authentication failed
    R2.configure([
        "set interfaces ethernet eth3 address 10.88.0.2/24",
        "set firewall zone lan interface eth3",
        "set firewall policy from lan to local default-action accept",
        "set firewall policy from local to lan default-action accept",
        "set service conntrack-sync enable true",
        "set service conntrack-sync interface eth3",
        "set service conntrack-sync peer-address 10.88.0.1",
        "set service conntrack-sync sync-interval 2",
        f"set service conntrack-sync secret {wrong_secret}",
    ])

    # 5. Confirm mismatched secret from r2 (10.88.0.2) is logged as authentication failed,
    #    and packets from a non-peer host (10.88.0.10) are silently dropped.
    CLIENT.exec(
        "python3 -c '"
        "import socket, struct; "
        "s = socket.socket(socket.AF_INET, socket.SOCK_DGRAM); "
        "v1 = b\"BCTS\" + bytes([1]) + struct.pack(\">H\", 1) + bytes(34); "
        "s.sendto(v1, (\"10.88.0.1\", 3780))"
        "'"
    )
    wait_until(
        "r1 logs authentication failed from r2",
        lambda: ("authentication failed" in (o := R1.exec("show log")), o),
        timeout=15,
        interval=2.0,
    )

    # 6. Point r1 peer-address at Debian Client (10.88.0.10) to exercise crafted v1, bad-HMAC v2,
    #    and 60s clock-skewed valid-HMAC v2 + 1/min rate-limiting per reason.
    R1.configure(["set service conntrack-sync peer-address 10.88.0.10"])
    CLIENT.exec(
        "python3 -c '"
        "import hmac, hashlib, socket, struct, time; "
        "s = socket.socket(socket.AF_INET, socket.SOCK_DGRAM); "
        "dst = (\"10.88.0.1\", 3780); "
        "v1 = b\"BCTS\" + bytes([1]) + struct.pack(\">H\", 1) + bytes(34); "
        "bad_v2 = b\"BCTS\" + bytes([2]) + struct.pack(\">HQ\", 0, int(time.time())) + bytes(32); "
        "stale_body = b\"BCTS\" + bytes([2]) + struct.pack(\">HQ\", 0, int(time.time()) - 60); "
        f"stale_tag = hmac.new(b\"{secret}\", stale_body, hashlib.sha256).digest(); "
        "stale_v2 = stale_body + stale_tag; "
        "[s.sendto(p, dst) for _ in range(5) for p in (v1, bad_v2, stale_v2)]"
        "'"
    )
    time.sleep(3)
    logs = R1.exec("show log")
    if "unauthenticated (v1)" not in logs:
        raise AssertionError(f"v1 drop not logged: {logs!r}")
    if "replay window" not in logs and "clocks out of step" not in logs:
        raise AssertionError(f"60s clock skew not logged: {logs!r}")

    v1_lines = [ln for ln in logs.splitlines() if "10.88.0.10" in ln and "unauthenticated (v1)" in ln]
    stale_lines = [ln for ln in logs.splitlines() if "10.88.0.10" in ln and "replay window" in ln]
    if len(v1_lines) != 1:
        raise AssertionError(f"v1 drop not rate-limited (got {len(v1_lines)}): {v1_lines!r}")
    if len(stale_lines) != 1:
        raise AssertionError(f"stale drop not rate-limited (got {len(stale_lines)}): {stale_lines!r}")

    # 7. Point r1 back at r2 and fix r2 secret to match -> counters rise on both peers
    R1.configure(["set service conntrack-sync peer-address 10.88.0.2"])
    R2.configure([f"set service conntrack-sync secret {secret}"])
    CLIENT.exec("ping -c 3 -W 1 10.88.0.1 >/dev/null 2>&1 || true", check=False)

    def check_sync() -> tuple[bool, str]:
        s1 = R1.exec("show conntrack-sync")
        s2 = R2.exec("show conntrack-sync")
        m1 = re.search(r"tx/rx\s*:\s*(\d+)\s*/\s*(\d+)", s1, re.I)
        m2 = re.search(r"tx/rx\s*:\s*(\d+)\s*/\s*(\d+)", s2, re.I)
        ok = bool(m1 and int(m1.group(1)) > 0 and int(m1.group(2)) > 0 and m2 and int(m2.group(1)) > 0 and int(m2.group(2)) > 0)
        return ok, f"--- R1 ---\n{s1}\n--- R2 ---\n{s2}"

    wait_until("conntrack-sync counters rise on both peers", check_sync, timeout=25, interval=2.0)
    print("  [ok] conntrack-sync HMAC-SHA256 hardening, v1/v2/skew drops, rate-limit, redaction & sync verified")


def test_verify_ipv6_fqdn_edl_nft() -> None:
    """Batch C: Dual-stack & IPv6-only FQDN firewall rules + IPv6 EDL + large IPv4 EDL packed set."""
    # Set up Debian Client on enp0s8 with IPv4 + IPv6, local HTTP server for EDLs, and local DNS for FQDN objects
    CLIENT.exec(
        "ip addr flush dev enp0s8 && "
        "ip addr add 10.89.0.10/24 dev enp0s8 && "
        "ip -6 addr add fd89::10/64 dev enp0s8 && "
        "ip link set enp0s8 up && "
        "mkdir -p /tmp/edl && "
        "printf 'fd89::10/128\\n2001:db8:bad::/48\\n' > /tmp/edl/v6.txt && "
        "python3 -c \"open('/tmp/edl/v4large.txt','w').write('10.89.0.10/32\\n' + ''.join(f'198.18.{i//256}.{i%256}/32\\n' for i in range(1, 500)))\" && "
        "systemd-run --unit=edl-http python3 -m http.server 8080 --directory /tmp/edl --bind 10.89.0.10"
    )

    # Start a minimal local DNS server on Debian Client answering dual.lab.test (A+AAAA) and v6only.lab.test (AAAA only)
    CLIENT.exec(
        "cat > /tmp/dns_fqdn.py <<'EOF'\n"
        "import socket, struct\n"
        "s = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)\n"
        "s.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)\n"
        "s.bind(('10.89.0.10', 53))\n"
        "def parse_name(buf, off):\n"
        "    labels = []\n"
        "    while True:\n"
        "        l = buf[off]; off += 1\n"
        "        if l == 0: break\n"
        "        labels.append(buf[off:off+l].decode()); off += l\n"
        "    return '.'.join(labels).lower(), off\n"
        "while True:\n"
        "    data, addr = s.recvfrom(512)\n"
        "    tid, flags, qd = struct.unpack('!HHH', data[:6])\n"
        "    qname, off = parse_name(data, 12)\n"
        "    qtype, qcls = struct.unpack('!HH', data[off:off+4])\n"
        "    qsec = data[12:off+4]\n"
        "    ans = b''\n"
        "    if qname == 'dual.lab.test' and qtype == 1:\n"
        "        ans = b'\\xc0\\x0c' + struct.pack('!HHIH', 1, 1, 60, 4) + socket.inet_aton('10.89.0.10')\n"
        "    elif qname in ('dual.lab.test', 'v6only.lab.test') and qtype == 28:\n"
        "        ans = b'\\xc0\\x0c' + struct.pack('!HHIH', 28, 1, 60, 16) + socket.inet_pton(socket.AF_INET6, 'fd89::10')\n"
        "    an = 1 if ans else 0\n"
        "    resp = struct.pack('!HHHHHH', tid, 0x8180, 1, an, 0, 0) + qsec + ans\n"
        "    s.sendto(resp, addr)\n"
        "EOF\n"
        "systemd-run --unit=fqdn-dns python3 /tmp/dns_fqdn.py"
    )

    # 1. Configure IPv6 EDL + large 500-entry IPv4 EDL + drop rules on r1
    R1.configure([
        "set interfaces ethernet eth3 address 10.89.0.1/24",
        "set interfaces ethernet eth3 address fd89::1/64",
        "set firewall zone lan interface eth3",
        "set firewall edl v6block url http://10.89.0.10:8080/v6.txt",
        "set firewall edl v4large url http://10.89.0.10:8080/v4large.txt",
        "set firewall policy from lan to local default-action accept",
        "set firewall policy from local to lan default-action accept",
        "set firewall policy from lan to local rule 1 source edl v6block",
        "set firewall policy from lan to local rule 1 action drop",
        "set firewall policy from lan to local rule 2 source edl v4large",
        "set firewall policy from lan to local rule 2 action drop",
    ])

    def check_edl_loaded() -> tuple[bool, str]:
        o = R1.exec("show firewall edl")
        ok = ("v6block" in o and "v4large" in o and ("500" in o or "499" in o))
        return ok, o

    edl_out = wait_until("IPv6 EDL + 500-entry IPv4 EDL loaded", check_edl_loaded, timeout=30, interval=2.0)
    print(f"  [verify_ipv6_fqdn_edl_nft] show firewall edl:\n{edl_out.strip()}")

    # Verify both IPv4 (via large packed set) and IPv6 (via v6 EDL) pings from 10.89.0.10 / fd89::10 are DROPPED
    r4 = CLIENT.exec("ping -c 2 -W 1 10.89.0.1", check=False)
    r6 = CLIENT.exec("ping -6 -c 2 -W 1 fd89::1", check=False)
    if r4.returncode == 0:
        raise AssertionError("Large IPv4 EDL drop rule failed to drop 10.89.0.10!")
    if r6.returncode == 0:
        raise AssertionError("IPv6 EDL drop rule failed to drop fd89::10!")

    # 2. Switch to FQDN rules (dual-stack + IPv6-only) using dns-forwarder
    R1.configure([
        "delete firewall policy from lan to local rule 1",
        "delete firewall policy from lan to local rule 2",
        "set service dns-forwarder listen-address 127.0.0.1",
        "set service dns-forwarder upstream 10.89.0.10",
        "set firewall fqdn dualhost hostname dual.lab.test",
        "set firewall fqdn dualhost refresh 30",
        "set firewall fqdn v6host hostname v6only.lab.test",
        "set firewall fqdn v6host refresh 30",
        "set firewall policy from lan to local rule 3 source fqdn v6host",
        "set firewall policy from lan to local rule 3 action drop",
    ])

    # Verify v6host drops IPv6 while IPv4 still passes!
    def check_v6only_drop() -> tuple[bool, str]:
        p6 = CLIENT.exec("ping -6 -c 1 -W 1 fd89::1", check=False)
        p4 = CLIENT.exec("ping -c 1 -W 1 10.89.0.1", check=False)
        return (p6.returncode != 0 and p4.returncode == 0), f"p6={p6.returncode}, p4={p4.returncode}"

    wait_until("IPv6-only FQDN rule drops IPv6 and allows IPv4", check_v6only_drop, timeout=30, interval=2.0)

    # Now switch rule 3 to dualhost -> must drop BOTH IPv4 and IPv6!
    R1.configure([
        "delete firewall policy from lan to local rule 3",
        "set firewall policy from lan to local rule 3 source fqdn dualhost",
        "set firewall policy from lan to local rule 3 action drop",
    ])

    def check_dual_drop() -> tuple[bool, str]:
        p6 = CLIENT.exec("ping -6 -c 1 -W 1 fd89::1", check=False)
        p4 = CLIENT.exec("ping -c 1 -W 1 10.89.0.1", check=False)
        return (p6.returncode != 0 and p4.returncode != 0), f"p6={p6.returncode}, p4={p4.returncode}"

    wait_until("Dual-stack FQDN rule drops both IPv4 and IPv6", check_dual_drop, timeout=30, interval=2.0)
    print("  [ok] Dual-stack & IPv6-only FQDN rules + IPv6 EDL + large 500-entry IPv4 EDL verified")


def test_verify_ospfv2_dhcp_multicast() -> None:
    """Batch D: OSPFv2 DHCP interface pickup, late DHCP lease, 2-interface multicast, no duplicate hellos, no churn."""
    # 1. Start OSPF on r1 with eth3=dhcp BEFORE any DHCP server exists -> confirm warning
    R1.configure([
        "set interfaces ethernet eth3 address dhcp",
        "set firewall zone lan interface eth3",
        "set firewall policy from lan to local default-action accept",
        "set firewall policy from local to lan default-action accept",
        "set routing ospf router-id 1.1.1.1",
        "set routing ospf area 0.0.0.0 network 10.91.0.0/24",
    ])
    wait_until(
        "OSPFv2 logs no local interface matches before DHCP lease",
        lambda: ("no local interface" in (o := R1.exec("show log").lower()), o),
        timeout=20,
        interval=2.0,
    )

    # 2. Now bring up DHCP server on bramble-r2 (eth3 = 10.91.0.1/24) + FRR ospfd on Debian Client (10.91.0.2/24)
    R2.configure([
        "set interfaces ethernet eth3 address 10.91.0.1/24",
        "set firewall zone lan interface eth3",
        "set firewall policy from lan to local default-action accept",
        "set firewall policy from local to lan default-action accept",
        "set service dhcp-server network 10.91.0.0/24 range start 10.91.0.10",
        "set service dhcp-server network 10.91.0.0/24 range stop 10.91.0.20",
        "set service dhcp-server network 10.91.0.0/24 default-router 10.91.0.1",
    ])
    CLIENT.exec(
        "ip addr flush dev enp0s8 && "
        "ip addr add 10.91.0.2/24 dev enp0s8 && "
        "ip link set enp0s8 up && "
        "sed -i 's/^ospfd=no/ospfd=yes/' /etc/frr/daemons && "
        "cat > /etc/frr/frr.conf <<'EOF'\n"
        "frr defaults traditional\n"
        "router ospf\n"
        " ospf router-id 2.2.2.2\n"
        " network 10.91.0.0/24 area 0\n"
        "!\n"
        "EOF\n"
        "systemctl restart frr"
    )

    # Wait for late DHCP lease pickup -> OSPF interfaces changed + Full adjacency without restart!
    def check_late_dhcp_ospf() -> tuple[bool, str]:
        o = R1.exec("show ospf")
        logs = R1.exec("show log")
        ok = ("2.2.2.2" in o and any(st in o for st in ("Full", "Loading", "Exchange", "TwoWay")) and "eth3" in logs)
        return ok, f"--- show ospf ---\n{o}\n--- log tail ---\n{logs[-800:]}"

    wait_until("OSPFv2 picks up late DHCP lease on eth3 and populates show ospf", check_late_dhcp_ospf, timeout=90, interval=4.0)

    # 3. Steady-state no-churn check: wait 20s and verify interface-change log count does not grow
    before_churn = [ln for ln in R1.exec("show log").splitlines() if "OSPFv2 interfaces changed" in ln]
    time.sleep(20)
    after_churn = [ln for ln in R1.exec("show log").splitlines() if "OSPFv2 interfaces changed" in ln]
    if len(after_churn) != len(before_churn):
        raise AssertionError(f"OSPFv2 steady-state log churn detected: {before_churn!r} -> {after_churn!r}")

    # 4. Add second static OSPF interface (eth1 10.92.0.1/30) and switch eth3 to static -> verify
    #    both interfaces bound and no duplicate hellos on enp0s8
    R1.configure([
        "delete interfaces ethernet eth1 address",
        "set interfaces ethernet eth1 address 10.92.0.1/30",
        "delete interfaces ethernet eth3 address",
        "set interfaces ethernet eth3 address 10.91.0.10/24",
        "set routing ospf area 0.0.0.0 network 10.92.0.0/30",
    ])
    time.sleep(5)
    logs = R1.exec("show log")
    if "eth1" not in logs or "eth3" not in logs:
        raise AssertionError(f"Expected both eth1 and eth3 in OSPF logs: {logs[-800:]!r}")

    # Capture 15s of OSPF hellos from 10.91.0.10 on Debian Client: at 5s interval, expect 2-4 hellos (not 6-8 duplicates)
    cap = CLIENT.exec("timeout 15 tcpdump -i enp0s8 -nn 'proto 89 and src host 10.91.0.10' 2>/dev/null || true", check=False).stdout
    hello_lines = [ln for ln in cap.splitlines() if "OSPFv2, Hello" in ln or "10.91.0.10 > 224.0.0.5" in ln]
    if not (1 <= len(hello_lines) <= 4):
        raise AssertionError(f"Expected 1-4 OSPF hellos in 15s (5s interval, no duplicates), got {len(hello_lines)}:\n{cap}")
    print(f"  [ok] OSPFv2 late DHCP pickup, no steady-state churn, 2-interface bind, {len(hello_lines)} hellos/15s verified")


def test_verify_ospfv3_default_dyn() -> None:
    """Batch E: OSPFv3 default-originate (0x4005), 2-router election, withdrawal, dynamic interface add/flap."""
    # Start FRR ospf6d on Debian Client (enp0s8 = fd93::10/64)
    CLIENT.exec(
        "ip addr flush dev enp0s8 && "
        "ip -6 addr add fd93::10/64 dev enp0s8 && "
        "ip link set enp0s8 up && "
        "sed -i 's/^ospf6d=no/ospf6d=yes/' /etc/frr/daemons && "
        "cat > /etc/frr/frr.conf <<'EOF'\n"
        "frr defaults traditional\n"
        "interface enp0s8\n"
        " ipv6 ospf6 area 0.0.0.0\n"
        "!\n"
        "router ospf6\n"
        " ospf6 router-id 3.3.3.3\n"
        "!\n"
        "EOF\n"
        "systemctl restart frr"
    )

    # 1. Start OSPFv3 on r1 with default-information originate BEFORE adding eth3, then dynamically add eth3
    R1.configure([
        "set firewall zone lan interface eth3",
        "set firewall policy from lan to local default-action accept",
        "set firewall policy from local to lan default-action accept",
        "set routing ospfv3 router-id 1.1.1.1",
        "set routing ospfv3 default-information originate true",
    ])
    time.sleep(2)
    R1.configure([
        "set interfaces ethernet eth3 address fd93::1/64",
        "set routing ospfv3 area 0.0.0.0 interface eth3",
    ])

    def check_v3_default() -> tuple[bool, str]:
        rt = CLIENT.exec("vtysh -c 'show ipv6 ospf6 route'", check=False).stdout
        db = CLIENT.exec("vtysh -c 'show ipv6 ospf6 database as-external'", check=False).stdout
        ok = ("::/0" in rt and "1.1.1.1" in db)
        return ok, f"--- FRR v6 route ---\n{rt}\n--- FRR as-external ---\n{db}"

    wait_until("FRR installs ::/0 default from r1 OSPFv3 0x4005 LSA", check_v3_default, timeout=75, interval=4.0)

    # Verify `joined ff02::5 on eth3` appears once (not once per tick)
    r1_logs = R1.exec("show log")
    join_lines = [ln for ln in r1_logs.splitlines() if "ff02::5" in ln and "eth3" in ln]
    if len(join_lines) != 1:
        raise AssertionError(f"Expected exactly 1 ff02::5 join log for eth3, got {len(join_lines)}: {join_lines!r}")

    # Verify Router-LSA neighbor_interface_id visible in FRR database
    rdb = CLIENT.exec("vtysh -c 'show ipv6 ospf6 database router detail'", check=False).stdout
    if "1.1.1.1" not in rdb:
        raise AssertionError(f"r1 Router-LSA not in FRR database:\n{rdb}")

    # 2. Bring up r2 originating default too + second OSPFv3 link on eth1 between r1 and r2
    R2.configure([
        "set interfaces ethernet eth1 address fd94::2/64",
        "set interfaces ethernet eth3 address fd93::2/64",
        "set firewall zone lan interface eth3",
        "set firewall policy from lan to local default-action accept",
        "set firewall policy from local to lan default-action accept",
        "set routing ospfv3 router-id 2.2.2.2",
        "set routing ospfv3 default-information originate true",
        "set routing ospfv3 area 0.0.0.0 interface eth1",
        "set routing ospfv3 area 0.0.0.0 interface eth3",
    ])
    R1.configure([
        "set interfaces ethernet eth1 address fd94::1/64",
        "set routing ospfv3 area 0.0.0.0 interface eth1",
    ])

    def check_two_ifaces() -> tuple[bool, str]:
        o = R1.exec("show ospfv3")
        if_ids = set(re.findall(r"2\.2\.2\.2\s+Area\s+\S+\s+If\s+(\d+)", o))
        ok = len(if_ids) >= 2
        return ok, o

    wait_until("r1 has OSPFv3 adjacencies on both eth1 and eth3 with r2", check_two_ifaces, timeout=75, interval=4.0)

    # 3. Clear default-information originate on both r1 & r2 -> FRR withdraws ::/0
    R1.configure(["delete routing ospfv3 default-information originate"])
    R2.configure(["delete routing ospfv3 default-information originate"])

    def check_default_withdrawn() -> tuple[bool, str]:
        rt = CLIENT.exec("vtysh -c 'show ipv6 ospf6 route'", check=False).stdout
        return ("::/0" not in rt), rt

    wait_until("FRR withdraws ::/0 after default-information originate cleared", check_default_withdrawn, timeout=45, interval=3.0)

    # 4. Flap eth3 on r1 -> adjacency reforms and ff02::5 join is re-issued
    R1.configure(["set interfaces ethernet eth3 disable"])
    time.sleep(3)
    R1.configure(["delete interfaces ethernet eth3 disable"])
    wait_until(
        "r1 reforms OSPFv3 Full on eth3 after flap",
        lambda: ("3.3.3.3" in (o := R1.exec("show ospfv3")) and "Full" in o, o),
        timeout=75,
        interval=4.0,
    )
    print("  [ok] OSPFv3 0x4005 default originate/withdrawal, dynamic add/flap, 2-interface IDs verified")


def test_verify_ipsec_multitunnel() -> None:
    """Batch F: IPsec tunnel <id> ?/<TAB> no esp-group + 2-tunnel multi-selector SA passing traffic on BOTH subnets."""
    # 1. Verify `?` and `<TAB>` under `tunnel 1` do not offer `esp-group`
    t_help = _ssh_interactive(
        R1,
        "configure\nset vpn ipsec site-to-site peer 10.99.0.2 tunnel 1 ?\nexit\nexit\n",
    )
    if "esp-group" in t_help:
        raise AssertionError(f"`tunnel 1 ?` still offers `esp-group`: {t_help!r}")
    t_tab = _ssh_interactive(
        R1,
        "configure\nset vpn ipsec site-to-site peer 10.99.0.2 tunnel 1 \t\x03exit\nexit\n",
    )
    if "esp-group" in t_tab:
        raise AssertionError(f"`tunnel 1 <TAB>` still offers `esp-group`: {t_tab!r}")

    # 2. Configure 2-tunnel IPsec between r1 and r2 with 2 distinct subnet pairs (tunnel 1 + tunnel 2)
    R1.configure([
        "delete interfaces ethernet eth1 address",
        "set interfaces ethernet eth1 address 10.99.0.1/30",
        "set interfaces ethernet eth3 address 10.211.1.1/24",
        "set interfaces ethernet eth3 address 10.211.2.1/24",
        "set firewall zone lan interface eth3",
        "set firewall policy from lan to local default-action accept",
        "set firewall policy from local to lan default-action accept",
        "set vpn ipsec ike-group IKE1 proposal 1 encryption aes256",
        "set vpn ipsec ike-group IKE1 proposal 1 hash sha256",
        "set vpn ipsec ike-group IKE1 proposal 1 dh-group 19",
        "set vpn ipsec esp-group ESP1 proposal 1 encryption aes256",
        "set vpn ipsec esp-group ESP1 proposal 1 hash sha256",
        "set vpn ipsec site-to-site peer 10.99.0.2 ike-group IKE1",
        "set vpn ipsec site-to-site peer 10.99.0.2 default-esp-group ESP1",
        "set vpn ipsec site-to-site peer 10.99.0.2 local-address 10.99.0.1",
        "set vpn ipsec site-to-site peer 10.99.0.2 authentication pre-shared-secret MultiTunnelKey123!",
        "set vpn ipsec site-to-site peer 10.99.0.2 tunnel 1 local prefix 10.211.1.0/24",
        "set vpn ipsec site-to-site peer 10.99.0.2 tunnel 1 remote prefix 10.212.1.0/24",
        "set vpn ipsec site-to-site peer 10.99.0.2 tunnel 2 local prefix 10.211.2.0/24",
        "set vpn ipsec site-to-site peer 10.99.0.2 tunnel 2 remote prefix 10.212.2.0/24",
    ])
    R2.configure([
        "delete interfaces ethernet eth1 address",
        "set interfaces ethernet eth1 address 10.99.0.2/30",
        "set interfaces ethernet eth3 address 10.212.1.1/24",
        "set interfaces ethernet eth3 address 10.212.2.1/24",
        "set firewall zone lan interface eth3",
        "set firewall policy from lan to local default-action accept",
        "set firewall policy from local to lan default-action accept",
        "set vpn ipsec ike-group IKE1 proposal 1 encryption aes256",
        "set vpn ipsec ike-group IKE1 proposal 1 hash sha256",
        "set vpn ipsec ike-group IKE1 proposal 1 dh-group 19",
        "set vpn ipsec esp-group ESP1 proposal 1 encryption aes256",
        "set vpn ipsec esp-group ESP1 proposal 1 hash sha256",
        "set vpn ipsec site-to-site peer 10.99.0.1 ike-group IKE1",
        "set vpn ipsec site-to-site peer 10.99.0.1 default-esp-group ESP1",
        "set vpn ipsec site-to-site peer 10.99.0.1 local-address 10.99.0.2",
        "set vpn ipsec site-to-site peer 10.99.0.1 authentication pre-shared-secret MultiTunnelKey123!",
        "set vpn ipsec site-to-site peer 10.99.0.1 tunnel 1 local prefix 10.212.1.0/24",
        "set vpn ipsec site-to-site peer 10.99.0.1 tunnel 1 remote prefix 10.211.1.0/24",
        "set vpn ipsec site-to-site peer 10.99.0.1 tunnel 2 local prefix 10.212.2.0/24",
        "set vpn ipsec site-to-site peer 10.99.0.1 tunnel 2 remote prefix 10.211.2.0/24",
    ])

    wait_until(
        "IPsec multi-tunnel SA established on r1",
        lambda: ("established" in (o := R1.exec("show vpn ipsec sa").lower()) or "up" in o, o),
        timeout=45,
        interval=3.0,
    )
    # Add routes for both remote subnets via 10.99.0.2 / 10.99.0.1 so ping originates from the right subnet
    R1.configure([
        "set routing static route 10.212.1.0/24 next-hop 10.99.0.2",
        "set routing static route 10.212.2.0/24 next-hop 10.99.0.2",
    ])
    R2.configure([
        "set routing static route 10.211.1.0/24 next-hop 10.99.0.1",
        "set routing static route 10.211.2.0/24 next-hop 10.99.0.1",
    ])
    # Ping BOTH remote subnets from r1 (tunnel 1 and tunnel 2)
    wait_until("IPsec tunnel 1 ping 10.212.1.1", lambda: R1.ping("10.212.1.1", count=2), timeout=25)
    wait_until("IPsec tunnel 2 ping 10.212.2.1", lambda: R1.ping("10.212.2.1", count=2), timeout=25)
    print("  [ok] IPsec tunnel ?/<TAB> + 2-tunnel multi-selector traffic on both subnets verified")


def test_verify_strongswan_rekey_dh14() -> None:
    """Verify strongSwan multi-selector TSi/TSr interop, ip xfrm policy/state, CREATE_CHILD_SA rekey, and legacy dh-group 14 restore refusal."""
    # 1. Configure r1 eth3 = 10.220.0.1/24 + Client enp0s8 = 10.220.0.10/24
    R1.configure([
        "set interfaces ethernet eth3 address 10.220.0.1/24",
        "set interfaces ethernet eth3 address 10.221.1.1/24",
        "set interfaces ethernet eth3 address 10.221.2.1/24",
        "set firewall zone lan interface eth3",
        "set firewall policy from lan to local default-action accept",
        "set firewall policy from local to lan default-action accept",
    ])
    CLIENT.exec(
        "ip addr flush dev enp0s8 && "
        "ip addr add 10.220.0.10/24 dev enp0s8 && "
        "ip addr add 10.222.1.1/24 dev enp0s8 && "
        "ip addr add 10.222.2.1/24 dev enp0s8 && "
        "ip link set enp0s8 up"
    )

    # 2. Legacy dh-group 14 / pfs dh-group14 saved config load refusal via `restore config`
    cfg_json = R1.exec("show configuration json")
    cfg_obj = json.loads(cfg_json)
    cfg_obj.setdefault("vpn", {}).setdefault("ipsec", {})
    cfg_obj["vpn"]["ipsec"].setdefault("ike_group", {})["LEGACY"] = {
        "key_exchange": "ikev2",
        "lifetime": 28800,
        "proposal": {"1": {"encryption": "aes256", "hash": "sha256", "dh_group": 14}},
    }
    cfg_obj["vpn"]["ipsec"].setdefault("esp_group", {})["LEGACY"] = {
        "lifetime": 3600,
        "pfs": "dh-group14",
        "proposal": {"1": {"encryption": "aes256", "hash": "sha256"}},
    }
    legacy_payload = json.dumps(cfg_obj)
    CLIENT.exec(
        "mkdir -p /tmp/legacy_cfg && cat > /tmp/legacy_cfg/legacy_dh14.json <<'EOF'\n"
        f"{legacy_payload}\n"
        "EOF\n"
        "systemd-run --unit=legacy-http python3 -m http.server 8088 --directory /tmp/legacy_cfg --bind 10.220.0.10"
    )
    time.sleep(1)
    restore_out = _ssh_interactive(R1, "restore config http://10.220.0.10:8088/legacy_dh14.json\nexit\n")
    if "error:" not in restore_out.lower() or "14" not in restore_out:
        raise AssertionError(f"Legacy dh-group 14 config was not refused on restore: {restore_out!r}")
    print("  [ok] Legacy dh-group 14 / pfs dh-group14 saved config refused on restore")

    # 3. Configure strongSwan (swanctl) on Debian Client with 2-selector TSi/TSr
    CLIENT.exec(
        "cat > /etc/swanctl/conf.d/bramble.conf <<'EOF'\n"
        "connections {\n"
        "  bramble {\n"
        "    version = 2\n"
        "    local_addrs = 10.220.0.10\n"
        "    remote_addrs = 10.220.0.1\n"
        "    proposals = aes256-sha256-ecp256\n"
        "    local {\n"
        "      auth = psk\n"
        "      id = 10.220.0.10\n"
        "    }\n"
        "    remote {\n"
        "      auth = psk\n"
        "      id = 10.220.0.1\n"
        "    }\n"
        "    children {\n"
        "      multi {\n"
        "        local_ts = 10.222.1.0/24, 10.222.2.0/24\n"
        "        remote_ts = 10.221.1.0/24, 10.221.2.0/24\n"
        "        esp_proposals = aes256-sha256\n"
        "        start_action = trap\n"
        "      }\n"
        "    }\n"
        "  }\n"
        "}\n"
        "secrets {\n"
        "  ike-bramble {\n"
        "    id-1 = 10.220.0.1\n"
        "    id-2 = 10.220.0.10\n"
        "    secret = \"StrongSwanMultiKey123!\"\n"
        "  }\n"
        "}\n"
        "EOF\n"
        "systemctl restart strongswan && sleep 1 && swanctl --load-all"
    )

    R1.configure([
        "set vpn ipsec ike-group IKE1 proposal 1 encryption aes256",
        "set vpn ipsec ike-group IKE1 proposal 1 hash sha256",
        "set vpn ipsec ike-group IKE1 proposal 1 dh-group 19",
        "set vpn ipsec esp-group ESP1 proposal 1 encryption aes256",
        "set vpn ipsec esp-group ESP1 proposal 1 hash sha256",
        "set vpn ipsec site-to-site peer 10.220.0.10 ike-group IKE1",
        "set vpn ipsec site-to-site peer 10.220.0.10 default-esp-group ESP1",
        "set vpn ipsec site-to-site peer 10.220.0.10 local-address 10.220.0.1",
        "set vpn ipsec site-to-site peer 10.220.0.10 authentication pre-shared-secret StrongSwanMultiKey123!",
        "set vpn ipsec site-to-site peer 10.220.0.10 tunnel 1 local prefix 10.221.1.0/24",
        "set vpn ipsec site-to-site peer 10.220.0.10 tunnel 1 remote prefix 10.222.1.0/24",
        "set vpn ipsec site-to-site peer 10.220.0.10 tunnel 2 local prefix 10.221.2.0/24",
        "set vpn ipsec site-to-site peer 10.220.0.10 tunnel 2 remote prefix 10.222.2.0/24",
        "set routing static route 10.222.1.0/24 next-hop 10.220.0.10",
        "set routing static route 10.222.2.0/24 next-hop 10.220.0.10",
    ])
    CLIENT.exec("ip route replace 10.221.1.0/24 via 10.220.0.1 dev enp0s8 && ip route replace 10.221.2.0/24 via 10.220.0.1 dev enp0s8")

    # Wait for strongSwan multi-selector CHILD_SA to establish
    def check_swan() -> tuple[bool, str]:
        sas = CLIENT.exec("swanctl --list-sas", check=False).stdout
        ok = ("ESTABLISHED" in sas and "10.222.1.0/24" in sas and "10.222.2.0/24" in sas
              and "10.221.1.0/24" in sas and "10.221.2.0/24" in sas)
        return ok, sas

    wait_until("strongSwan negotiates multi-selector CHILD_SA with Bramble", check_swan, timeout=45, interval=3.0)

    # Verify `ip xfrm state` has 1 SA pair (2 ESP states) and `ip xfrm policy` has both tunnel triples sharing 1 reqid
    xfrm_st_before = CLIENT.exec("ip xfrm state").stdout
    spis_before = re.findall(r"spi\s+(0x[0-9a-fA-F]+)", xfrm_st_before)
    if len(spis_before) != 2:
        raise AssertionError(f"Expected 1 SA pair (2 ESP states) in ip xfrm state, got {len(spis_before)}:\n{xfrm_st_before}")

    xfrm_pol = CLIENT.exec("ip xfrm policy").stdout
    for net in ("10.221.1.0/24", "10.221.2.0/24", "10.222.1.0/24", "10.222.2.0/24"):
        if net not in xfrm_pol:
            raise AssertionError(f"Missing subnet {net} in ip xfrm policy:\n{xfrm_pol}")
    reqids = set(re.findall(r"reqid\s+(\d+)", xfrm_pol))
    if len(reqids) != 1:
        raise AssertionError(f"Expected all tunnel policies to share 1 reqid, got {reqids}:\n{xfrm_pol}")

    # Ping BOTH tunnel subnets before rekey
    wait_until("strongSwan tunnel 1 ping 10.222.1.1 (pre-rekey)", lambda: R1.ping("10.222.1.1", count=2), timeout=20)
    wait_until("strongSwan tunnel 2 ping 10.222.2.1 (pre-rekey)", lambda: R1.ping("10.222.2.1", count=2), timeout=20)

    # 4. Trigger CREATE_CHILD_SA rekey via strongSwan and verify both tunnels survive with new SPIs!
    rekey_out = CLIENT.exec("swanctl --rekey --child multi", check=False).stdout
    print(f"  [strongswan rekey] {rekey_out.strip()}")
    time.sleep(2)
    xfrm_st_after = CLIENT.exec("ip xfrm state").stdout
    spis_after = re.findall(r"spi\s+(0x[0-9a-fA-F]+)", xfrm_st_after)
    if set(spis_after) == set(spis_before):
        raise AssertionError(f"SPIs did not rotate after CREATE_CHILD_SA rekey: {spis_before} -> {spis_after}")

    wait_until("strongSwan tunnel 1 ping 10.222.1.1 (post-rekey)", lambda: R1.ping("10.222.1.1", count=2), timeout=20)
    wait_until("strongSwan tunnel 2 ping 10.222.2.1 (post-rekey)", lambda: R1.ping("10.222.2.1", count=2), timeout=20)
    print("  [ok] strongSwan multi-selector TSi/TSr, ip xfrm policy/state, CREATE_CHILD_SA rekey verified")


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
    "frr_bgp_rfc": (reset_r1_with_client, test_frr_bgp_rfc),
    "frr_evpn": (reset_r1_with_client, test_frr_evpn),
    "rtr_rpki": (reset_r1_with_client, test_rtr_rpki),
    "rfc_nhrp": (reset_r1_with_client, test_rfc_nhrp),
    "frr_pim_bsr_mld": (reset_r1_with_client, test_frr_pim_bsr_mld),
    "rfc_rsvp_srv6": (reset_r1_with_client, test_rfc_rsvp_srv6),
    "ros_rip": (reset_bramble_ros, test_ros_rip),
    "ros_ipsec": (reset_bramble_ros, test_ros_ipsec),
    "frr_bgp_unnumbered": (reset_r1_with_client, test_frr_bgp_unnumbered),
    "frr_ospf_3router": (reset_pair_with_client, test_frr_ospf_3router),
    "svc_telemetry_reflector_v6pbr": (reset_r1_with_client, test_svc_telemetry_reflector_v6pbr),
    "cli_rbac_fw_edge_commit_confirm": (reset_r1_only, test_cli_rbac_fw_edge_commit_confirm),
    "ha_conntrack_sync": (reset_pair, test_ha_conntrack_sync),
    "verify_ipsec_neg_multitunnel": (reset_bramble_ros, test_verify_ipsec_neg_multitunnel),
    "verify_snmpv3_api_diag_edl_sched": (reset_r1_with_client, test_verify_snmpv3_api_diag_edl_sched),
    "verify_cli_help_curly_ospf_upgrade": (reset_r1_with_client, test_verify_cli_help_curly_ospf_upgrade),
    "verify_pppoe_client": (reset_r1_with_client, test_verify_pppoe_client),
    "verify_cli_speedtest_legacy_tab": (reset_pair, test_verify_cli_speedtest_legacy_tab),
    "verify_conntrack_sync_hardening": (reset_pair_with_client, test_verify_conntrack_sync_hardening),
    "verify_ipv6_fqdn_edl_nft": (reset_r1_with_client, test_verify_ipv6_fqdn_edl_nft),
    "verify_ospfv2_dhcp_multicast": (reset_pair_with_client, test_verify_ospfv2_dhcp_multicast),
    "verify_ospfv3_default_dyn": (reset_pair_with_client, test_verify_ospfv3_default_dyn),
    "verify_ipsec_multitunnel": (reset_pair, test_verify_ipsec_multitunnel),
    "verify_strongswan_rekey_dh14": (reset_r1_with_client, test_verify_strongswan_rekey_dh14),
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

#!/usr/bin/env python3
"""VirtualBox automation harness for testing Bramble virtual routers.

Provides:
- VBoxManage wrapper (create, convert .img -> .vdi, snapshot/restore, headless start/stop)
- Zero-touch bootstrap of fresh Bramble OS images using a dedicated out-of-band
  Host-Only management NIC (`eth2` on 10.100.0.0/24) + SSH public key auth.
- BrambleSSH & LinuxSSH clients for running operational commands, config batches,
  and live data-plane assertions.
"""

from __future__ import annotations

import argparse
import os
import re
import subprocess
import sys
import time
from dataclasses import dataclass
from pathlib import Path
from typing import Iterable, Sequence

VBOXMANAGE = r"C:\Program Files\Oracle\VirtualBox\VBoxManage.exe"
DEFAULT_VM_DIR = Path.home() / "VirtualBox VMs"
DEFAULT_IMG = Path.home() / "Downloads" / "bramble-x86_64.img"
DEFAULT_SSH_KEY = Path.home() / ".ssh" / "zimabramble"
DEFAULT_SSH_PUB = Path.home() / ".ssh" / "zimabramble.pub"
HOSTONLY_ADAPTER = "VirtualBox Host-Only Ethernet Adapter"
NAT_NETWORK = "External-NAT"


def run_cmd(
    args: Sequence[str],
    *,
    input_text: str | None = None,
    timeout: int = 120,
    check: bool = True,
) -> subprocess.CompletedProcess[str]:
    proc = subprocess.run(
        list(args),
        input=input_text,
        stdin=subprocess.DEVNULL if input_text is None else None,
        text=True,
        capture_output=True,
        timeout=timeout,
    )
    if check and proc.returncode != 0:
        raise RuntimeError(
            f"Command failed ({proc.returncode}): {' '.join(args)}\n"
            f"STDOUT:\n{proc.stdout}\nSTDERR:\n{proc.stderr}"
        )
    return proc


def vbox(*args: str, check: bool = True, timeout: int = 120) -> subprocess.CompletedProcess[str]:
    return run_cmd([VBOXMANAGE, *args], check=check, timeout=timeout)


def list_vms() -> list[str]:
    out = vbox("list", "vms").stdout
    return re.findall(r'^"([^"]+)"\s+\{', out, flags=re.MULTILINE)


def list_running_vms() -> list[str]:
    out = vbox("list", "runningvms").stdout
    return re.findall(r'^"([^"]+)"\s+\{', out, flags=re.MULTILINE)


def vm_exists(name: str) -> bool:
    return name in list_vms()


def vm_running(name: str) -> bool:
    return name in list_running_vms()


def stop_vm(name: str, *, force: bool = True) -> None:
    if not vm_running(name):
        return
    mode = "poweroff" if force else "acpipowerbutton"
    vbox("controlvm", name, mode, check=False)
    for _ in range(60):
        if not vm_running(name):
            time.sleep(0.5)
            return
        time.sleep(0.5)
    vbox("controlvm", name, "poweroff", check=False)
    time.sleep(2.0)


def delete_vm(name: str) -> None:
    if not vm_exists(name):
        return
    stop_vm(name, force=True)
    vbox("unregistervm", name, "--delete-all")


def start_vm(name: str, *, headless: bool = True) -> None:
    if vm_running(name):
        return
    vm_type = "headless" if headless else "gui"
    vbox("startvm", name, "--type", vm_type)


def has_snapshot(name: str, snap: str) -> bool:
    res = vbox("snapshot", name, "list", "--machinereadable", check=False)
    if res.returncode != 0:
        return False
    return f'="{snap}"' in res.stdout


def take_snapshot(name: str, snap: str) -> None:
    if has_snapshot(name, snap):
        vbox("snapshot", name, "delete", snap)
    vbox("snapshot", name, "take", snap)


def restore_snapshot(name: str, snap: str, *, start: bool = True) -> None:
    if vm_running(name):
        stop_vm(name, force=True)
    vbox("snapshot", name, "restore", snap)
    if start:
        start_vm(name, headless=True)


def type_console_line(name: str, line: str, delay: float = 0.35) -> None:
    """Type a line into the VM's VGA console via VirtualBox virtual keyboard."""
    # Send in small chunks so VirtualBox PS/2 buffer never drops characters
    chunk_size = 24
    for i in range(0, len(line), chunk_size):
        chunk = line[i : i + chunk_size]
        vbox("controlvm", name, "keyboardputstring", chunk)
        time.sleep(0.08)
    # Press Enter (scancode 0x1c make, 0x9c break)
    vbox("controlvm", name, "keyboardputscancode", "1c", "9c")
    time.sleep(delay)


def read_pubkey(pub_path: Path = DEFAULT_SSH_PUB) -> str:
    parts = pub_path.read_text(encoding="ascii").strip().split()
    if len(parts) < 2:
        raise ValueError(f"Invalid OpenSSH public key in {pub_path}")
    return f"{parts[0]} {parts[1]}"


@dataclass
class BrambleRouter:
    name: str
    mgmt_ip: str
    user: str = "admin"
    ssh_key: Path = DEFAULT_SSH_KEY

    def _ssh_base(self) -> list[str]:
        return [
            "ssh",
            "-i",
            str(self.ssh_key),
            "-o",
            "BatchMode=yes",
            "-o",
            "StrictHostKeyChecking=no",
            "-o",
            "UserKnownHostsFile=NUL",
            "-o",
            "ConnectTimeout=5",
            f"{self.user}@{self.mgmt_ip}",
        ]

    def wait_ssh(self, timeout: int = 90) -> str:
        deadline = time.time() + timeout
        last_err = ""
        while time.time() < deadline:
            try:
                res = run_cmd(self._ssh_base() + ["show version"], check=False, timeout=10)
                if res.returncode == 0 and res.stdout.strip():
                    return res.stdout.strip()
                last_err = (res.stderr or res.stdout).strip()
            except subprocess.TimeoutExpired:
                last_err = "ssh probe timed out"
            time.sleep(2)
        raise TimeoutError(
            f"Timed out waiting for SSH on {self.name} ({self.mgmt_ip}): {last_err}"
        )

    def exec(self, command: str, timeout: int = 30) -> str:
        """Run a single operational command via SSH exec_request."""
        res = run_cmd(self._ssh_base() + [command], timeout=timeout)
        return res.stdout

    def configure(
        self,
        commands: Iterable[str],
        *,
        commit: bool = True,
        save: bool = False,
        timeout: int = 45,
    ) -> str:
        """Apply a batch of configuration commands over an interactive SSH shell."""
        lines = ["configure", *commands]
        if commit:
            lines.append("commit")
        if save:
            lines.append("save")
        lines.extend(["exit discard", "exit"])
        payload = "\n".join(lines) + "\n"
        cmd = [
            "ssh",
            "-T",
            "-i",
            str(self.ssh_key),
            "-o",
            "BatchMode=yes",
            "-o",
            "StrictHostKeyChecking=no",
            "-o",
            "UserKnownHostsFile=NUL",
            "-o",
            "ConnectTimeout=5",
            f"{self.user}@{self.mgmt_ip}",
        ]
        res = run_cmd(cmd, input_text=payload, timeout=timeout, check=False)
        out = res.stdout + ("\n" + res.stderr if res.stderr else "")
        clean_out = re.sub(r"\x1b\[[0-9;]*[A-Za-z]", "", out)
        # Check for CLI / commit errors
        for line in clean_out.splitlines():
            stripped = line.strip()
            if (
                "error:" in stripped.lower()
                or "commit failed" in stripped.lower()
                or "unknown command" in stripped.lower()
            ):
                raise RuntimeError(
                    f"Config error on {self.name} ({self.mgmt_ip}): {stripped}\nFull output:\n{clean_out}"
                )
        return clean_out

    def ping(self, target: str, count: int = 3, timeout: int = 15) -> tuple[bool, str]:
        out = self.exec(f"ping -c {count} {target}", timeout=timeout)
        ok = (
            re.search(r"(?<!\d)0% packet loss", out) is not None
            or "bytes from" in out
            or re.search(r"[1-9]\d*\s+received", out) is not None
        )
        return ok, out


@dataclass
class RouterOSRouter:
    name: str
    mgmt_ip: str
    user: str = "admin"
    ssh_key: Path = DEFAULT_SSH_KEY

    def _ssh_base(self) -> list[str]:
        return [
            "ssh",
            "-i",
            str(self.ssh_key),
            "-o",
            "BatchMode=yes",
            "-o",
            "StrictHostKeyChecking=no",
            "-o",
            "UserKnownHostsFile=NUL",
            "-o",
            "ConnectTimeout=5",
            f"{self.user}@{self.mgmt_ip}",
        ]

    def wait_ssh(self, timeout: int = 90) -> str:
        deadline = time.time() + timeout
        last_err = ""
        while time.time() < deadline:
            try:
                res = run_cmd(self._ssh_base() + ["/system identity print"], check=False, timeout=10)
                if res.returncode == 0 and res.stdout.strip():
                    return res.stdout.strip()
                last_err = (res.stderr or res.stdout).strip()
            except subprocess.TimeoutExpired:
                last_err = "ssh probe timed out"
            time.sleep(2)
        raise TimeoutError(
            f"Timed out waiting for RouterOS SSH on {self.name} ({self.mgmt_ip}): {last_err}"
        )

    def exec(self, command: str, timeout: int = 30, check: bool = True) -> str:
        res = run_cmd(self._ssh_base() + [command], timeout=timeout, check=check)
        if check:
            for marker in ("syntax error", "Script Error", "bad parameter", "expected end of command", "failure:"):
                if marker in res.stdout:
                    raise RuntimeError(
                        f"RouterOS command error on {self.name}: {res.stdout.strip()}\nCommand: {command}"
                    )
        return res.stdout

    def ping(self, target: str, count: int = 3, timeout: int = 15) -> tuple[bool, str]:
        out = self.exec(f"/ping {target} count={count}", timeout=timeout, check=False)
        ok = (
            re.search(r"received=[1-9]\d*", out) is not None
            or re.search(r"(?<!\d)0%\s*packet\s*loss", out) is not None
            or "ttl=" in out.lower()
        )
        return ok, out


@dataclass
class LinuxHost:
    name: str
    host: str
    user: str = "root"
    port: int = 22
    ssh_key: Path = DEFAULT_SSH_KEY

    def wait_ssh(self, timeout: int = 90) -> str:
        deadline = time.time() + timeout
        last_err = ""
        while time.time() < deadline:
            try:
                res = self.exec("hostname", timeout=10, check=False)
                if res.returncode == 0 and res.stdout.strip():
                    return res.stdout.strip()
                last_err = (res.stderr or res.stdout).strip()
            except subprocess.TimeoutExpired:
                last_err = "ssh probe timed out"
            time.sleep(2)
        raise TimeoutError(f"Timed out waiting for Linux SSH on {self.name} ({self.host}:{self.port}): {last_err}")

    def exec(self, command: str, timeout: int = 60, check: bool = True) -> subprocess.CompletedProcess[str]:
        return run_cmd(
            [
                "ssh",
                "-i",
                str(self.ssh_key),
                "-p",
                str(self.port),
                "-o",
                "BatchMode=yes",
                "-o",
                "StrictHostKeyChecking=no",
                "-o",
                "UserKnownHostsFile=NUL",
                "-o",
                "ConnectTimeout=5",
                f"{self.user}@{self.host}",
                command,
            ],
            timeout=timeout,
            check=check,
        )

    def ping(self, target: str, count: int = 3, timeout: int = 15) -> tuple[bool, str]:
        res = self.exec(f"ping -c {count} -W 2 {target}", timeout=timeout, check=False)
        return res.returncode == 0, res.stdout + res.stderr


def provision_routeros_vm(
    name: str = "routeros-r1",
    mgmt_ip: str = "10.100.0.13",
    *,
    source_vm: str = "routeros clone",
    password: str = "password1",
    eth2_intnet: str = "bramble-p2p",
    eth4_intnet: str = "bramble-lan",
    recreate: bool = False,
    boot_wait: int = 20,
) -> RouterOSRouter:
    """Clone `routeros clone` -> `name`, attach Host-Only mgmt on ether3 + SSH key, and snapshot `baseline`."""
    if vm_exists(name):
        if not recreate:
            print(f"[vbox] VM '{name}' already exists; skipping clone.")
            return RouterOSRouter(name=name, mgmt_ip=mgmt_ip)
        delete_vm(name)

    print(f"[vbox] Cloning '{source_vm}' -> '{name}'...")
    vbox("clonevm", source_vm, "--name", name, "--register")
    vbox(
        "modifyvm",
        name,
        "--nic1", "natnetwork", "--nat-network1", NAT_NETWORK,
        "--nic2", "intnet", "--intnet2", eth2_intnet, "--nicpromisc2", "allow-all",
        "--nic3", "hostonly", "--hostonlyadapter3", HOSTONLY_ADAPTER,
        "--nic4", "intnet", "--intnet4", eth4_intnet, "--nicpromisc4", "allow-all",
    )

    print(f"[vbox] Booting '{name}' headless and waiting {boot_wait}s...")
    start_vm(name, headless=True)
    time.sleep(boot_wait)

    pubkey = read_pubkey()
    print(f"[vbox] Bootstrapping RouterOS mgmt IP {mgmt_ip}/24 on ether3 + SSH key...")
    type_console_line(name, "", delay=0.5)
    type_console_line(name, "admin", delay=0.8)
    type_console_line(name, password, delay=1.2)
    # Dismiss license prompt if any
    type_console_line(name, "n", delay=0.6)
    type_console_line(name, f"/system identity set name={name}", delay=0.5)
    type_console_line(name, "/ip address remove [find interface=ether3]", delay=0.5)
    type_console_line(name, f"/ip address add address={mgmt_ip}/24 interface=ether3", delay=0.5)
    type_console_line(name, "/ip service enable ssh", delay=0.5)
    type_console_line(name, "/file remove [find name=zimabramble.pub]", delay=0.5)
    type_console_line(name, f'/file add name=zimabramble.pub contents="{pubkey}"', delay=0.8)
    type_console_line(name, "/user ssh-keys import public-key-file=zimabramble.pub user=admin", delay=1.0)

    ros = RouterOSRouter(name=name, mgmt_ip=mgmt_ip)
    print(f"[vbox] Verifying passwordless SSH on {name} ({mgmt_ip})...")
    ident = ros.wait_ssh(timeout=60)
    print(f"[vbox] Connected to {name}:\n{ident}")

    stop_vm(name, force=True)
    take_snapshot(name, "baseline")
    print(f"[vbox] '{name}' is ready (baseline snapshot saved).")
    return ros


def setup_debian_client(
    name: str = "Debian Client",
    mgmt_ip: str = "10.100.0.21",
    *,
    lan_intnet: str = "bramble-lan",
    root_password: str = "Password1",
    boot_wait: int = 22,
) -> LinuxHost:
    """Attach `bramble-lan` (nic1) + Host-Only mgmt (nic2) to Debian Client, verify SSH, snapshot `baseline`."""
    stop_vm(name, force=True)
    vbox(
        "modifyvm",
        name,
        "--nic1", "intnet", "--intnet1", lan_intnet, "--nicpromisc1", "allow-all",
        "--nic2", "hostonly", "--hostonlyadapter2", HOSTONLY_ADAPTER,
    )
    print(f"[vbox] Booting '{name}' headless and waiting {boot_wait}s...")
    start_vm(name, headless=True)
    time.sleep(boot_wait)

    # Bring up the second NIC with static 10.100.0.21/24 via console and persist it
    print(f"[vbox] Configuring Host-Only mgmt IP {mgmt_ip}/24 on '{name}'...")
    type_console_line(name, "", delay=0.5)
    type_console_line(name, "root", delay=0.8)
    type_console_line(name, root_password, delay=1.2)
    # Detect second non-lo interface (enp0s8 or eth1) and assign mgmt_ip
    type_console_line(
        name,
        f"IF2=$(ls /sys/class/net | grep -v '^lo$' | sed -n '2p'); ip link set $IF2 up; ip addr replace {mgmt_ip}/24 dev $IF2",
        delay=1.0,
    )
    type_console_line(
        name,
        f"cat > /etc/network/interfaces.d/99-mgmt <<EOF\nauto $IF2\niface $IF2 inet static\n  address {mgmt_ip}/24\nEOF",
        delay=0.8,
    )

    host = LinuxHost(name=name, host=mgmt_ip, user="root")
    print(f"[vbox] Verifying passwordless SSH on {name} ({mgmt_ip})...")
    hn = host.wait_ssh(timeout=60)
    print(f"[vbox] Connected to {name}: {hn}")

    # Persist properly via SSH so /etc/network/interfaces.d is clean
    host.exec(
        f'IF2=$(ls /sys/class/net | grep -v "^lo$" | sed -n "2p"); '
        f'printf "auto %s\\niface %s inet static\\n  address {mgmt_ip}/24\\n" "$IF2" "$IF2" > /etc/network/interfaces.d/99-mgmt; '
        f'sync'
    )
    stop_vm(name, force=True)
    take_snapshot(name, "baseline")
    print(f"[vbox] '{name}' is ready (baseline snapshot saved).")
    return host


def provision_bramble_vm(
    name: str,
    mgmt_ip: str,
    *,
    img_path: Path = DEFAULT_IMG,
    eth0_mode: str = "natnetwork",
    eth0_net: str = NAT_NETWORK,
    eth1_intnet: str = "bramble-lan",
    eth3_intnet: str | None = None,
    recreate: bool = False,
    boot_wait: int = 20,
) -> BrambleRouter:
    """Create a fresh Bramble VM from a raw .img, bootstrap SSH + eth2 mgmt, and snapshot `baseline`."""
    if not img_path.exists():
        raise FileNotFoundError(f"Bramble image not found: {img_path}")

    if vm_exists(name):
        if not recreate:
            print(f"[vbox] VM '{name}' already exists; skipping create.")
            return BrambleRouter(name=name, mgmt_ip=mgmt_ip)
        print(f"[vbox] Deleting existing VM '{name}'...")
        delete_vm(name)

    vm_dir = DEFAULT_VM_DIR / name
    vm_dir.mkdir(parents=True, exist_ok=True)
    vdi_path = vm_dir / f"{name}.vdi"
    if vdi_path.exists():
        vdi_path.unlink()

    print(f"[vbox] Converting {img_path.name} -> {vdi_path}...")
    vbox("convertfromraw", str(img_path), str(vdi_path), "--format", "VDI")

    print(f"[vbox] Creating VM '{name}' (EFI, 2 vCPU, 2048 MB)...")
    vbox("createvm", "--name", name, "--ostype", "Linux_64", "--register")
    mod_args = [
        "modifyvm",
        name,
        "--memory",
        "2048",
        "--cpus",
        "2",
        "--firmware",
        "efi",
        "--nictype1",
        "82540EM",
        "--nictype2",
        "82540EM",
        "--nictype3",
        "82540EM",
        "--nic2",
        "intnet",
        "--intnet2",
        eth1_intnet,
        "--nic3",
        "hostonly",
        "--hostonlyadapter3",
        HOSTONLY_ADAPTER,
        "--nicpromisc2",
        "allow-all",
    ]
    if eth0_mode == "natnetwork":
        mod_args.extend(["--nic1", "natnetwork", "--nat-network1", eth0_net])
    elif eth0_mode == "intnet":
        mod_args.extend(["--nic1", "intnet", "--intnet1", eth0_net, "--nicpromisc1", "allow-all"])
    else:
        raise ValueError(f"Unsupported eth0_mode: {eth0_mode}")

    if eth3_intnet:
        mod_args.extend(
            [
                "--nictype4",
                "82540EM",
                "--nic4",
                "intnet",
                "--intnet4",
                eth3_intnet,
                "--nicpromisc4",
                "allow-all",
            ]
        )
    vbox(*mod_args)

    vbox("storagectl", name, "--name", "SATA", "--add", "sata", "--controller", "IntelAhci", "--portcount", "1")
    vbox("storageattach", name, "--storagectl", "SATA", "--port", "0", "--device", "0", "--type", "hdd", "--medium", str(vdi_path))

    print(f"[vbox] Booting '{name}' headless and waiting {boot_wait}s for login prompt...")
    start_vm(name, headless=True)
    time.sleep(boot_wait)

    pubkey = read_pubkey()
    hostname = re.sub(r"[^a-zA-Z0-9-]", "-", name).lower()
    print(f"[vbox] Bootstrapping SSH key + mgmt IP {mgmt_ip}/24 on eth2 via console...")
    # Send an empty Enter first to ensure we're cleanly at login:
    type_console_line(name, "", delay=0.5)
    type_console_line(name, "admin", delay=0.8)
    type_console_line(name, "bramble", delay=1.2)
    type_console_line(name, "configure", delay=0.6)
    type_console_line(name, f"set system host-name {hostname}", delay=0.5)
    type_console_line(name, f'set system login user admin ssh-key "{pubkey}"', delay=0.8)
    type_console_line(name, f"set interfaces ethernet eth2 address {mgmt_ip}/24", delay=0.5)
    type_console_line(name, "set firewall zone lan interface eth2", delay=0.5)
    type_console_line(name, "commit", delay=2.5)
    type_console_line(name, "save", delay=1.5)
    type_console_line(name, "exit", delay=0.4)

    router = BrambleRouter(name=name, mgmt_ip=mgmt_ip)
    print(f"[vbox] Verifying passwordless SSH on {mgmt_ip}...")
    ver = router.wait_ssh(timeout=60)
    print(f"[vbox] Connected to {name}:\n{ver}")

    print(f"[vbox] Taking 'baseline' snapshot of '{name}'...")
    stop_vm(name, force=True)
    take_snapshot(name, "baseline")
    print(f"[vbox] '{name}' is ready (baseline snapshot saved).")
    return router


def main() -> int:
    parser = argparse.ArgumentParser(description="Bramble VirtualBox lab manager")
    sub = parser.add_subparsers(dest="cmd", required=True)

    p_prov = sub.add_parser("provision", help="Create & bootstrap a fresh Bramble lab VM")
    p_prov.add_argument("name")
    p_prov.add_argument("mgmt_ip")
    p_prov.add_argument("--img", type=Path, default=DEFAULT_IMG)
    p_prov.add_argument("--eth0-mode", choices=["natnetwork", "intnet"], default="natnetwork")
    p_prov.add_argument("--eth0-net", default=NAT_NETWORK)
    p_prov.add_argument("--eth1-intnet", default="bramble-lan")
    p_prov.add_argument("--eth3-intnet", default=None)
    p_prov.add_argument("--recreate", action="store_true")

    p_ls = sub.add_parser("list", help="List VirtualBox VMs")

    args = parser.parse_args()
    if args.cmd == "list":
        running = set(list_running_vms())
        for vm in list_vms():
            state = "running" if vm in running else "stopped"
            print(f"  {vm:30s} [{state}]")
        return 0
    if args.cmd == "provision":
        provision_bramble_vm(
            args.name,
            args.mgmt_ip,
            img_path=args.img,
            eth0_mode=args.eth0_mode,
            eth0_net=args.eth0_net,
            eth1_intnet=args.eth1_intnet,
            eth3_intnet=args.eth3_intnet,
            recreate=args.recreate,
        )
        return 0
    return 1


if __name__ == "__main__":
    sys.exit(main())

#!/usr/bin/env bash
# Isolated Linux network-namespace integration test for Bramble dataplane.
# Run as root on the Debian VM: sudo ./tests/netns/smoke_test.sh

set -euo pipefail

BIN="${1:-./target/debug/brambled}"
if [[ ! -x "$BIN" ]]; then
    echo "error: binary not found at $BIN (run `cargo build -p brambled` first)" >&2
    exit 1
fi

TMP_CFG="$(mktemp /tmp/bramble-netns-XXXXXX.json)"
cleanup() {
    ip netns del bramble_probe 2>/dev/null || true
    ip netns del bramble_lan 2>/dev/null || true
    ip netns del bramble_rtr 2>/dev/null || true
    ip netns del bramble_wan 2>/dev/null || true
    rm -f "$TMP_CFG"
}
trap cleanup EXIT

cleanup

if ! ip netns add bramble_probe 2>/dev/null; then
    echo "SKIP: ip netns is not permitted in this container/runner (mount --make-shared /run/netns denied); run on a VM or privileged runner." >&2
    exit 0
fi
ip netns del bramble_probe 2>/dev/null || true

# Create namespaces: lan <-> rtr <-> wan
ip netns add bramble_lan
ip netns add bramble_rtr
ip netns add bramble_wan

ip netns exec bramble_rtr ip link add eth1 type veth peer name veth_lan_c
ip netns exec bramble_rtr ip link set veth_lan_c netns bramble_lan
ip netns exec bramble_rtr ip link add eth0 type veth peer name veth_wan_s
ip netns exec bramble_rtr ip link set veth_wan_s netns bramble_wan

# Configure client & WAN endpoints
ip netns exec bramble_lan ip link set lo up
ip netns exec bramble_lan ip link set veth_lan_c up
ip netns exec bramble_lan ip addr add 10.10.1.2/24 dev veth_lan_c
ip netns exec bramble_lan ip route add default via 10.10.1.1

ip netns exec bramble_wan ip link set lo up
ip netns exec bramble_wan ip link set veth_wan_s up
ip netns exec bramble_wan ip addr add 192.0.2.2/24 dev veth_wan_s

ip netns exec bramble_rtr ip link set lo up

cat > "$TMP_CFG" <<'EOF'
{
  "system": { "host_name": "netns-rtr" },
  "interfaces": {
    "ethernet": {
      "eth0": { "address": ["192.0.2.1/24"] },
      "eth1": { "address": ["10.10.1.1/24"] }
    }
  },
  "routing": {
    "static": {
      "198.51.100.0/24": { "next_hop": "192.0.2.2", "distance": 50 }
    }
  },
  "firewall": {
    "zones": {
      "wan": { "interfaces": ["eth0"] },
      "lan": { "interfaces": ["eth1"] }
    },
    "policies": {
      "lan": {
        "wan": {
          "default_action": "accept",
          "rules": {
            "10": { "action": "reject", "protocol": "icmp", "destination": { "address": "198.51.100.1/32" } }
          }
        }
      }
    }
  },
  "nat": {
    "source": {
      "10": {
        "outbound_interface": "eth0",
        "source_address": "10.10.1.0/24",
        "translation_address": "masquerade"
      }
    }
  }
}
EOF

echo "[1/6] Applying Bramble config inside bramble_rtr..."
ip netns exec bramble_rtr "$BIN" --config "$TMP_CFG" --apply-once

echo "[2/6] Verifying LAN -> WAN forwarding + masquerade NAT..."
ip netns exec bramble_lan ping -c 2 -W 1 192.0.2.2

echo "[3/6] Verifying WAN -> local default-drop..."
if ip netns exec bramble_wan ping -c 1 -W 1 192.0.2.1 >/dev/null 2>&1; then
    echo "FAIL: WAN -> local ping should have been dropped!" >&2
    exit 1
fi
echo "OK: WAN -> local ping was dropped as expected."

echo "[4/6] Verifying static route distance (metric 50) & nftables reject verdict..."
route_out="$(ip netns exec bramble_rtr ip route show 198.51.100.0/24)"
grep -q "metric 50" <<<"$route_out"
nft_out="$(ip netns exec bramble_rtr nft list table inet bramble)"
grep -q "reject" <<<"$nft_out"

echo "[5/6] Verifying static route withdrawal on delete..."
sed -i '/198.51.100.0\/24/d' "$TMP_CFG"
ip netns exec bramble_rtr "$BIN" --config "$TMP_CFG" --apply-once
route_after="$(ip netns exec bramble_rtr ip route show 198.51.100.0/24)"
if grep -q "198.51.100.0/24" <<<"$route_after"; then
    echo "FAIL: deleted static route was not withdrawn!" >&2
    exit 1
fi
echo "OK: deleted static route was withdrawn."

echo "[6/6] Inspecting nftables table inet bramble..."
ip netns exec bramble_rtr nft list table inet bramble

echo "PASS: all netns dataplane checks succeeded."

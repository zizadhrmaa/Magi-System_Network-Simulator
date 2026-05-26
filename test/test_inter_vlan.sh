#!/usr/bin/env bash
set -euo pipefail

ROOT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
cd "$ROOT_DIR"

require_grep() {
  local pattern="$1"
  local file="$2"
  local label="$3"
  if ! grep -Eq "$pattern" "$file"; then
    echo "FAIL: $label"
    echo "--- output ($file) ---"
    cat "$file"
    exit 1
  fi
}

OUT="$(mktemp)"
trap 'rm -f "$OUT"' EXIT

printf '%s\n' \
  'load test/fixtures/inter_vlan_topology.json' \
  'H10 ping 192.168.20.20' \
  'SW1 mac' \
  'R1 route' \
  'H10 arp' \
  'H20 arp' \
  'quit' | ./magi >"$OUT"

require_grep "Topologi dimuat.*inter_vlan_topology\.json" "$OUT" "inter-VLAN topology loaded"
require_grep "Reply from 192\.168\.20\.20" "$OUT" "inter-VLAN ping succeeds"
require_grep "Route 192\.168\.10\.10 -> 192\.168\.20\.20 via Port1 VLAN 20" "$OUT" "router forwards from VLAN 10 to VLAN 20"
require_grep "Route 192\.168\.20\.20 -> 192\.168\.10\.10 via Port1 VLAN 10" "$OUT" "router forwards reply from VLAN 20 to VLAN 10"
require_grep "Flooding dari Port 1 ke Port 24 \(VLAN 10\)" "$OUT" "switch floods only inside VLAN 10 toward trunk"
require_grep "Flooding dari Port 24 ke Port 2 \(VLAN 20\)" "$OUT" "switch floods only inside VLAN 20 toward access port"
require_grep "MAC Table: SW1" "$OUT" "switch MAC table is shown"
require_grep "192\.168\.10\.0/24.*Port1[[:space:]]+10[[:space:]]+connected" "$OUT" "router has connected route for VLAN 10"
require_grep "192\.168\.20\.0/24.*Port1[[:space:]]+20[[:space:]]+connected" "$OUT" "router has connected route for VLAN 20"
require_grep "ARP Cache: H10" "$OUT" "H10 ARP cache is shown"
require_grep "192\.168\.10\.1" "$OUT" "H10 resolves VLAN 10 gateway"
require_grep "ARP Cache: H20" "$OUT" "H20 ARP cache is shown"
require_grep "192\.168\.20\.1" "$OUT" "H20 resolves VLAN 20 gateway"

echo "Inter-VLAN routing tests passed."

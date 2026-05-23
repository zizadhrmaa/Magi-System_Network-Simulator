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
DOT_FILE="$(mktemp /tmp/magi_topology_XXXX.dot)"
trap 'rm -f "$OUT" "$DOT_FILE"' EXIT

printf '%s\n' \
  'load topology.json' \
  'visualize '"$DOT_FILE" \
  'R1 acl add deny icmp 192.168.1.10 10.0.0.5' \
  'R1 acl' \
  'H1 ping 10.0.0.5' \
  'R1 acl clear' \
  'H1 ping 10.0.0.5' \
  'quit' | ./magi >"$OUT"

require_grep "Visualisasi topologi diekspor" "$OUT" "Visualizer export log"
require_grep "ACL rule ditambahkan" "$OUT" "ACL add"
require_grep "ACL Firewall: R1" "$OUT" "ACL show"
require_grep "ACL DENY icmp" "$OUT" "ACL deny log"
require_grep "Request timeout|Destination Unreachable" "$OUT" "Traffic blocked by ACL"
require_grep "Semua ACL rule dihapus" "$OUT" "ACL clear"
require_grep "Reply from 10\.0\.0\.5" "$OUT" "Traffic allowed after ACL clear"

require_grep "graph MagiTopology" "$DOT_FILE" "DOT graph header"
require_grep "R1" "$DOT_FILE" "DOT contains router"
require_grep "MTU" "$DOT_FILE" "DOT contains MTU labels"

echo "Bonus visualizer + ACL tests passed."

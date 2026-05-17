#!/usr/bin/env bash
set -euo pipefail

OUT="/tmp/magi_bonus_visualizer_acl.out"
DOT="/tmp/magi_bonus_topology.dot"
rm -f "$OUT" "$DOT"

./magi <<EOF_Magi > "$OUT"
load topology.json
visualize $DOT
R1 acl add deny icmp 192.168.1.10 10.0.0.5
R1 acl
H1 ping 10.0.0.5
R1 acl clear
H1 ping 10.0.0.5
exit
EOF_Magi

test -f "$DOT"
grep -q "graph MagiTopology" "$DOT"
grep -q '"H1" -- "SW1"' "$DOT"
grep -q "ACL rule ditambahkan" "$OUT"
grep -q "ACL DENY icmp 192.168.1.10 -> 10.0.0.5" "$OUT"
grep -q "Request timeout" "$OUT"
grep -q "Semua ACL rule dihapus" "$OUT"
grep -q "Reply from 10.0.0.5" "$OUT"

echo "Bonus visualizer and ACL tests passed."

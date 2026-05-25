#!/usr/bin/env bash
set -euo pipefail

TOPO="/tmp/magi_nat_topology.json"
OUT="/tmp/magi_bonus_nat.out"
cat > "$TOPO" <<'JSON'
{
  "hosts": [
    {"name":"H1","ip_address":"192.168.1.10/24","default_gateway":"192.168.1.1"},
    {"name":"H2","ip_address":"203.0.113.20/24","default_gateway":"203.0.113.1"}
  ],
  "switches": [],
  "routers": [
    {"name":"R1","interfaces":[
      {"port":1,"ip_address":"192.168.1.1/24"},
      {"port":2,"ip_address":"203.0.113.1/24"}
    ],"routing_table":[]}
  ],
  "links": [
    {"endpoints":["H1","R1:1"],"delay":2},
    {"endpoints":["H2","R1:2"],"delay":2}
  ]
}
JSON

printf '%s\n' \
  "load $TOPO" \
  'R1 nat enable 1 2 203.0.113.1' \
  'H1 ping 203.0.113.20' \
  'H2 tcp_listen 80' \
  'H1 tcp_connect 203.0.113.20 80' \
  'R1 nat' \
  'save /tmp/magi_nat_saved.json' \
  'quit' | ./magi > "$OUT"

grep -q "NAT/PAT aktif" "$OUT"
grep -q "NAT OUT 192.168.1.10" "$OUT"
grep -q "NAT IN 203.0.113.1" "$OUT"
grep -q "Reply from 203.0.113.20" "$OUT"
grep -q "3-Way Handshake berhasil" "$OUT"
grep -q "tcp 192.168.1.10" "$OUT"
grep -q '"nat"' /tmp/magi_nat_saved.json
grep -q '"inside_port": 1' /tmp/magi_nat_saved.json
grep -q '"outside_port": 2' /tmp/magi_nat_saved.json

echo "Bonus NAT/PAT tests passed."

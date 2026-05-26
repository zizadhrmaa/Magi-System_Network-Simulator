#!/usr/bin/env bash
set -euo pipefail

OUT="${TMPDIR:-/tmp}/magi_test_bonus_rip.out"
TOPO="${TMPDIR:-/tmp}/magi_test_bonus_rip_topology.json"
SAVED="${TMPDIR:-/tmp}/magi_test_bonus_rip_saved.json"

cat > "$TOPO" <<'JSON'
{
  "hosts": [
    {"name":"H1","ip_address":"10.0.1.10/24","default_gateway":"10.0.1.1"},
    {"name":"H2","ip_address":"10.0.3.20/24","default_gateway":"10.0.3.1"}
  ],
  "switches": [],
  "routers": [
    {"name":"R1","interfaces":[
      {"port":1,"ip_address":"10.0.1.1/24"},
      {"port":2,"ip_address":"10.0.12.1/30"}
    ],"routing_table":[]},
    {"name":"R2","interfaces":[
      {"port":1,"ip_address":"10.0.12.2/30"},
      {"port":2,"ip_address":"10.0.23.1/30"}
    ],"routing_table":[]},
    {"name":"R3","interfaces":[
      {"port":1,"ip_address":"10.0.23.2/30"},
      {"port":2,"ip_address":"10.0.3.1/24"}
    ],"routing_table":[]}
  ],
  "links": [
    {"endpoints":["H1","R1:1"],"delay":1},
    {"endpoints":["R1:2","R2:1"],"delay":1},
    {"endpoints":["R2:2","R3:1"],"delay":1},
    {"endpoints":["H2","R3:2"],"delay":1}
  ]
}
JSON

printf '%s\n' \
  "load $TOPO" \
  'R1 rip enable 100' \
  'R2 rip enable 100' \
  'R3 rip enable 100' \
  'R1 rip step' \
  'R1 route' \
  'H1 ping 10.0.3.20' \
  "save $SAVED" \
  'unlink R2:2 R3:1' \
  'R1 rip step' \
  'R1 route' \
  'H1 ping 10.0.3.20' \
  'quit' | ./magi > "$OUT"

grep -q 'RIPv2 aktif' "$OUT"
grep -q 'UDP broadcast 224.0.0.9:520' "$OUT"
grep -q 'MagiSocket UDP/520' "$OUT"
grep -q 'RIPv2/MagiSocket' "$OUT"
grep -q '10.0.3.0/24' "$OUT"
grep -q 'rip' "$OUT"
grep -q 'Reply from 10.0.3.20' "$OUT"
grep -q 'Destination Unreachable' "$OUT"
grep -q '"rip"' "$SAVED"

echo 'Bonus RIPv2 dynamic routing tests passed.'

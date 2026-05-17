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

OUT_M0="$(mktemp)"
OUT_M1="$(mktemp)"
OUT_M2="$(mktemp)"
OUT_M3="$(mktemp)"
OUT_M4="$(mktemp)"
OUT_DHCP="$(mktemp)"
SAVE_M0="$(mktemp /tmp/magi_m0_XXXX.json)"
trap 'rm -f "$OUT_M0" "$OUT_M1" "$OUT_M2" "$OUT_M3" "$OUT_M4" "$OUT_DHCP" "$SAVE_M0"' EXIT

# Milestone 0: create/link/unlink/topology/save/load.
printf '%s\n' \
  'create host A' \
  'create switch S' \
  'link A S:1 7' \
  'topology' \
  "save $SAVE_M0" \
  'unlink A S:1' \
  'topology' \
  "load $SAVE_M0" \
  'topology' \
  'quit' | ./magi >"$OUT_M0"
require_grep "Node host 'A' berhasil dibuat" "$OUT_M0" "M0 create host"
require_grep "Link dibuat: A:Port1.*S:Port1" "$OUT_M0" "M0 link"
require_grep "Link diputus: A:Port1 <--> S:Port1" "$OUT_M0" "M0 unlink"
require_grep "Topologi disimpan" "$OUT_M0" "M0 save"
require_grep "Topologi dimuat" "$OUT_M0" "M0 load"

# Milestone 1: L2 ping, ARP queue, MAC table, ARP cache.
printf '%s\n' \
  'load topology.json' \
  'H1 ping 192.168.1.20' \
  'SW1 mac' \
  'H1 arp' \
  'quit' | ./magi >"$OUT_M1"
require_grep "MAC 192\.168\.1\.20 belum diketahui" "$OUT_M1" "M1 ARP miss queues packet"
require_grep "Mengirim 1 paket tertunda" "$OUT_M1" "M1 queued packet released"
require_grep "Reply from 192\.168\.1\.20" "$OUT_M1" "M1 same-VLAN ping"
require_grep "MAC Table: SW1" "$OUT_M1" "M1 MAC table"
require_grep "ARP Cache: H1" "$OUT_M1" "M1 ARP cache"

# Milestone 2: inter-network ping, traceroute, unreachable, routing table.
printf '%s\n' \
  'load topology.json' \
  'H1 ping 10.0.0.5' \
  'H1 traceroute 10.0.0.5' \
  'H1 ping 172.16.0.1' \
  'R1 route' \
  'quit' | ./magi >"$OUT_M2"
require_grep "Reply from 10\.0\.0\.5" "$OUT_M2" "M2 cross-network ping"
require_grep "Traceroute ke 10\.0\.0\.5" "$OUT_M2" "M2 traceroute started"
require_grep "192\.168\.1\.1" "$OUT_M2" "M2 traceroute/router hop"
require_grep "Destination Unreachable" "$OUT_M2" "M2 unreachable ICMP"
require_grep "Routing Table" "$OUT_M2" "M2 routing table inspection"

# Milestone 3: TCP listen/connect/teardown through CLI.
printf '%s\n' \
  'load topology.json' \
  'H2 tcp_listen 80' \
  'H1 tcp_connect 192.168.1.20 80' \
  'H1 tcp_close 49152' \
  'quit' | ./magi >"$OUT_M3"
require_grep "3-Way Handshake berhasil" "$OUT_M3" "M3 3-way handshake"
require_grep "ACK diterima .*ESTABLISHED|ACK diterima .*koneksi ESTABLISHED" "$OUT_M3" "M3 established state log"
require_grep "FIN diterima" "$OUT_M3" "M3 teardown FIN"
require_grep "TIME_WAIT selesai|ACK final diterima" "$OUT_M3" "M3 graceful close"

# Milestone 4: DNS over MagiSocket/UDP, HTTP 200 and 404 over MagiSocket/TCP.
printf '%s\n' \
  'load test/fixtures/http_dns_topology.json' \
  'H2 dns_add www.magi.com 192.168.50.20' \
  'H2 http_server start test/fixtures/http_index.html' \
  'H1 http_get http://www.magi.com/' \
  'H1 http_get http://www.magi.com/missing' \
  'quit' | ./magi >"$OUT_M4"
require_grep "MagiSocket UDP" "$OUT_M4" "M4 DNS explicitly uses MagiSocket UDP"
require_grep "Resolved \"www\.magi\.com\" -> 192\.168\.50\.20" "$OUT_M4" "M4 DNS resolution"
require_grep "HTTP/1\.1 200 OK" "$OUT_M4" "M4 HTTP 200"
require_grep "Milestone 4 OK" "$OUT_M4" "M4 HTTP body from fixture"
require_grep "HTTP/1\.1 404 Not Found" "$OUT_M4" "M4 HTTP 404"

# Milestone 4: DHCP DORA over MagiSocket/UDP.
printf '%s\n' \
  'load test/fixtures/dhcp_topology.json' \
  'H1 dhcp_configure 10.10.0.100 10.10.0.110 255.255.255.0 10.10.0.1' \
  'H3 dhcp_discover' \
  'H1 dhcp_leases' \
  'quit' | ./magi >"$OUT_DHCP"
require_grep "DORA via MagiSocket UDP" "$OUT_DHCP" "M4 DHCP uses MagiSocket UDP"
require_grep "OFFER diterima: 10\.10\.0\.100" "$OUT_DHCP" "M4 DHCP OFFER"
require_grep "ACK diterima! IP dikonfigurasi: 10\.10\.0\.100/24 GW=10\.10\.0\.1" "$OUT_DHCP" "M4 DHCP ACK"
require_grep "DHCP Leases" "$OUT_DHCP" "M4 DHCP lease table"

echo "All milestone indicator tests passed."

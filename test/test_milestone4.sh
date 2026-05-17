#!/usr/bin/env bash
set -euo pipefail

ROOT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
cd "$ROOT_DIR"

OUT1="$(mktemp)"
OUT2="$(mktemp)"
trap 'rm -f "$OUT1" "$OUT2"' EXIT

printf '%s\n' \
  "load test/fixtures/http_dns_topology.json" \
  "H2 dns_add www.magi.com 192.168.50.20" \
  "H2 http_server start test/fixtures/http_index.html" \
  "H1 http_get http://www.magi.com/" \
  "quit" | ./magi >"$OUT1"

rg -q "Server started di 192\\.168\\.50\\.20:80" "$OUT1"
rg -q "Resolving domain \"www\\.magi\\.com\" via DNS" "$OUT1"
rg -q "Resolved \"www\\.magi\\.com\" -> 192\\.168\\.50\\.20" "$OUT1"
rg -q "HTTP/1\\.1 200 OK" "$OUT1"
rg -q "Milestone 4 OK" "$OUT1"
rg -q "Served from file fixture\\." "$OUT1"

printf '%s\n' \
  "load test/fixtures/dhcp_topology.json" \
  "H1 dhcp_configure 10.10.0.100 10.10.0.110 255.255.255.0 10.10.0.1" \
  "H3 dhcp_discover" \
  "H1 dhcp_leases" \
  "quit" | ./magi >"$OUT2"

rg -q "Memulai DISCOVER" "$OUT2"
rg -q "OFFER diterima: 10\\.10\\.0\\.100" "$OUT2"
rg -q "ACK diterima! IP dikonfigurasi: 10\\.10\\.0\\.100/24 GW=10\\.10\\.0\\.1" "$OUT2"
rg -q "10\\.10\\.0\\.100" "$OUT2"

echo "Milestone 4 integration tests passed."

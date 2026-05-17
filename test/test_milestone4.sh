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

OUT1="$(mktemp)"
OUT2="$(mktemp)"
trap 'rm -f "$OUT1" "$OUT2"' EXIT

printf '%s\n' \
  "load test/fixtures/http_dns_topology.json" \
  "H2 dns_add www.magi.com 192.168.50.20" \
  "H2 http_server start test/fixtures/http_index.html" \
  "H1 http_get http://www.magi.com/" \
  "H1 http_get http://www.magi.com/missing" \
  "quit" | ./magi >"$OUT1"

require_grep "Server started di 192\.168\.50\.20:80" "$OUT1" "HTTP server start"
require_grep "Resolving domain \"www\.magi\.com\" via DNS" "$OUT1" "HTTP DNS resolve start"
require_grep "MagiSocket UDP" "$OUT1" "DNS uses MagiSocket UDP"
require_grep "Resolved \"www\.magi\.com\" -> 192\.168\.50\.20" "$OUT1" "DNS resolved"
require_grep "HTTP/1\.1 200 OK" "$OUT1" "HTTP 200"
require_grep "Milestone 4 OK" "$OUT1" "HTTP fixture body"
require_grep "Served from file fixture\." "$OUT1" "HTTP fixture paragraph"
require_grep "HTTP/1\.1 404 Not Found" "$OUT1" "HTTP 404"

printf '%s\n' \
  "load test/fixtures/dhcp_topology.json" \
  "H1 dhcp_configure 10.10.0.100 10.10.0.110 255.255.255.0 10.10.0.1" \
  "H3 dhcp_discover" \
  "H1 dhcp_leases" \
  "quit" | ./magi >"$OUT2"

require_grep "DORA via MagiSocket UDP" "$OUT2" "DHCP uses MagiSocket UDP"
require_grep "OFFER diterima: 10\.10\.0\.100" "$OUT2" "DHCP offer"
require_grep "ACK diterima! IP dikonfigurasi: 10\.10\.0\.100/24 GW=10\.10\.0\.1" "$OUT2" "DHCP ACK"
require_grep "10\.10\.0\.100" "$OUT2" "DHCP lease"

echo "Milestone 4 integration tests passed."

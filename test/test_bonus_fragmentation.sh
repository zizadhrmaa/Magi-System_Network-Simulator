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
  'load topology.json' \
  'unlink H3 R1:2' \
  'link H3 R1:2 25 68' \
  'H1 ping 10.0.0.5 200' \
  'quit' | ./magi >"$OUT"

require_grep "MTU 68" "$OUT" "Small MTU link created"
require_grep "Fragmentasi IPv4" "$OUT" "Fragmentation log"
require_grep "Fragmen IPv4 diterima" "$OUT" "Fragment receive log"
require_grep "Reassembly IPv4 selesai" "$OUT" "Reassembly log"
require_grep "Reply from 10\.0\.0\.5: bytes=200" "$OUT" "Large payload ping succeeds"

echo "Bonus fragmentation tests passed."

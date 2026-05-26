#!/usr/bin/env bash
set -euo pipefail

ROOT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
cd "$ROOT_DIR"

echo '=== Bonus Check: IP Fragmentation & Reassembly (+3 Poin) ==='
echo 'Atur properti MTU maya pada kabel. Jika paket IP melebihi MTU, paket dipecah menjadi fragmen dengan Fragment Offset lalu dirakit kembali utuh di host penerima.'
bash test/test_bonus_fragmentation.sh
echo

echo '=== Bonus Check: Network Address Translation (NAT/PAT) (+4 Poin) ==='
echo 'Router mentranslasi IP privat ke IP publik secara transparan agar jaringan internal dapat berkomunikasi dengan jaringan luar.'
bash test/test_bonus_nat.sh
echo

echo '=== Bonus Check: Dynamic Routing RIPv2 (+5 Poin) ==='
echo 'Router bertukar tabel routing otomatis via simulasi UDP broadcast, baik melalui trigger manual maupun periodik setiap beberapa interaksi CLI.'
bash test/test_bonus_rip.sh

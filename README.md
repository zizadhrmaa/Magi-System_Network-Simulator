# Magi System — OSI Layer Network Simulator

> IF2230 Jaringan Komputer — Tugas Besar  
> "God's in his heaven, all's right with the world."

## Deskripsi

Simulator jaringan OSI layer yang dibangun dari nol menggunakan C++17, tanpa API jaringan bawaan. Versi ini mencakup fondasi simulator (M0), Data Link Layer (M1), Network Layer (M2), Transport Layer (M3), Application Layer berbasis Socket API (M4), serta bonus Topology Visualizer, ACL Firewall, IP Fragmentation & Reassembly, NAT/PAT, dan Dynamic Routing RIPv2.

## Prerequisites

- `g++` dengan dukungan C++17
- `make`

## Cara Build & Menjalankan

```bash
make          # build executable ./magi
make run      # build lalu jalankan CLI interaktif
make test     # jalankan test otomatis indikator M0-M4 + hardening M3 + bonus
make test-bonus # jalankan pengecekan khusus bonus fragmentation + NAT + RIP
./magi        # jalankan executable yang sudah dibuild
./magi topology.json   # jalankan dengan topologi awal
```

Program akan masuk ke prompt interaktif:

```text
Magi>
```

## Perintah CLI Utama

```text
# Manajemen Topologi
create <host|switch|router> <nama>
link <dev1>[:<port>] <dev2>[:<port>] [delay_ms] [mtu]
unlink <dev1>[:<port>] <dev2>[:<port>]
topology
visualize [file.svg|file.dot]
save [file.json]
load [file.json]

# L2 — Data Link
<host>   ping <ip> [payload_bytes]
<host>   arp
<switch> mac

# L3 — Network
<host>   traceroute <ip>
<router> route
<router> arp

# L4 — Transport
<host>   tcp_listen <port>
<host>   tcp_connect <ip> <port>
<host>   tcp_close <local_port>

# L7 — Socket API & Application
<host>   http_get <url>
<host>   http_server start [file]
<host>   http_server stop
<host>   dhcp_configure <pool_start> <pool_end> <mask> <gateway> [dns]
<host>   dhcp_discover [server_ip]
<host>   dhcp_leases
<host>   dns_add <domain> <ip>
<host>   dns_records
<host>   dns_serve

# Bonus M5
visualize [file.svg|file.dot]
<router> acl
<router> acl show
<router> acl clear
<router> acl add <permit|deny> <any|icmp|tcp|udp> <src|any> <dst|any> [src_port|any] [dst_port|any]
<router> nat
<router> nat enable <inside_port> <outside_port> [public_ip]
<router> nat disable
<router> rip
<router> rip enable [interval_interaksi]
<router> rip step
<router> rip disable

help
exit / quit
```

Catatan:
- Host hanya menggunakan `Port1`; endpoint `H1` otomatis berarti `H1:1`.
- Switch/Router boleh menggunakan port eksplisit, misal `SW1:24` atau `R1:2`.
- `delay_ms` harus bilangan bulat non-negatif.
- `mtu` opsional, default 1500 byte; gunakan MTU kecil untuk mendemokan fragmentasi IPv4.

## Contoh Skenario Uji

```text
Magi> load topology.json

# L2
Magi> H1 ping 192.168.1.20
Magi> SW1 mac
Magi> H1 arp

# L3
Magi> H1 ping 10.0.0.5
Magi> H1 traceroute 10.0.0.5
Magi> H1 ping 10.99.99.99
Magi> R1 route
Magi> R1 arp

# L4 — TCP 3-Way Handshake + 4-Way Teardown
Magi> H2 tcp_listen 80
Magi> H1 tcp_connect 192.168.1.20 80
Magi> H1 tcp_close <local_port>   # gunakan local_port yang muncul di log tcp_connect

# L7 — HTTP + DNS
Magi> H2 dns_add www.magi.com 192.168.1.20
Magi> H2 http_server start
Magi> H1 http_get http://www.magi.com/
Magi> H1 http_get http://www.magi.com/missing   # contoh 404 Not Found

# L7 — DHCP
Magi> H1 dhcp_configure 192.168.1.100 192.168.1.110 255.255.255.0 192.168.1.1
Magi> H3 dhcp_discover
Magi> H1 dhcp_leases

# Bonus — Topology Visualizer + ACL Firewall
Magi> visualize topology.svg
Magi> R1 acl add deny icmp 192.168.1.10 10.0.0.5
Magi> R1 acl
Magi> H1 ping 10.0.0.5      # expected: Request timeout karena ACL deny
Magi> R1 acl clear
Magi> H1 ping 10.0.0.5      # expected: Reply kembali sukses

# Bonus — IP Fragmentation & Reassembly
Magi> unlink H3 R1:2
Magi> link H3 R1:2 25 68
Magi> H1 ping 10.0.0.5 200  # expected: fragmentasi, reassembly, lalu Reply bytes=200

# Bonus — NAT/PAT
Magi> R1 nat enable 1 2 203.0.113.1
Magi> H1 ping 203.0.113.20
Magi> H2 tcp_listen 80
Magi> H1 tcp_connect 203.0.113.20 80
Magi> R1 nat

# Bonus — Dynamic Routing RIPv2
Magi> R1 rip enable 3
Magi> R2 rip enable 3
Magi> R3 rip enable 3
Magi> R1 rip step
Magi> R1 route

Magi> save output.json
Magi> exit
```

## Struktur Direktori

```text
├── include/
│   ├── cli.hpp
│   ├── json_minimal.hpp
│   ├── milestone0/        # Packet, Node, Interface, Link, Simulator
│   ├── milestone1/        # EthernetFrame, ARP, Host, Switch, Router
│   ├── milestone2/        # IPv4Packet, ICMPMessage
│   ├── milestone3/        # TCPSegment, TCPSocket, UDPSegment
│   └── milestone4/        # MagiSocket, DHCP, DNS, HTTP
│                           # Bonus: visualize DOT, ACL, IP fragmentation, NAT/PAT, RIPv2
├── src/
│   ├── main.cpp
│   ├── cli.cpp
│   ├── milestone0/
│   ├── milestone1/
│   ├── milestone2/
│   ├── milestone3/
│   └── milestone4/
├── test/
│   ├── fixtures/
│   ├── test_all_indicators.sh         # Test otomatis indikator M0-M4
│   ├── test_milestone3_hardening.sh   # Test reassembly/checksum/ACK TCP-UDP
│   ├── test_milestone4.sh             # Test integrasi DNS/HTTP/DHCP
│   ├── test_inter_vlan.sh              # Test inter-VLAN routing
│   ├── test_bonus_visualizer_acl.sh   # Test bonus visualizer + ACL firewall
│   ├── test_bonus_fragmentation.sh    # Test bonus IP fragmentation + reassembly
│   ├── test_bonus_nat.sh              # Test bonus NAT/PAT
│   ├── test_bonus_rip.sh              # Test bonus dynamic routing RIPv2
│   └── test_bonus_features.sh         # Runner bonus fragmentation + NAT + RIP
├── topology.json
├── Makefile
└── README.md
```

## Milestone Progress

- [x] **Milestone 0** — Packet, Node, Interface, Link, CLI, JSON save/load
- [x] **Milestone 1** — Ethernet frame byte-level, ARP + queue, Switch MAC table, VLAN-aware flooding/forwarding
- [x] **Milestone 2** — IPv4 + checksum, ICMP echo/unreachable/time-exceeded, Longest Prefix Match, ping + traceroute antarjaringan
- [x] **Milestone 3** — TCP state machine (3-way handshake, 4-way teardown, receive buffer), UDP, checksum pseudo-header
- [x] **Milestone 4** — Socket API, DHCP, DNS, HTTP
- [x] **Bonus: Topology Visualizer (+2)** — command `visualize [file.svg|file.dot]` mengekspor topologi langsung ke SVG atau Graphviz DOT.
- [x] **Bonus: ACL Firewall (+3)** — router dapat `permit/deny` paket berdasarkan protokol, IP/CIDR, dan port TCP/UDP.
- [x] **Bonus: IP Fragmentation & Reassembly (+3)** — link memiliki MTU; paket IPv4 oversized difragmentasi dan dirakit ulang di host penerima.
- [x] **Bonus: NAT/PAT (+4)** — router mentranslasi IP privat ke IP publik dengan port mapping untuk ICMP/TCP/UDP.
- [x] **Bonus: Dynamic Routing RIPv2 (+5)** — router bertukar advertisement route melalui MagiSocket UDP/520 dan memperbarui tabel routing dinamis.

## Milestone 4 Ringkas

- `MagiSocket` menyediakan abstraksi `bind`, `listen`, `accept`, `connect`, `send`, `recv`, dan `close`.
- HTTP server berjalan di atas `MagiSocket` TCP port 80, menerima plaintext `GET`, mengirim `HTTP/1.1 200 OK` untuk `/` dan `/index.html`, mengirim `HTTP/1.1 404 Not Found` untuk path yang tidak tersedia, lalu menutup koneksi.
- DNS berjalan di atas `MagiSocket` UDP port 53 untuk resolusi nama domain ke IPv4. Log DNS menampilkan arah datagram UDP (`client_ip:port -> server_ip:53`) agar jelas bahwa query/response lewat socket UDP buatan.
- DHCP berjalan di atas `MagiSocket` UDP port 67/68 dengan alur DORA: Discover, Offer, Request, Acknowledge. Log DHCP menampilkan `DORA via MagiSocket UDP`, DISCOVER broadcast, OFFER, REQUEST, dan ACK.

## Bonus Ringkas

### Topology Visualizer (+2)

Command:

```text
Magi> visualize topology.svg
```

Output default yang direkomendasikan berupa file SVG yang dapat langsung dibuka di browser. Visualisasi memetakan host, switch, router, port, delay link, MTU, interface L3 router, dan jumlah rule ACL. Format DOT tetap didukung untuk pengguna Graphviz:

```bash
Magi> visualize topology.svg
Magi> visualize topology.dot
# opsional jika memakai Graphviz:
dot -Tpng topology.dot -o topology.png
```

### ACL Firewall (+3)

Command utama:

```text
Magi> R1 acl
Magi> R1 acl add deny icmp 192.168.1.10 10.0.0.5
Magi> R1 acl add deny tcp any 10.0.0.5 any 80
Magi> R1 acl clear
```

Format rule:

```text
<router> acl add <permit|deny> <any|icmp|tcp|udp> <src|any> <dst|any> [src_port|any] [dst_port|any]
```

Alamat `src` dan `dst` mendukung IP tunggal atau CIDR, misalnya `192.168.1.10` atau `192.168.1.0/24`. Default policy adalah `permit all` jika tidak ada rule yang cocok.

### IP Fragmentation & Reassembly (+3)

Command `link` mendukung parameter MTU opsional:

```text
Magi> link <dev1>[:<port>] <dev2>[:<port>] [delay_ms] [mtu]
```

Contoh demo fragmentasi:

```text
Magi> load topology.json
Magi> unlink H3 R1:2
Magi> link H3 R1:2 25 68
Magi> H1 ping 10.0.0.5 200
```

Paket IPv4 yang ukurannya melebihi MTU akan dipecah menjadi beberapa fragment dengan offset 8-byte dan flag MF. Host penerima menyimpan fragment berdasarkan `(src_ip, dst_ip, identification, protocol)`, lalu merakit ulang payload setelah semua offset lengkap. Log terminal menampilkan `Fragmentasi IPv4`, `Fragmen IPv4 diterima`, dan `Reassembly IPv4 selesai`.

### NAT/PAT (+4)

Command utama:

```text
Magi> R1 nat
Magi> R1 nat enable 1 2 203.0.113.1
Magi> R1 nat disable
```

Format:

```text
<router> nat enable <inside_port> <outside_port> [public_ip]
```

`inside_port` adalah port router yang mengarah ke jaringan privat, `outside_port` mengarah ke jaringan publik. Jika `public_ip` tidak diberikan, router memakai IP L3 pada outside port. NAT/PAT menyimpan mapping dinamis untuk ICMP identifier serta port TCP/UDP. Log menampilkan `NAT OUT` saat paket privat diterjemahkan ke IP publik, dan `NAT IN` saat balasan publik dikembalikan ke host privat. Konfigurasi NAT tersimpan ke JSON sebagai field `nat`; mapping dinamis tidak disimpan karena merupakan state runtime.

### Dynamic Routing RIPv2 (+5)

Command utama:

```text
Magi> R1 rip enable 3
Magi> R2 rip enable 3
Magi> R3 rip enable 3
Magi> R1 rip step
Magi> R1 route
```

Implementasi RIPv2 menggunakan `MagiSocket` UDP port 520 untuk mengirim advertisement route antar-router. Multicast `224.0.0.9` dimodelkan di dalam simulator sebagai pengiriman datagram UDP ke neighbor router yang terhubung pada topologi aktif. Update dapat dipicu secara manual melalui `rip step` atau otomatis setiap N interaksi CLI sesuai argumen `rip enable [interval_interaksi]`.

Setelah terjadi perubahan topologi, misalnya link antar-router diputus menggunakan `unlink`, ronde RIP berikutnya akan memperbarui route dinamis bertipe `rip` sehingga routing table mencerminkan jalur yang masih valid.


## Pengujian

```bash
make test
```

Perintah ini menjalankan test otomatis untuk:
- **M0:** `create`, `link`, `unlink`, `topology`, `save`, `load`.
- **M1:** ping satu VLAN/subnet, ARP queue, MAC table switch, ARP cache host.
- **M2:** ping antarjaringan, traceroute, ICMP Destination Unreachable, route table.
- **M3:** TCP 3-way handshake, teardown, out-of-order reassembly, TCP/UDP checksum invalid drop, ACK number validation.
- **M4:** DNS via `MagiSocket` UDP, HTTP `200 OK`, HTTP `404 Not Found`, DHCP DORA via `MagiSocket` UDP.
- **Bonus:** visualizer menghasilkan SVG/DOT, ACL firewall dapat melakukan deny/clear terhadap traffic ICMP, IP fragmentation/reassembly sukses pada MTU kecil, NAT/PAT menerjemahkan ICMP serta TCP dari jaringan privat ke publik, dan RIPv2 memperbarui route dinamis melalui MagiSocket UDP/520.

Test bisa dijalankan satu per satu:

```bash
bash test/test_all_indicators.sh
bash test/test_milestone3_hardening.sh
bash test/test_milestone4.sh
bash test/test_inter_vlan.sh
bash test/test_bonus_visualizer_acl.sh
bash test/test_bonus_fragmentation.sh
bash test/test_bonus_nat.sh
```

## Pembagian Tugas

| Nama | NIM | Tanggung Jawab Utama |
|---|---|---|
| Aziza Dharma Putri | 13524017 | Milestone 0 fondasi simulator, integrasi awal CLI/topologi, Topology Visualizer, serta koordinasi integrasi dan final review |
| Ahmad Zaky Robbani | 13524045 | Milestone 2 routing/ICMP bersama Aziza, Milestone 4 bagian DHCP dan DNS, serta bonus NAT/PAT |
| Marcel Luther Sitorus | 13524063 | Milestone 1 switching/ARP/VLAN bersama Aziza, Milestone 4 bagian HTTP dan command CLI terkait, serta bonus Dynamic Routing RIPv2 |
| Alya Nur Rahmah | 13524081 | Milestone 3 TCP/UDP bersama Aziza, Milestone 4 bagian MagiSocket dan TCP wrapper, serta bonus IP Fragmentation & Reassembly |

### Rincian Pembagian Milestone

| Milestone / Fitur | Penanggung Jawab |
|---|---|
| Milestone 0 — Fondasi simulasi, Packet, Node, Interface, Link, CLI dasar, JSON load/save | Aziza Dharma Putri |
| Milestone 1 — Ethernet II, ARP, Switch MAC table, VLAN-aware switching | Marcel Luther Sitorus dan Aziza Dharma Putri |
| Milestone 2 — IPv4, ICMP, routing table, Longest Prefix Match, TTL, traceroute | Ahmad Zaky Robbani dan Aziza Dharma Putri |
| Milestone 3 — TCP, UDP, checksum pseudo-header, TCP state machine, receive buffer, teardown | Alya Nur Rahmah dan Aziza Dharma Putri |
| Milestone 4 — MagiSocket, TCP wrapper, socket abstraction | Alya Nur Rahmah |
| Milestone 4 — DHCP dan DNS berbasis MagiSocket UDP | Ahmad Zaky Robbani |
| Milestone 4 — HTTP server/client dan command CLI terkait | Marcel Luther Sitorus |
| Integrasi akhir — pengujian lintas-layer, review command CLI, README, dan demo scenario | Seluruh anggota |

### Rincian Pembagian Bonus

| Bonus | Penanggung Jawab |
|---|---|
| Topology Visualizer | Aziza Dharma Putri |
| IP Fragmentation & Reassembly | Alya Nur Rahmah dan Aziza Dharma Putri |
| ACL Firewall | Marcel Luther Sitorus dan Aziza Dharma Putri |
| NAT/PAT | Ahmad Zaky Robbani |
| Dynamic Routing RIPv2 | Marcel Luther Sitorus |


## Bahasa

C++17 

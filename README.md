# Magi System — OSI Layer Network Simulator

> IF2230 Jaringan Komputer — Tugas Besar  
> "God's in his heaven, all's right with the world."

## Deskripsi

Simulator jaringan OSI layer yang dibangun dari nol menggunakan C++17, tanpa API jaringan bawaan. Versi ini mencakup fondasi simulator (M0), Data Link Layer (M1), Network Layer (M2), Transport Layer (M3), dan Application Layer berbasis Socket API (M4).

## Prerequisites

- `g++` dengan dukungan C++17
- `make`

## Cara Build & Menjalankan

```bash
make          # build executable ./magi
make run      # build lalu jalankan CLI interaktif
make test     # jalankan test otomatis indikator M0-M4 + hardening M3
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
link <dev1>[:<port>] <dev2>[:<port>] [delay_ms]
unlink <dev1>[:<port>] <dev2>[:<port>]
topology
save [file.json]
load [file.json]

# L2 — Data Link
<host>   ping <ip>
<host>   arp
<switch> mac

# L3 — Network
<host>   traceroute <ip>
<router> route
<router> arp

# L4 — Transport
<host>   tcp_listen <port>
<host>   tcp_connect <ip> <port>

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

help
exit / quit
```

Catatan:
- Host hanya menggunakan `Port1`; endpoint `H1` otomatis berarti `H1:1`.
- Switch/Router boleh menggunakan port eksplisit, misal `SW1:24` atau `R1:2`.
- `delay_ms` harus bilangan bulat non-negatif.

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
Magi> H1 tcp_close 50000

# L7 — HTTP + DNS
Magi> H2 dns_add www.magi.com 192.168.1.20
Magi> H2 http_server start
Magi> H1 http_get http://www.magi.com/
Magi> H1 http_get http://www.magi.com/missing   # contoh 404 Not Found

# L7 — DHCP
Magi> H1 dhcp_configure 192.168.1.100 192.168.1.110 255.255.255.0 192.168.1.1
Magi> H3 dhcp_discover
Magi> H1 dhcp_leases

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
│   └── test_milestone4.sh             # Test integrasi DNS/HTTP/DHCP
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

## Milestone 4 Ringkas

- `MagiSocket` menyediakan abstraksi `bind`, `listen`, `accept`, `connect`, `send`, `recv`, dan `close`.
- HTTP server berjalan di atas `MagiSocket` TCP port 80, menerima plaintext `GET`, mengirim `HTTP/1.1 200 OK` untuk `/` dan `/index.html`, mengirim `HTTP/1.1 404 Not Found` untuk path yang tidak tersedia, lalu menutup koneksi.
- DNS berjalan di atas `MagiSocket` UDP port 53 untuk resolusi nama domain ke IPv4. Log DNS menampilkan arah datagram UDP (`client_ip:port -> server_ip:53`) agar jelas bahwa query/response lewat socket UDP buatan.
- DHCP berjalan di atas `MagiSocket` UDP port 67/68 dengan alur DORA: Discover, Offer, Request, Acknowledge. Log DHCP menampilkan `DORA via MagiSocket UDP`, DISCOVER broadcast, OFFER, REQUEST, dan ACK.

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

Test bisa dijalankan satu per satu:

```bash
bash test/test_all_indicators.sh
bash test/test_milestone3_hardening.sh
bash test/test_milestone4.sh
```

## Pembagian Tugas

| Nama | NIM |
|---|---|
| Aziza Dharma Putri | 13524017 |
| Ahmad Zaky Robbani | 13524045 |
| Marcel Luther Sitorus | 13524063 |
| Alya Nur Rahmah | 13524081 |

## Bahasa

C++17 

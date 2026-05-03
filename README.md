# Magi System — OSI Layer Network Simulator

> IF2230 Jaringan Komputer — Tugas Besar  
> "God's in his heaven, all's right with the world."

## Deskripsi

Simulator jaringan OSI layer yang dibangun dari nol menggunakan C++17, tanpa API jaringan bawaan. Versi ini mencakup fondasi simulator, Data Link Layer, dan Network Layer dasar sesuai Milestone 0 sampai Milestone 2.

## Prerequisites

- `g++` dengan dukungan C++17
- `make`

## Cara Build & Menjalankan

```bash
make          # build executable ./magi
make run      # build lalu jalankan CLI interaktif
./magi        # jalankan executable yang sudah dibuild
```

Program akan masuk ke prompt interaktif:

```text
Magi>
```

## Perintah CLI Utama

```text
create <host|switch|router> <name>
link <dev1>[:<port>] <dev2>[:<port>] [delay_ms]
unlink <dev1>[:<port>] <dev2>[:<port>]
topology
save [file.json]
load [file.json]

<host> ping <ip>
<host> traceroute <ip>
<host|router> arp
<switch> mac
<router> route

help
exit / quit
```

Catatan validasi endpoint:

- Host hanya menggunakan `Port1`; endpoint `H1` otomatis berarti `H1:1`.
- Switch/Router boleh menggunakan port eksplisit, misalnya `SW1:24` atau `R1:2`.
- `delay_ms` harus bilangan bulat non-negatif.
- Port harus bilangan bulat positif.

## Contoh Skenario Uji

```text
Magi> load topology.json
Magi> topology
Magi> H1 ping 192.168.1.20
Magi> H1 ping 10.0.0.5
Magi> H1 traceroute 10.0.0.5
Magi> SW1 mac
Magi> H1 arp
Magi> R1 route
Magi> R1 arp
Magi> save output.json
Magi> exit
```

## Struktur Direktori

```text
├── include/
│   ├── cli.hpp
│   ├── json_minimal.hpp
│   ├── milestone0/
│   │   ├── packet.hpp
│   │   ├── node.hpp
│   │   ├── interface.hpp
│   │   ├── link.hpp
│   │   └── simulator.hpp
│   ├── milestone1/
│   │   ├── ethernet.hpp
│   │   ├── arp.hpp
│   │   ├── host.hpp
│   │   ├── switch.hpp
│   │   └── router.hpp
│   └── milestone2/
│       ├── ipv4.hpp
│       └── icmp.hpp
├── src/
│   ├── main.cpp
│   ├── cli.cpp
│   ├── milestone0/
│   ├── milestone1/
│   └── milestone2/
├── topology.json
├── Makefile
└── README.md
```

## Milestone Progress

- [x] **Milestone 0** — Packet, Node, Interface, Link, CLI, JSON save/load
- [x] **Milestone 1** — Ethernet frame, ARP, ARP queue, switch MAC table, VLAN-aware forwarding/flooding
- [x] **Milestone 2** — IPv4 packet/checksum, ICMP echo/error, routing table, longest prefix match, TTL decrement, ping/traceroute antarjaringan
- [ ] **Milestone 3** — TCP state machine dan UDP
- [ ] **Milestone 4** — Socket API, DHCP, DNS, HTTP

## Pembagian Tugas

| Nama | NIM |
|---|---|
| Aziza Dharma Putri | 13524017 |
| Ahmad Zaky Robbani | 13524045 |
| Marcel Luther Sitorus | 13524063 |
| Alya Nur Rahmah | 13524081 |

## Bahasa

C++17

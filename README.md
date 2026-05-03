# Magi System — OSI Layer Network Simulator

> IF2230 Jaringan Komputer — Tugas Besar  
> "God's in his heaven, all's right with the world."

## Deskripsi
Simulator jaringan OSI layer yang dibangun dari nol menggunakan C++17, tanpa library jaringan bawaan. Mensimulasikan stack protokol lengkap dari Layer 2 hingga Layer 7.

## Prerequisites
- g++ dengan dukungan C++17 (`g++ --version`)
- make

## Cara Build & Menjalankan

```bash
# Build dan jalankan langsung
make run

# Build dulu, lalu jalankan dengan topologi awal
make
./magi topology.json
```

## Perintah CLI

```
Magi> create host H1           # Buat host baru
Magi> create switch SW1        # Buat switch
Magi> create router R1         # Buat router
Magi> link H1 SW1:1 10         # Sambungkan H1 ke SW1:Port1, delay=10ms
Magi> link SW1:24 R1:1 5       # Sambungkan SW1:Port24 ke R1:Port1, delay=5ms
Magi> topology                 # Tampilkan topologi aktif
Magi> save mynet.json          # Simpan ke JSON
Magi> load mynet.json          # Muat dari JSON
Magi> unlink H1 SW1:1          # Putuskan sambungan
Magi> help                     # Daftar semua perintah
Magi> exit                     # Keluar
```

## Struktur Direktori

```
├── include/
│   ├── json_minimal.hpp        # JSON parser/serializer (header-only)
│   ├── cli.hpp
│   └── milestone0/
│       ├── packet.hpp          # Abstract Packet base class
│       ├── node.hpp            # Node base class
│       ├── interface.hpp       # Interface (port) class
│       ├── link.hpp            # Link (kabel virtual)
│       └── simulator.hpp       # Manajemen topologi
├── src/
│   ├── main.cpp
│   ├── cli.cpp
│   └── milestone0/
│       ├── node.cpp
│       ├── interface.cpp
│       ├── link.cpp
│       └── simulator.cpp
├── topology.json               # Contoh konfigurasi topologi
├── Makefile
└── README.md
```

## Milestone Progress

- [x] **Milestone 0** — Fondasi: Packet, Node, Interface, Link, CLI, JSON save/load
- [ ] Milestone 1 — Data Link Layer (Ethernet, ARP, Switch, VLAN)
- [ ] Milestone 2 — Network Layer (IPv4, ICMP, Routing)
- [ ] Milestone 3 — Transport Layer (TCP State Machine, UDP)
- [ ] Milestone 4 — Application Layer (Socket API, DHCP, DNS, HTTP)

## Pembagian Tugas

| Nama | NIM |
| Aziza Dharma Putri | 13524017 |
| Ahmad Zaky Robbani | 13524045 | 
| Marcel Luther Sitorus | 13524063 | 
| Alya Nur Rahmah | 13524081 | 
## Bahasa
C++17 

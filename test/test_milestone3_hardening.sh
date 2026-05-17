#!/usr/bin/env bash
set -euo pipefail
ROOT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
cd "$ROOT_DIR"

TMP_CPP="$(mktemp /tmp/m3_hardening_XXXX.cpp)"
TMP_BIN="$(mktemp /tmp/m3_hardening_XXXX)"
trap 'rm -f "$TMP_CPP" "$TMP_BIN"' EXIT

cat > "$TMP_CPP" <<'CPP'
#include "milestone3/tcp.hpp"
#include "milestone3/tcp_socket.hpp"
#include "milestone3/udp.hpp"
#include <iostream>
#include <stdexcept>
#include <string>
#include <vector>

static std::vector<uint8_t> bytes(const std::string& s) {
    return std::vector<uint8_t>(s.begin(), s.end());
}

static std::string text(const std::vector<uint8_t>& b) {
    return std::string(b.begin(), b.end());
}

static std::vector<uint8_t> tcpWithChecksum(const std::string& srcIp,
                                            const std::string& dstIp,
                                            const TCPSegment& seg) {
    auto raw = seg.toBytes();
    uint16_t checksum = TCPSegment::calcChecksum(srcIp, dstIp, raw);
    raw[16] = (checksum >> 8) & 0xFF;
    raw[17] = checksum & 0xFF;
    return raw;
}

static std::vector<uint8_t> udpWithChecksum(const std::string& srcIp,
                                            const std::string& dstIp,
                                            const UDPSegment& seg) {
    auto raw = seg.toBytes();
    uint16_t checksum = UDPSegment::calcChecksum(srcIp, dstIp, raw);
    raw[6] = (checksum >> 8) & 0xFF;
    raw[7] = checksum & 0xFF;
    return raw;
}

int main() {
    const std::string a = "10.0.0.1";
    const std::string b = "10.0.0.2";

    // 1. TCP out-of-order reassembly: World arrives before Hello.
    TCPSocket sock;
    sock.state = TCPState::ESTABLISHED;
    sock.localIp = b;
    sock.localPort = 80;
    sock.remoteIp = a;
    sock.remotePort = 5000;
    sock.seqNum = 1000;
    sock.ackNum = 1;
    sock.sendFn = [](const TCPSegment&) {};

    sock.handleSegment(TCPSegment(5000, 80, 6, 0, TCP_PSH | TCP_ACK, bytes("World")));
    if (!sock.recvBuffer.empty()) {
        std::cerr << "FAIL: out-of-order segment should be pending, not delivered\n";
        return 1;
    }
    sock.handleSegment(TCPSegment(5000, 80, 1, 0, TCP_PSH | TCP_ACK, bytes("Hello")));
    if (text(sock.recvBuffer) != "HelloWorld") {
        std::cerr << "FAIL: expected HelloWorld, got " << text(sock.recvBuffer) << "\n";
        return 1;
    }

    // 2. TCP checksum validation.
    auto tcpRaw = tcpWithChecksum(a, b, TCPSegment(5000, 80, 1, 0, TCP_PSH, bytes("OK")));
    TCPSegment::decode(tcpRaw, a, b);
    tcpRaw.back() ^= 0xFF;
    bool tcpDropped = false;
    try { TCPSegment::decode(tcpRaw, a, b); }
    catch (const std::exception&) { tcpDropped = true; }
    if (!tcpDropped) {
        std::cerr << "FAIL: corrupt TCP checksum was accepted\n";
        return 1;
    }

    // 3. UDP checksum validation.
    auto udpRaw = udpWithChecksum(a, b, UDPSegment(53000, 53, bytes("DNS")));
    UDPSegment::decode(udpRaw, a, b);
    udpRaw.back() ^= 0xFF;
    bool udpDropped = false;
    try { UDPSegment::decode(udpRaw, a, b); }
    catch (const std::exception&) { udpDropped = true; }
    if (!udpDropped) {
        std::cerr << "FAIL: corrupt UDP checksum was accepted\n";
        return 1;
    }

    // 4. Wrong ACK must not establish a SYN_SENT socket.
    TCPSocket client;
    client.state = TCPState::SYN_SENT;
    client.localIp = a;
    client.localPort = 5000;
    client.remoteIp = b;
    client.remotePort = 80;
    client.seqNum = 101; // next local seq after SYN was sent
    client.ackNum = 0;
    client.sendFn = [](const TCPSegment&) {};
    client.handleSegment(TCPSegment(80, 5000, 7000, 100, TCP_SYN | TCP_ACK));
    if (client.state == TCPState::ESTABLISHED) {
        std::cerr << "FAIL: wrong ACK established the connection\n";
        return 1;
    }

    std::cout << "Milestone 3 hardening tests passed.\n";
    return 0;
}
CPP

g++ -std=c++17 -Wall -Wextra -Iinclude \
    "$TMP_CPP" \
    src/milestone3/tcp.cpp \
    src/milestone3/tcp_socket.cpp \
    src/milestone3/udp.cpp \
    -o "$TMP_BIN"

"$TMP_BIN"

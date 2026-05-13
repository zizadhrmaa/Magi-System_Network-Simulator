#include "milestone1/host.hpp"
#include "milestone0/interface.hpp"
#include <iostream>
#include <iomanip>
#include <stdexcept>
#include <chrono>

Host::Host(const std::string& name) : Node(name, NodeType::HOST) {}

std::string Host::myIp() const { return ipFromCidr(ipAddress); }

bool Host::isLocalSubnet(const std::string& dstIp) const {
    if (ipAddress.empty()) return false;
    return inSameSubnet(myIp(), dstIp, prefixFromCidr(ipAddress));
}

std::string Host::resolveNextHop(const std::string& dstIp) const {
    return isLocalSubnet(dstIp) ? dstIp : ipFromCidr(defaultGateway);
}

Interface* Host::getOutInterface() const {
    auto it = interfaces.find(1);
    if (it != interfaces.end() && it->second->isConnected()) return it->second.get();
    return nullptr;
}

void Host::sendFrame(const std::string& dstMac, uint16_t etherType,
                     const std::vector<uint8_t>& payload) {
    Interface* out = getOutInterface();
    if (!out) { std::cout << "[" << name << "] Tidak ada interface aktif.\n"; return; }
    EthernetFrame frame(dstMac, out->macAddress, etherType, payload);
    out->send(frame.toBytes());
}

void Host::sendArpRequest(const std::string& targetIp) {
    Interface* out = getOutInterface();
    if (!out) return;
    std::cout << "[" << name << "] ARP Request: siapa " << targetIp
              << "? (dari " << myIp() << " / " << out->macAddress << ")\n";
    ARPMessage arp(ARP_REQUEST, out->macAddress, myIp(), "00:00:00:00:00:00", targetIp);
    sendFrame(BROADCAST_MAC, ETHERTYPE_ARP, arp.toBytes());
}

void Host::sendArpReply(const std::string& dstMac, const std::string& dstIp) {
    Interface* out = getOutInterface();
    if (!out) return;
    std::cout << "[" << name << "] ARP Reply: " << myIp()
              << " ada di " << out->macAddress << " -> " << dstIp << "\n";
    ARPMessage arp(ARP_REPLY, out->macAddress, myIp(), dstMac, dstIp);
    sendFrame(dstMac, ETHERTYPE_ARP, arp.toBytes());
}

void Host::processArp(const ARPMessage& arp) {
    arpCache.learn(arp.senderIp, arp.senderMac);
    if (arp.isRequest() && arp.targetIp == myIp())
        sendArpReply(arp.senderMac, arp.senderIp);
    else if (arp.isReply() && arp.targetIp == myIp()) {
        std::cout << "[" << name << "] ARP Reply diterima: "
                  << arp.senderIp << " ada di " << arp.senderMac << "\n";
        auto pending = arpCache.dequeue(arp.senderIp);
        if (!pending.empty()) {
            std::cout << "[" << name << "] Mengirim " << pending.size()
                      << " paket tertunda ke " << arp.senderIp << "\n";
            for (auto& pkt : pending)
                sendFrame(arp.senderMac, ETHERTYPE_IPV4, pkt);
        }
    }
}

void Host::processICMP(const std::string& srcIp, const ICMPMessage& icmp, int ttl) {
    if (icmp.isEchoRequest()) {
        auto reply = ICMPMessage::makeEchoReply(icmp.identifier, icmp.sequence, icmp.payload);
        IPv4Packet ipReply(myIp(), srcIp, IPPROTO_ICMP, reply.toBytes());
        sendL3Packet(srcIp, ipReply.toBytes());
        return;
    }
    if (!collectingIcmp) return;
    if (icmp.isEchoReply()) {
        lastIcmpResult = {true, true, false, false, srcIp, ttl, icmp.sequence};
    } else if (icmp.isTimeExceeded()) {
        lastIcmpResult = {true, false, true, false, srcIp, ttl, 0};
    } else if (icmp.isUnreachable()) {
        lastIcmpResult = {true, false, false, true, srcIp, ttl, 0};
    }
}

void Host::processIPv4(const EthernetFrame& frame) {
    IPv4Packet ip;
    try { ip = IPv4Packet::decode(frame.payload); }
    catch (std::exception& e) {
        std::cout << "[" << name << "] IPv4 error: " << e.what() << "\n";
        return;
    }
    if (ip.dstIp != myIp() && ip.dstIp != "255.255.255.255") return;

    if (ip.protocol == IPPROTO_ICMP) {
        try {
            auto icmp = ICMPMessage::decode(ip.payload);
            processICMP(ip.srcIp, icmp, ip.ttl);
        } catch (std::exception& e) {
            std::cout << "[" << name << "] ICMP error: " << e.what() << "\n";
        }
    } else if (ip.protocol == IPPROTO_TCP) {
        try {
            auto seg = TCPSegment::decode(ip.payload);
            processTCP(ip.srcIp, seg);
        } catch (std::exception& e) {
            std::cout << "[" << name << "] TCP error: " << e.what() << "\n";
        }
    } else if (ip.protocol == IPPROTO_UDP) {
        try {
            auto seg = UDPSegment::decode(ip.payload);
            processUDP(ip.srcIp, seg);
        } catch (std::exception& e) {
            std::cout << "[" << name << "] UDP error: " << e.what() << "\n";
        }
    }
}

void Host::handleReceive(Interface& , const std::vector<uint8_t>& raw) {
    try {
        auto frame = EthernetFrame::decode(raw);
        Interface* out = getOutInterface();
        if (out && frame.dstMac != out->macAddress && !frame.isBroadcast()) return;
        if (frame.etherType == ETHERTYPE_ARP) {
            try { processArp(ARPMessage::decode(frame.payload)); }
            catch (...) {}
        } else if (frame.etherType == ETHERTYPE_IPV4) {
            processIPv4(frame);
        }
    } catch (std::exception& e) {
        std::cout << "[" << name << "] Frame rusak: " << e.what() << "\n";
    }
}

void Host::sendL3Packet(const std::string& dstIp, const std::vector<uint8_t>& l3,
                        uint8_t ) {
    try { ipToBytes(dstIp); }
    catch (std::exception& e) {
        std::cout << "[" << name << "] IP tujuan tidak valid: " << e.what() << "\n";
        return;
    }
    if (!isLocalSubnet(dstIp) && defaultGateway.empty()) {
        std::cout << "[" << name << "] Tidak ada default gateway untuk tujuan "
                  << dstIp << ".\n";
        return;
    }
    std::string nextHop = resolveNextHop(dstIp);
    if (nextHop.empty()) {
        std::cout << "[" << name << "] Next hop kosong untuk tujuan " << dstIp << ".\n";
        return;
    }
    std::string mac     = arpCache.lookup(nextHop);
    if (!mac.empty()) {
        sendFrame(mac, ETHERTYPE_IPV4, l3);
    } else {
        std::cout << "[" << name << "] MAC " << nextHop
                  << " belum diketahui — paket diantrekan.\n";
        arpCache.enqueue(nextHop, l3);
        sendArpRequest(nextHop);
    }
}

void Host::ping(const std::string& dstIp) {
    if (ipAddress.empty()) {
        std::cout << "[" << name << "] Error: IP belum dikonfigurasi.\n";
        return;
    }
    try { ipToBytes(dstIp); }
    catch (std::exception& e) {
        std::cout << "[" << name << "] IP tujuan tidak valid: " << e.what() << "\n";
        return;
    }
    static uint16_t pingId = 1;
    uint16_t id  = pingId++;
    uint16_t seq = 1;

    auto icmp = ICMPMessage::makeEchoRequest(id, seq);
    IPv4Packet ipPkt(myIp(), dstIp, IPPROTO_ICMP, icmp.toBytes());

    std::cout << "[" << name << "] Mengirim ICMP Echo Request ke " << dstIp
              << " (id=" << id << " seq=" << seq << ")...\n";

    lastIcmpResult  = {};
    collectingIcmp  = true;
    auto t0 = std::chrono::steady_clock::now();
    sendL3Packet(dstIp, ipPkt.toBytes());
    auto ms = std::chrono::duration_cast<std::chrono::milliseconds>(
                  std::chrono::steady_clock::now() - t0).count();
    collectingIcmp  = false;

    if (lastIcmpResult.valid && lastIcmpResult.isReply) {
        std::cout << "[" << name << "] Reply from " << lastIcmpResult.fromIp
                  << ": bytes=" << icmp.payload.size()
                  << " time=" << ms << "ms"
                  << " TTL=" << lastIcmpResult.ttl << "\n";
    } else if (lastIcmpResult.valid && lastIcmpResult.isUnreachable) {
        std::cout << "[" << name << "] Destination Unreachable dari "
                  << lastIcmpResult.fromIp << "\n";
    } else {
        std::cout << "[" << name << "] Request timeout.\n";
    }
}

void Host::traceroute(const std::string& dstIp, int maxHops) {
    if (ipAddress.empty()) {
        std::cout << "[" << name << "] Error: IP belum dikonfigurasi.\n";
        return;
    }
    try { ipToBytes(dstIp); }
    catch (std::exception& e) {
        std::cout << "[" << name << "] IP tujuan tidak valid: " << e.what() << "\n";
        return;
    }
    std::cout << "[" << name << "] Traceroute ke " << dstIp
              << ", maks " << maxHops << " hop:\n";

    static uint16_t trId = 0x1000;
    uint16_t id = trId++;

    for (int ttl = 1; ttl <= maxHops; ++ttl) {
        auto icmp  = ICMPMessage::makeEchoRequest(id, uint16_t(ttl));
        IPv4Packet ipPkt(myIp(), dstIp, IPPROTO_ICMP, icmp.toBytes(), uint8_t(ttl));

        lastIcmpResult = {};
        collectingIcmp = true;
        auto t0 = std::chrono::steady_clock::now();
        sendL3Packet(dstIp, ipPkt.toBytes());
        auto ms = std::chrono::duration_cast<std::chrono::milliseconds>(
                      std::chrono::steady_clock::now() - t0).count();
        collectingIcmp = false;

        if (lastIcmpResult.valid) {
            std::cout << std::right << std::setw(3) << ttl << "  "
                      << std::left  << std::setw(20) << lastIcmpResult.fromIp
                      << std::right << ms << " ms\n";
            if (lastIcmpResult.isReply || lastIcmpResult.isUnreachable) break;
        } else {
            std::cout << std::right << std::setw(3) << ttl << "  *  (no response)\n";
        }
    }
    std::cout << "[" << name << "] Traceroute selesai.\n";
}

void Host::invalidateArpCache() {
    if (!arpCache.table.empty() || !arpCache.queue.empty()) {
        std::cout << "[" << name << "] ARP cache dibersihkan (interface terputus)\n";
        arpCache.clear();
    }
}

void Host::showArpCache() const {
    std::cout << "\n=== ARP Cache: " << name << " ===\n";
    arpCache.print();
    std::cout << "==============================\n\n";
}

uint16_t Host::nextEphemeralPort_ = 49152;

void Host::sendTCPSegment(const std::string& dstIp, const TCPSegment& seg) {
    auto raw = seg.toBytes();
    uint16_t cs = TCPSegment::calcChecksum(myIp(), dstIp, raw);
    raw[16] = (cs >> 8) & 0xFF;
    raw[17] = cs & 0xFF;
    IPv4Packet ip(myIp(), dstIp, IPPROTO_TCP, raw);
    sendL3Packet(dstIp, ip.toBytes());
}

void Host::processTCP(const std::string& srcIp, const TCPSegment& seg) {
    auto dstPort = seg.dstPort;
    auto it = tcpSockets.find(dstPort);
    if (it == tcpSockets.end()) {
        std::cout << "[" << name << "] TCP: port " << dstPort
                  << " tidak ada — segmen diabaikan.\n";
        return;
    }
    TCPSocket& sock = it->second;
    if (sock.state == TCPState::LISTEN) {
        sock.remoteIp   = srcIp;
        sock.remotePort = seg.srcPort;
        sock.sendFn = [this, srcIp](const TCPSegment& s) {
            sendTCPSegment(srcIp, s);
        };
    }
    sock.handleSegment(seg);
    auto it2 = tcpSockets.find(dstPort);
    if (it2 != tcpSockets.end() && it2->second.isClosed()) {
        tcpSockets.erase(it2);
    }
}

void Host::processUDP(const std::string& srcIp, const UDPSegment& seg) {
    auto it = udpSockets.find(seg.dstPort);
    if (it == udpSockets.end()) {
        std::cout << "[" << name << "] UDP: port " << seg.dstPort
                  << " tidak ada - datagram diabaikan.\n";
        return;
    }

    it->second.push_back({srcIp, seg.srcPort, seg.payload});
    std::cout << "[" << name << "] UDP: menerima " << seg.payload.size()
              << " bytes dari " << srcIp << ":" << seg.srcPort
              << " di port " << seg.dstPort << "\n";
}

uint16_t Host::tcpConnect(const std::string& dstIp, uint16_t dstPort, uint16_t srcPort) {
    if (ipAddress.empty()) {
        std::cout << "[" << name << "] Error: IP belum dikonfigurasi.\n";
        return 0;
    }
    try { ipToBytes(dstIp); }
    catch (std::exception& e) {
        std::cout << "[" << name << "] IP tujuan tidak valid: " << e.what() << "\n";
        return 0;
    }
    if (dstPort == 0) {
        std::cout << "[" << name << "] TCP Connect: port tujuan tidak valid.\n";
        return 0;
    }
    if (srcPort == 0) {
        do {
            srcPort = nextEphemeralPort_++;
            if (nextEphemeralPort_ == 0) nextEphemeralPort_ = 49152;
        } while (srcPort < 49152 || tcpSockets.count(srcPort));
    } else if (tcpSockets.count(srcPort)) {
        std::cout << "[" << name << "] Port " << srcPort << " sudah digunakan.\n";
        return 0;
    }
    std::cout << "[" << name << "] TCP Connect ke " << dstIp << ":" << dstPort
              << " dari port " << srcPort << "\n";

    TCPSocket& sock = tcpSockets[srcPort];
    sock.localIp    = myIp();
    sock.localPort  = srcPort;
    sock.remoteIp   = dstIp;
    sock.remotePort = dstPort;
    sock.sendFn     = [this, dstIp](const TCPSegment& s) {
        sendTCPSegment(dstIp, s);
    };

    sock.connect(myIp(), srcPort, dstIp, dstPort);

    if (sock.isEstablished()) {
        std::cout << "[" << name << "] 3-Way Handshake berhasil — ESTABLISHED\n";
        return srcPort;
    } else {
        std::cout << "[" << name << "] TCP Connect: handshake tidak selesai"
                  << " (state=" << tcpStateName(sock.state) << ")\n";
        tcpSockets.erase(srcPort);
        return 0;
    }
}

void Host::tcpListen(uint16_t port) {
    if (ipAddress.empty()) {
        std::cout << "[" << name << "] Error: IP belum dikonfigurasi.\n";
        return;
    }
    if (tcpSockets.count(port)) {
        std::cout << "[" << name << "] Port " << port << " sudah digunakan.\n";
        return;
    }
    TCPSocket& sock = tcpSockets[port];
    sock.localIp   = myIp();
    sock.localPort = port;
    sock.listen(myIp(), port);
    std::cout << "[" << name << "] TCP: mendengarkan di port " << port << "\n";
}

void Host::tcpClose(uint16_t localPort) {
    auto it = tcpSockets.find(localPort);
    if (it == tcpSockets.end()) {
        std::cout << "[" << name << "] TCP Close: port " << localPort
                  << " tidak memiliki socket.\n";
        return;
    }

    if (it->second.state == TCPState::LISTEN || it->second.isClosed()) {
        tcpSockets.erase(it);
        std::cout << "[" << name << "] TCP: port " << localPort
                  << " ditutup dan siap digunakan lagi.\n";
        return;
    }

    it->second.close();
    auto afterClose = tcpSockets.find(localPort);
    if (afterClose == tcpSockets.end()) {
        std::cout << "[" << name << "] TCP: port " << localPort
                  << " sudah CLOSED dan siap digunakan lagi.\n";
        return;
    }

    if (afterClose->second.isClosed()) {
        tcpSockets.erase(afterClose);
        std::cout << "[" << name << "] TCP: port " << localPort
                  << " sudah CLOSED dan siap digunakan lagi.\n";
    } else {
        std::cout << "[" << name << "] TCP: close dimulai di port " << localPort
                  << " (state=" << tcpStateName(afterClose->second.state) << ")\n";
    }
}

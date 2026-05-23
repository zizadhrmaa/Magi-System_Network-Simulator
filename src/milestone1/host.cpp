#include "milestone1/host.hpp"
#include "milestone4/http.hpp"
#include "milestone0/interface.hpp"
#include "milestone0/link.hpp"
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

std::vector<std::vector<uint8_t>> Host::fragmentForOutgoingLink(const std::vector<uint8_t>& l3, const Interface& out) const {
    if (!out.link || out.link->mtu <= 0 || static_cast<size_t>(out.link->mtu) >= l3.size()) {
        return {l3};
    }

    try {
        IPv4Packet ip = IPv4Packet::decode(l3);
        auto fragments = ip.fragment(static_cast<size_t>(out.link->mtu));
        if (fragments.size() <= 1) return {l3};

        std::vector<std::vector<uint8_t>> bytes;
        bytes.reserve(fragments.size());
        std::cout << "[" << name << "] Fragmentasi IPv4 id=" << ip.id
                  << ": " << l3.size() << " bytes > MTU " << out.link->mtu
                  << " -> " << fragments.size() << " fragment(s)\n";
        for (const auto& frag : fragments) {
            std::cout << "[" << name << "]   Frag offset=" << (frag.fragmentOffset * 8)
                      << " len=" << frag.payload.size()
                      << " MF=" << (frag.moreFragments ? "1" : "0") << "\n";
            bytes.push_back(frag.toBytes());
        }
        return bytes;
    } catch (std::exception& e) {
        std::cout << "[" << name << "] Fragmentasi IPv4 gagal: " << e.what()
                  << " — paket di-drop.\n";
        return {};
    }
}

bool Host::reassembleIPv4Fragment(const IPv4Packet& fragment, IPv4Packet& reassembled) {
    if (!fragment.isFragmented()) {
        reassembled = fragment;
        return true;
    }

    FragmentKey key{fragment.srcIp, fragment.dstIp, fragment.id, fragment.protocol};
    FragmentBuffer& buffer = fragmentBuffers[key];
    size_t offsetBytes = static_cast<size_t>(fragment.fragmentOffset) * 8;

    buffer.chunks[offsetBytes] = fragment.payload;
    if (!fragment.moreFragments) {
        buffer.haveLast = true;
        buffer.totalLen = offsetBytes + fragment.payload.size();
    }

    std::cout << "[" << name << "] Fragmen IPv4 diterima id=" << fragment.id
              << " offset=" << offsetBytes
              << " len=" << fragment.payload.size()
              << " MF=" << (fragment.moreFragments ? "1" : "0") << "\n";

    if (!buffer.haveLast) return false;

    std::vector<uint8_t> assembled;
    size_t cursor = 0;
    for (const auto& [offset, data] : buffer.chunks) {
        if (offset > cursor) return false;
        if (offset + data.size() <= cursor) continue;
        size_t start = cursor - offset;
        assembled.insert(assembled.end(), data.begin() + static_cast<std::ptrdiff_t>(start), data.end());
        cursor = offset + data.size();
        if (cursor >= buffer.totalLen) break;
    }

    if (cursor < buffer.totalLen) return false;

    reassembled = fragment;
    reassembled.moreFragments = false;
    reassembled.fragmentOffset = 0;
    reassembled.dontFragment = false;
    reassembled.payload = std::move(assembled);
    fragmentBuffers.erase(key);

    std::cout << "[" << name << "] Reassembly IPv4 selesai id=" << reassembled.id
              << " total_payload=" << reassembled.payload.size() << " bytes\n";
    return true;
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

    if (ip.isFragmented()) {
        IPv4Packet full;
        if (!reassembleIPv4Fragment(ip, full)) return;
        ip = full;
    }

    if (ip.protocol == IPPROTO_ICMP) {
        try {
            auto icmp = ICMPMessage::decode(ip.payload);
            processICMP(ip.srcIp, icmp, ip.ttl);
        } catch (std::exception& e) {
            std::cout << "[" << name << "] ICMP error: " << e.what() << "\n";
        }
    } else if (ip.protocol == IPPROTO_TCP) {
        try {
            auto seg = TCPSegment::decode(ip.payload, ip.srcIp, ip.dstIp);
            processTCP(ip.srcIp, seg);
        } catch (std::exception& e) {
            std::cout << "[" << name << "] TCP error: " << e.what() << "\n";
        }
    } else if (ip.protocol == IPPROTO_UDP) {
        try {
            auto seg = UDPSegment::decode(ip.payload, ip.srcIp, ip.dstIp);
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
    Interface* out = getOutInterface();
    if (!out) {
        std::cout << "[" << name << "] Tidak ada interface aktif.\n";
        return;
    }

    auto packets = fragmentForOutgoingLink(l3, *out);
    if (packets.empty()) return;

    if (dstIp == "255.255.255.255") {
        for (const auto& pkt : packets)
            sendFrame(BROADCAST_MAC, ETHERTYPE_IPV4, pkt);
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
        for (const auto& pkt : packets)
            sendFrame(mac, ETHERTYPE_IPV4, pkt);
    } else {
        std::cout << "[" << name << "] MAC " << nextHop
                  << " belum diketahui — " << packets.size()
                  << " paket diantrekan.\n";
        for (const auto& pkt : packets)
            arpCache.enqueue(nextHop, pkt);
        sendArpRequest(nextHop);
    }
}

void Host::ping(const std::string& dstIp, size_t payloadSize) {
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
    if (payloadSize != icmp.payload.size()) {
        icmp.payload.resize(payloadSize);
        for (size_t i = 0; i < icmp.payload.size(); ++i)
            icmp.payload[i] = static_cast<uint8_t>('A' + (i % 26));
    }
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

bool Host::isTCPLocalPortUsed(uint16_t port) const {
    if (tcpListeners.count(port)) return true;

    for (const auto& entry : tcpConnections) {
        if (entry.first.localPort == port) return true;
    }

    return false;
}

TCPSocket* Host::findTCPConnection(const TCPConnectionKey& key) {
    auto it = tcpConnections.find(key);
    return it == tcpConnections.end() ? nullptr : &it->second;
}

const TCPSocket* Host::findTCPConnection(const TCPConnectionKey& key) const {
    auto it = tcpConnections.find(key);
    return it == tcpConnections.end() ? nullptr : &it->second;
}

void Host::cleanupTCPConnectionIfDone(const TCPConnectionKey& key) {
    auto it = tcpConnections.find(key);

    if (it != tcpConnections.end() &&
        it->second.isClosed() &&
        it->second.recvBuffer.empty()) {
        tcpConnections.erase(it);
    }
}

void Host::sendTCPSegment(const std::string& dstIp, const TCPSegment& seg) {
    auto raw = seg.toBytes();

    uint16_t cs = TCPSegment::calcChecksum(myIp(), dstIp, raw);
    raw[16] = (cs >> 8) & 0xFF;
    raw[17] = cs & 0xFF;

    IPv4Packet ip(myIp(), dstIp, IPPROTO_TCP, raw);
    sendL3Packet(dstIp, ip.toBytes());
}

void Host::processTCP(const std::string& srcIp, const TCPSegment& seg) {
    TCPConnectionKey key{myIp(), seg.dstPort, srcIp, seg.srcPort};

    auto connIt = tcpConnections.find(key);

    if (connIt != tcpConnections.end()) {
        const size_t before = connIt->second.recvBuffer.size();
        connIt->second.handleSegment(seg);

        if (connIt->second.recvBuffer.size() > before) {
            HTTPServer::handleTCPData(*this, key);
        }

        cleanupTCPConnectionIfDone(key);
        return;
    }

    if (seg.hasSYN() && !seg.hasACK()) {
        auto listenerIt = tcpListeners.find(seg.dstPort);

        if (listenerIt == tcpListeners.end()) {
            std::cout << "[" << name << "] TCP: tidak ada listener di port "
                      << seg.dstPort << " — SYN diabaikan.\n";
            return;
        }

        std::cout << "[" << name << "] TCP: koneksi masuk "
                  << srcIp << ":" << seg.srcPort << " -> "
                  << myIp() << ":" << seg.dstPort << "\n";

        TCPSocket& child = tcpConnections[key];

        child.state      = TCPState::LISTEN;
        child.localIp    = myIp();
        child.localPort  = seg.dstPort;
        child.remoteIp   = srcIp;
        child.remotePort = seg.srcPort;
        child.sendFn     = [this, srcIp](const TCPSegment& s) {
            sendTCPSegment(srcIp, s);
        };

        child.handleSegment(seg);
        cleanupTCPConnectionIfDone(key);
        return;
    }

    std::cout << "[" << name << "] TCP: koneksi untuk "
              << myIp() << ":" << seg.dstPort << " <-> "
              << srcIp << ":" << seg.srcPort
              << " tidak ditemukan — segmen diabaikan.\n";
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

    try {
        ipToBytes(dstIp);
    } catch (std::exception& e) {
        std::cout << "[" << name << "] IP tujuan tidak valid: "
                  << e.what() << "\n";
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
        } while (srcPort < 49152 || isTCPLocalPortUsed(srcPort));
    } else if (isTCPLocalPortUsed(srcPort)) {
        std::cout << "[" << name << "] Port " << srcPort << " sudah digunakan.\n";
        return 0;
    }

    TCPConnectionKey key{myIp(), srcPort, dstIp, dstPort};

    std::cout << "[" << name << "] TCP Connect ke " << dstIp << ":" << dstPort
              << " dari port " << srcPort << "\n";

    TCPSocket& sock = tcpConnections[key];

    sock.localIp    = myIp();
    sock.localPort  = srcPort;
    sock.remoteIp   = dstIp;
    sock.remotePort = dstPort;
    sock.sendFn     = [this, dstIp](const TCPSegment& s) {
        sendTCPSegment(dstIp, s);
    };

    sock.connect(myIp(), srcPort, dstIp, dstPort);

    auto after = tcpConnections.find(key);

    if (after != tcpConnections.end() && after->second.isEstablished()) {
        std::cout << "[" << name << "] 3-Way Handshake berhasil — ESTABLISHED\n";
        return srcPort;
    }

    std::cout << "[" << name << "] TCP Connect: handshake tidak selesai";

    if (after != tcpConnections.end()) {
        std::cout << " (state=" << tcpStateName(after->second.state) << ")";
        tcpConnections.erase(after);
    }

    std::cout << "\n";
    return 0;
}

void Host::tcpListen(uint16_t port) {
    if (ipAddress.empty()) {
        std::cout << "[" << name << "] Error: IP belum dikonfigurasi.\n";
        return;
    }

    if (tcpListeners.count(port)) {
        std::cout << "[" << name << "] Port " << port << " sudah LISTEN.\n";
        return;
    }

    TCPSocket& sock = tcpListeners[port];

    sock.localIp   = myIp();
    sock.localPort = port;
    sock.listen(myIp(), port);

    std::cout << "[" << name << "] TCP: mendengarkan di port "
              << port << "\n";
}

void Host::tcpCloseConnection(const TCPConnectionKey& key) {
    auto it = tcpConnections.find(key);

    if (it == tcpConnections.end()) return;

    if (it->second.isClosed()) {
        if (it->second.recvBuffer.empty()) {
            tcpConnections.erase(it);
        }
        return;
    }

    if (it->second.state == TCPState::ESTABLISHED) {
        it->second.close();
    } else if (it->second.state == TCPState::CLOSE_WAIT ||
               it->second.state == TCPState::LAST_ACK ||
               it->second.state == TCPState::FIN_WAIT_1 ||
               it->second.state == TCPState::FIN_WAIT_2) {
    }

    cleanupTCPConnectionIfDone(key);
}

void Host::tcpClose(uint16_t localPort) {
    bool touched = false;

    auto listenerIt = tcpListeners.find(localPort);

    if (listenerIt != tcpListeners.end()) {
        tcpListeners.erase(listenerIt);
        touched = true;

        std::cout << "[" << name << "] TCP: listener port " << localPort << " ditutup.\n";
    }

    std::vector<TCPConnectionKey> keysToClose;

    for (const auto& entry : tcpConnections) {
        if (entry.first.localPort == localPort) {
            keysToClose.push_back(entry.first);
        }
    }

    for (const auto& key : keysToClose) {
        touched = true;
        tcpCloseConnection(key);

        std::cout << "[" << name << "] TCP: koneksi " << key.localIp << ":" << key.localPort << " <-> " << key.remoteIp << ":" << key.remotePort << " ditutup/dimulai close.\n";
    }

    if (!touched) {
        std::cout << "[" << name << "] TCP Close: port " << localPort << " tidak memiliki listener/koneksi.\n";
    }
}

void Host::httpServerStart(const std::string& filePath) {
    HTTPServer::start(*this, 80, filePath);
}

void Host::httpServerStop() {
    HTTPServer::stop(*this);
}

void Host::httpGet(const std::string& url) {
    HTTPClient::get(*this, url);
}

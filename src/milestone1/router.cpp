#include "milestone1/router.hpp"
#include "milestone0/interface.hpp"
#include "milestone0/link.hpp"
#include "milestone3/tcp.hpp"
#include "milestone3/udp.hpp"
#include <iostream>
#include <iomanip>
#include <algorithm>
#include <sstream>
#include <cctype>

Router::Router(const std::string& name) : Node(name, NodeType::ROUTER) {}

namespace {
std::string lowerCopy(std::string text) {
    std::transform(text.begin(), text.end(), text.begin(),
                   [](unsigned char c) { return static_cast<char>(std::tolower(c)); });
    return text;
}
}

std::string Router::aclActionName(AclAction action) {
    return action == AclAction::DENY ? "deny" : "permit";
}

std::string Router::aclProtocolName(AclProtocol protocol) {
    switch (protocol) {
        case AclProtocol::ICMP: return "icmp";
        case AclProtocol::TCP:  return "tcp";
        case AclProtocol::UDP:  return "udp";
        case AclProtocol::ANY:  return "any";
    }
    return "any";
}

bool Router::parseAclAction(const std::string& text, AclAction& out) {
    std::string v = lowerCopy(text);
    if (v == "permit" || v == "allow") { out = AclAction::PERMIT; return true; }
    if (v == "deny" || v == "drop" || v == "block") { out = AclAction::DENY; return true; }
    return false;
}

bool Router::parseAclProtocol(const std::string& text, AclProtocol& out) {
    std::string v = lowerCopy(text);
    if (v == "any" || v == "*") { out = AclProtocol::ANY; return true; }
    if (v == "icmp") { out = AclProtocol::ICMP; return true; }
    if (v == "tcp") { out = AclProtocol::TCP; return true; }
    if (v == "udp") { out = AclProtocol::UDP; return true; }
    return false;
}

bool Router::parseAclPort(const std::string& text, int& out) {
    std::string v = lowerCopy(text);
    if (v == "any" || v == "*" || v == "-") { out = -1; return true; }
    if (v.empty()) return false;
    for (char ch : v) {
        if (!std::isdigit(static_cast<unsigned char>(ch))) return false;
    }
    try {
        int port = std::stoi(v);
        if (port < 0 || port > 65535) return false;
        out = port;
        return true;
    } catch (...) {
        return false;
    }
}

bool Router::aclAddressMatches(const std::string& rule, const std::string& ip) {
    std::string r = lowerCopy(rule);
    if (r == "any" || r == "*" || r.empty()) return true;
    try {
        if (rule.find('/') == std::string::npos) {
            return ipFromCidr(rule) == ip;
        }
        return inSameSubnet(ip, ipFromCidr(rule), prefixFromCidr(rule));
    } catch (...) {
        return false;
    }
}

bool Router::addAclRule(const std::string& actionText, const std::string& protocolText,
                        const std::string& src, const std::string& dst,
                        const std::string& srcPortText, const std::string& dstPortText) {
    AclAction action;
    AclProtocol protocol;
    int srcPort = -1;
    int dstPort = -1;

    if (!parseAclAction(actionText, action)) {
        std::cout << "[" << name << "] ACL error: action harus permit/deny.\n";
        return false;
    }
    if (!parseAclProtocol(protocolText, protocol)) {
        std::cout << "[" << name << "] ACL error: protocol harus any/icmp/tcp/udp.\n";
        return false;
    }
    if (!parseAclPort(srcPortText, srcPort) || !parseAclPort(dstPortText, dstPort)) {
        std::cout << "[" << name << "] ACL error: port harus 0..65535 atau any.\n";
        return false;
    }
    if ((protocol == AclProtocol::ICMP || protocol == AclProtocol::ANY) &&
        (srcPort >= 0 || dstPort >= 0)) {
        std::cout << "[" << name << "] ACL error: port hanya berlaku untuk TCP/UDP.\n";
        return false;
    }
    try {
        if (lowerCopy(src) != "any" && src != "*") {
            ipToBytes(ipFromCidr(src));
            prefixFromCidr(src);
        }
        if (lowerCopy(dst) != "any" && dst != "*") {
            ipToBytes(ipFromCidr(dst));
            prefixFromCidr(dst);
        }
    } catch (std::exception& e) {
        std::cout << "[" << name << "] ACL error: alamat IP/CIDR tidak valid: " << e.what() << "\n";
        return false;
    }

    aclRules.push_back({action, protocol, src, dst, srcPort, dstPort});
    std::cout << "[" << name << "] ACL rule ditambahkan: "
              << aclActionName(action) << " " << aclProtocolName(protocol)
              << " src=" << src << " dst=" << dst
              << " sport=" << (srcPort < 0 ? std::string("any") : std::to_string(srcPort))
              << " dport=" << (dstPort < 0 ? std::string("any") : std::to_string(dstPort))
              << "\n";
    return true;
}

void Router::clearAclRules() {
    aclRules.clear();
    std::cout << "[" << name << "] Semua ACL rule dihapus.\n";
}

void Router::showAclRules() const {
    std::cout << "\n=== ACL Firewall: " << name << " ===\n";
    if (aclRules.empty()) {
        std::cout << "  (kosong) default: permit all\n";
    } else {
        for (size_t i = 0; i < aclRules.size(); ++i) {
            const auto& r = aclRules[i];
            std::cout << "  " << (i + 1) << ". "
                      << aclActionName(r.action) << " " << aclProtocolName(r.protocol)
                      << " src=" << r.src << " dst=" << r.dst
                      << " sport=" << (r.srcPort < 0 ? std::string("any") : std::to_string(r.srcPort))
                      << " dport=" << (r.dstPort < 0 ? std::string("any") : std::to_string(r.dstPort))
                      << "\n";
        }
        std::cout << "  Default: permit all\n";
    }
    std::cout << "==============================\n\n";
}

bool Router::configureNat(int insidePort, int outsidePort, const std::string& publicIp) {
    if (insidePort <= 0 || outsidePort <= 0 || insidePort == outsidePort) {
        std::cout << "[" << name << "] NAT error: inside_port dan outside_port harus valid dan berbeda.\n";
        return false;
    }
    if (!publicIp.empty()) {
        try { ipToBytes(ipFromCidr(publicIp)); }
        catch (std::exception& e) {
            std::cout << "[" << name << "] NAT error: public_ip tidak valid: " << e.what() << "\n";
            return false;
        }
    }
    if (interfaces.find(insidePort) == interfaces.end()) getOrCreateInterface(insidePort);
    if (interfaces.find(outsidePort) == interfaces.end()) getOrCreateInterface(outsidePort);

    natConfig.enabled = true;
    natConfig.insidePort = insidePort;
    natConfig.outsidePort = outsidePort;
    natConfig.publicIp = publicIp.empty() ? "" : ipFromCidr(publicIp);
    natConfig.nextPatPort = 40000;
    natMappings.clear();

    std::cout << "[" << name << "] NAT/PAT aktif: inside Port" << insidePort
              << " -> outside Port" << outsidePort;
    std::string pub = natPublicIp();
    if (!pub.empty()) std::cout << " public_ip=" << pub;
    std::cout << "\n";
    return true;
}

void Router::disableNat() {
    natConfig = NatConfig{};
    natMappings.clear();
    std::cout << "[" << name << "] NAT/PAT dimatikan.\n";
}

void Router::showNat() const {
    std::cout << "\n=== NAT/PAT: " << name << " ===\n";
    if (!natConfig.enabled) {
        std::cout << "  disabled\n";
    } else {
        std::cout << "  inside  : Port" << natConfig.insidePort << "\n";
        std::cout << "  outside : Port" << natConfig.outsidePort << "\n";
        std::cout << "  public  : " << natPublicIp() << "\n";
        if (natMappings.empty()) {
            std::cout << "  mappings: (kosong)\n";
        } else {
            std::cout << "  mappings:\n";
            for (const auto& m : natMappings) {
                std::string proto = m.protocol == IPPROTO_TCP ? "tcp" : (m.protocol == IPPROTO_UDP ? "udp" : "icmp");
                std::cout << "    " << proto << " " << m.insideIp << ":" << m.insidePort
                          << " -> " << natPublicIp() << ":" << m.publicPort
                          << " <-> " << m.remoteIp;
                if (m.remotePort) std::cout << ":" << m.remotePort;
                std::cout << "\n";
            }
        }
    }
    std::cout << "==============================\n\n";
}

bool Router::enableRip(int intervalCommands) {
    if (intervalCommands <= 0) intervalCommands = 3;
    ripConfig.enabled = true;
    ripConfig.intervalCommands = intervalCommands;
    std::cout << "[" << name << "] RIPv2 aktif (MagiSocket UDP/520; "
              << "RIPv2 UDP broadcast 224.0.0.9:520 dimodelkan sebagai datagram UDP antar-router, interval "
              << ripConfig.intervalCommands << " interaksi CLI).\n";
    return true;
}

void Router::disableRip() {
    ripConfig = RipConfig{};
    clearRipRoutes();
    std::cout << "[" << name << "] RIPv2 dimatikan; route dinamis RIP dihapus.\n";
}

void Router::showRip() const {
    std::cout << "\n=== RIPv2: " << name << " ===\n";
    if (!ripConfig.enabled) {
        std::cout << "  disabled\n";
    } else {
        std::cout << "  enabled: yes\n";
        std::cout << "  transport: MagiSocket UDP/520; broadcast 224.0.0.9:520 dimodelkan ke neighbor router\n";
        std::cout << "  interval: " << ripConfig.intervalCommands << " CLI interaction(s)\n";
        int count = 0;
        for (const auto& r : routingTable) if (r.ripDynamic) count++;
        std::cout << "  dynamic routes: " << count << "\n";
    }
    std::cout << "==============================\n\n";
}

void Router::clearRipRoutes() {
    routingTable.erase(std::remove_if(routingTable.begin(), routingTable.end(),
        [](const RoutingEntry& e) { return e.ripDynamic; }), routingTable.end());
}

void Router::addRipRoute(const std::string& destination, const std::string& nextHop,
                         int outPort, int vlanId, int metric) {
    if (metric <= 0) metric = 1;
    if (metric > 16) metric = 16;
    for (const auto& e : routingTable) {
        if (!e.ripDynamic && e.destination == destination) return;
    }
    for (auto& e : routingTable) {
        if (e.ripDynamic && e.destination == destination) {
            if (metric < e.metric || e.interface != outPort || e.nextHop != nextHop || e.vlanId != vlanId) {
                e.nextHop = nextHop;
                e.interface = outPort;
                e.vlanId = vlanId;
                e.metric = metric;
            }
            return;
        }
    }
    routingTable.emplace_back(destination, nextHop, outPort, vlanId, true, metric);
}

std::vector<Router::L3Interface> Router::getL3Interfaces() const {
    return configuredL3Interfaces();
}

void Router::sendUdpDatagram(const std::string& srcIp, uint16_t srcPort,
                             const std::string& dstIp, uint16_t dstPort,
                             const std::vector<uint8_t>& payload) {
    if (srcPort == 0 || dstPort == 0) {
        throw std::runtime_error("port UDP tidak valid");
    }

    auto [found, route] = findRoute(dstIp);
    if (!found) {
        std::cout << "[" << name << "] UDP/MagiSocket: tidak ada route ke "
                  << dstIp << " -- datagram di-drop.\n";
        return;
    }

    auto outIt = interfaces.find(route.interface);
    if (outIt == interfaces.end() || !outIt->second || !outIt->second->isConnected()) {
        std::cout << "[" << name << "] UDP/MagiSocket: Port" << route.interface
                  << " tidak aktif -- datagram di-drop.\n";
        return;
    }

    std::string resolvedHop = route.nextHop.empty() ? dstIp : route.nextHop;
    const L3Interface* outL3 = findOutputL3(route, resolvedHop);
    int outVlan = outputVlanFor(route, outL3);

    std::string actualSrcIp = srcIp;
    if (actualSrcIp.empty() || actualSrcIp == "0.0.0.0") {
        if (outL3 && !outL3->ipAddress.empty()) actualSrcIp = ipFromCidr(outL3->ipAddress);
    }
    if (actualSrcIp.empty() || actualSrcIp == "0.0.0.0") {
        for (const auto& l3 : configuredL3Interfaces()) {
            if (!l3.ipAddress.empty()) { actualSrcIp = ipFromCidr(l3.ipAddress); break; }
        }
    }
    if (actualSrcIp.empty() || actualSrcIp == "0.0.0.0") {
        std::cout << "[" << name << "] UDP/MagiSocket: source IP router belum tersedia.\n";
        return;
    }

    UDPSegment udp(srcPort, dstPort, payload);
    auto raw = udp.toBytes();
    uint16_t checksum = UDPSegment::calcChecksum(actualSrcIp, dstIp, raw);
    raw[6] = (checksum >> 8) & 0xFF;
    raw[7] = checksum & 0xFF;

    IPv4Packet packet(actualSrcIp, dstIp, IPPROTO_UDP, raw);
    std::cout << "[" << name << "] MagiSocket UDP/" << srcPort
              << " -> " << dstIp << ":" << dstPort
              << " (" << payload.size() << " bytes) via Port" << route.interface << "\n";
    forwardIPv4(packet, *outIt->second, resolvedHop, outVlan);
}

void Router::processLocalUDP(const std::string& srcIp, const UDPSegment& seg) {
    auto it = udpSockets.find(seg.dstPort);
    if (it == udpSockets.end()) {
        std::cout << "[" << name << "] UDP: port " << seg.dstPort
                  << " tidak ada - datagram diabaikan.\n";
        return;
    }

    it->second.push_back({srcIp, seg.srcPort, seg.payload});
    std::cout << "[" << name << "] UDP: menerima " << seg.payload.size()
              << " bytes dari " << srcIp << ":" << seg.srcPort
              << " di port " << seg.dstPort;
    if (seg.dstPort == 520) std::cout << " (RIPv2/MagiSocket)";
    std::cout << "\n";
}

std::string Router::natPublicIp() const {
    if (!natConfig.publicIp.empty()) return natConfig.publicIp;
    if (natConfig.outsidePort > 0) {
        for (const auto& l3 : configuredL3Interfaces()) {
            if (l3.port == natConfig.outsidePort && !l3.ipAddress.empty()) {
                try { return ipFromCidr(l3.ipAddress); } catch (...) {}
            }
        }
        auto it = interfaces.find(natConfig.outsidePort);
        if (it != interfaces.end() && !it->second->ipAddress.empty()) {
            try { return ipFromCidr(it->second->ipAddress); } catch (...) {}
        }
    }
    return "";
}

bool Router::isNatInsidePort(int port) const {
    return natConfig.enabled && port == natConfig.insidePort;
}

bool Router::isNatOutsidePort(int port) const {
    return natConfig.enabled && port == natConfig.outsidePort;
}

uint16_t Router::allocateNatPort() {
    for (uint32_t attempts = 0; attempts < 20000; ++attempts) {
        uint16_t port = natConfig.nextPatPort++;
        if (natConfig.nextPatPort > 60999 || natConfig.nextPatPort < 40000) natConfig.nextPatPort = 40000;
        bool used = false;
        for (const auto& m : natMappings) {
            if (m.publicPort == port) { used = true; break; }
        }
        if (!used) return port;
    }
    return 0;
}

bool Router::rewriteTcpSource(IPv4Packet& ip, uint16_t newSrcPort, const std::string& newSrcIp) const {
    try {
        auto tcp = TCPSegment::decode(ip.payload);
        tcp.srcPort = newSrcPort;
        auto raw = tcp.toBytes();
        uint16_t cs = TCPSegment::calcChecksum(newSrcIp, ip.dstIp, raw);
        raw[16] = (cs >> 8) & 0xFF;
        raw[17] = cs & 0xFF;
        ip.srcIp = newSrcIp;
        ip.payload = std::move(raw);
        return true;
    } catch (std::exception& e) {
        std::cout << "[" << name << "] NAT/TCP source rewrite gagal: " << e.what() << "\n";
        return false;
    }
}

bool Router::rewriteTcpDestination(IPv4Packet& ip, uint16_t newDstPort, const std::string& newDstIp) const {
    try {
        auto tcp = TCPSegment::decode(ip.payload);
        tcp.dstPort = newDstPort;
        auto raw = tcp.toBytes();
        uint16_t cs = TCPSegment::calcChecksum(ip.srcIp, newDstIp, raw);
        raw[16] = (cs >> 8) & 0xFF;
        raw[17] = cs & 0xFF;
        ip.dstIp = newDstIp;
        ip.payload = std::move(raw);
        return true;
    } catch (std::exception& e) {
        std::cout << "[" << name << "] NAT/TCP destination rewrite gagal: " << e.what() << "\n";
        return false;
    }
}

bool Router::rewriteUdpSource(IPv4Packet& ip, uint16_t newSrcPort, const std::string& newSrcIp) const {
    try {
        auto udp = UDPSegment::decode(ip.payload);
        udp.srcPort = newSrcPort;
        auto raw = udp.toBytes();
        uint16_t cs = UDPSegment::calcChecksum(newSrcIp, ip.dstIp, raw);
        raw[6] = (cs >> 8) & 0xFF;
        raw[7] = cs & 0xFF;
        ip.srcIp = newSrcIp;
        ip.payload = std::move(raw);
        return true;
    } catch (std::exception& e) {
        std::cout << "[" << name << "] NAT/UDP source rewrite gagal: " << e.what() << "\n";
        return false;
    }
}

bool Router::rewriteUdpDestination(IPv4Packet& ip, uint16_t newDstPort, const std::string& newDstIp) const {
    try {
        auto udp = UDPSegment::decode(ip.payload);
        udp.dstPort = newDstPort;
        auto raw = udp.toBytes();
        uint16_t cs = UDPSegment::calcChecksum(ip.srcIp, newDstIp, raw);
        raw[6] = (cs >> 8) & 0xFF;
        raw[7] = cs & 0xFF;
        ip.dstIp = newDstIp;
        ip.payload = std::move(raw);
        return true;
    } catch (std::exception& e) {
        std::cout << "[" << name << "] NAT/UDP destination rewrite gagal: " << e.what() << "\n";
        return false;
    }
}

bool Router::rewriteIcmpIdentifier(IPv4Packet& ip, uint16_t newIdentifier) const {
    try {
        auto icmp = ICMPMessage::decode(ip.payload);
        icmp.identifier = newIdentifier;
        ip.payload = icmp.toBytes();
        return true;
    } catch (std::exception& e) {
        std::cout << "[" << name << "] NAT/ICMP rewrite gagal: " << e.what() << "\n";
        return false;
    }
}

bool Router::applySourceNat(IPv4Packet& ip, int inPort, int outPort) {
    if (!natConfig.enabled || !isNatInsidePort(inPort) || !isNatOutsidePort(outPort)) return true;
    if (ip.fragmentOffset > 0) {
        std::cout << "[" << name << "] NAT: non-initial fragment tidak dapat di-PAT — paket di-drop.\n";
        return false;
    }

    std::string publicIp = natPublicIp();
    if (publicIp.empty()) {
        std::cout << "[" << name << "] NAT error: public IP tidak tersedia.\n";
        return false;
    }

    uint16_t insidePort = 0;
    uint16_t remotePort = 0;
    uint16_t publicPort = 0;
    if (ip.protocol == IPPROTO_TCP) {
        try { auto tcp = TCPSegment::decode(ip.payload); insidePort = tcp.srcPort; remotePort = tcp.dstPort; }
        catch (...) { std::cout << "[" << name << "] NAT/TCP parse error — paket di-drop.\n"; return false; }
    } else if (ip.protocol == IPPROTO_UDP) {
        try { auto udp = UDPSegment::decode(ip.payload); insidePort = udp.srcPort; remotePort = udp.dstPort; }
        catch (...) { std::cout << "[" << name << "] NAT/UDP parse error — paket di-drop.\n"; return false; }
    } else if (ip.protocol == IPPROTO_ICMP) {
        try { auto icmp = ICMPMessage::decode(ip.payload); insidePort = icmp.identifier; remotePort = 0; }
        catch (...) { std::cout << "[" << name << "] NAT/ICMP parse error — paket di-drop.\n"; return false; }
    } else {
        return true;
    }

    for (const auto& m : natMappings) {
        if (m.protocol == ip.protocol && m.insideIp == ip.srcIp && m.insidePort == insidePort &&
            m.remoteIp == ip.dstIp && m.remotePort == remotePort) {
            publicPort = m.publicPort;
            break;
        }
    }
    if (publicPort == 0) {
        publicPort = allocateNatPort();
        if (publicPort == 0) {
            std::cout << "[" << name << "] NAT error: port PAT habis.\n";
            return false;
        }
        natMappings.push_back({ip.protocol, ip.srcIp, insidePort, ip.dstIp, remotePort, publicPort});
    }

    std::string originalSrc = ip.srcIp;
    bool ok = false;
    if (ip.protocol == IPPROTO_TCP) ok = rewriteTcpSource(ip, publicPort, publicIp);
    else if (ip.protocol == IPPROTO_UDP) ok = rewriteUdpSource(ip, publicPort, publicIp);
    else { ip.srcIp = publicIp; ok = rewriteIcmpIdentifier(ip, publicPort); }
    if (!ok) return false;

    std::cout << "[" << name << "] NAT OUT "
              << originalSrc << ":" << insidePort
              << " -> " << publicIp << ":" << publicPort
              << " tujuan " << ip.dstIp;
    if (remotePort) std::cout << ":" << remotePort;
    std::cout << "\n";
    return true;
}

bool Router::applyDestinationNat(IPv4Packet& ip, int inPort) {
    if (!natConfig.enabled || !isNatOutsidePort(inPort)) return true;
    std::string publicIp = natPublicIp();
    if (publicIp.empty() || ip.dstIp != publicIp) return true;
    if (ip.fragmentOffset > 0) {
        std::cout << "[" << name << "] NAT: non-initial inbound fragment tidak dapat di-PAT — paket di-drop.\n";
        return false;
    }

    uint16_t publicPort = 0;
    uint16_t remotePort = 0;
    if (ip.protocol == IPPROTO_TCP) {
        try { auto tcp = TCPSegment::decode(ip.payload); publicPort = tcp.dstPort; remotePort = tcp.srcPort; }
        catch (...) { std::cout << "[" << name << "] NAT inbound TCP parse error — paket di-drop.\n"; return false; }
    } else if (ip.protocol == IPPROTO_UDP) {
        try { auto udp = UDPSegment::decode(ip.payload); publicPort = udp.dstPort; remotePort = udp.srcPort; }
        catch (...) { std::cout << "[" << name << "] NAT inbound UDP parse error — paket di-drop.\n"; return false; }
    } else if (ip.protocol == IPPROTO_ICMP) {
        try { auto icmp = ICMPMessage::decode(ip.payload); publicPort = icmp.identifier; remotePort = 0; }
        catch (...) { std::cout << "[" << name << "] NAT inbound ICMP parse error — paket di-drop.\n"; return false; }
    } else {
        return true;
    }

    const NatMapping* match = nullptr;
    for (const auto& m : natMappings) {
        if (m.protocol == ip.protocol && m.publicPort == publicPort &&
            m.remoteIp == ip.srcIp && m.remotePort == remotePort) {
            match = &m;
            break;
        }
    }
    if (!match) {
        std::cout << "[" << name << "] NAT IN: mapping tidak ditemukan untuk "
                  << publicIp << ":" << publicPort << " — paket di-drop.\n";
        return false;
    }

    std::string originalDst = ip.dstIp;
    bool ok = false;
    if (ip.protocol == IPPROTO_TCP) ok = rewriteTcpDestination(ip, match->insidePort, match->insideIp);
    else if (ip.protocol == IPPROTO_UDP) ok = rewriteUdpDestination(ip, match->insidePort, match->insideIp);
    else { ip.dstIp = match->insideIp; ok = rewriteIcmpIdentifier(ip, match->insidePort); }
    if (!ok) return false;

    std::cout << "[" << name << "] NAT IN "
              << originalDst << ":" << publicPort
              << " -> " << match->insideIp << ":" << match->insidePort
              << " dari " << ip.srcIp;
    if (remotePort) std::cout << ":" << remotePort;
    std::cout << "\n";
    return true;
}

bool Router::aclAllows(const IPv4Packet& ip, uint16_t srcPort, uint16_t dstPort) const {
    for (const auto& rule : aclRules) {
        bool protoMatch = false;
        if (rule.protocol == AclProtocol::ANY) protoMatch = true;
        else if (rule.protocol == AclProtocol::ICMP && ip.protocol == IPPROTO_ICMP) protoMatch = true;
        else if (rule.protocol == AclProtocol::TCP  && ip.protocol == IPPROTO_TCP)  protoMatch = true;
        else if (rule.protocol == AclProtocol::UDP  && ip.protocol == IPPROTO_UDP)  protoMatch = true;
        if (!protoMatch) continue;

        if (!aclAddressMatches(rule.src, ip.srcIp) || !aclAddressMatches(rule.dst, ip.dstIp))
            continue;

        if (rule.protocol == AclProtocol::TCP || rule.protocol == AclProtocol::UDP) {
            if (rule.srcPort >= 0 && rule.srcPort != static_cast<int>(srcPort)) continue;
            if (rule.dstPort >= 0 && rule.dstPort != static_cast<int>(dstPort)) continue;
        }

        if (rule.action == AclAction::DENY) {
            std::cout << "[" << name << "] ACL DENY " << aclProtocolName(rule.protocol)
                      << " " << ip.srcIp;
            if (srcPort) std::cout << ":" << srcPort;
            std::cout << " -> " << ip.dstIp;
            if (dstPort) std::cout << ":" << dstPort;
            std::cout << " — paket di-drop.\n";
            return false;
        }
        std::cout << "[" << name << "] ACL PERMIT " << aclProtocolName(rule.protocol)
                  << " " << ip.srcIp << " -> " << ip.dstIp << "\n";
        return true;
    }
    return true;
}

void Router::addL3Interface(int port, const std::string& ipAddress, int vlanId) {
    if (port <= 0 || ipAddress.empty()) return;

    auto iface = getOrCreateInterface(port);
    if (iface->ipAddress.empty() || vlanId < 0)
        iface->ipAddress = ipAddress;

    auto it = std::find_if(l3Interfaces.begin(), l3Interfaces.end(),
        [&](const L3Interface& l3) { return l3.port == port && l3.vlanId == vlanId; });
    if (it != l3Interfaces.end()) {
        it->ipAddress = ipAddress;
    } else {
        l3Interfaces.push_back({port, vlanId, ipAddress});
    }

    if (vlanId >= 0)
        vlanForPort[port] = vlanId;
}

void Router::clearL3Interfaces() {
    l3Interfaces.clear();
    vlanForPort.clear();
}

std::vector<Router::L3Interface> Router::configuredL3Interfaces() const {
    if (!l3Interfaces.empty()) return l3Interfaces;

    std::vector<L3Interface> fallback;
    for (auto& [port, iface] : interfaces) {
        if (!iface->ipAddress.empty())
            fallback.push_back({port, -1, iface->ipAddress});
    }
    return fallback;
}

bool Router::ownsMac(const std::string& mac) const {
    if (mac == BROADCAST_MAC) return true;
    for (auto& [p, iface] : interfaces)
        if (iface->macAddress == mac) return true;
    return false;
}

bool Router::ownsIp(const std::string& ip) const {
    return findL3ByIp(ip) != nullptr;
}

const Router::L3Interface* Router::findL3ByPortVlan(int port, int vlanId) const {
    for (const auto& l3 : l3Interfaces)
        if (l3.port == port && l3.vlanId == vlanId)
            return &l3;
    static thread_local L3Interface tmp;
    for (const auto& l3 : configuredL3Interfaces())
        if (l3.port == port && l3.vlanId == vlanId) {
            tmp = l3;
            return &tmp;
        }
    return nullptr;
}

const Router::L3Interface* Router::findL3ByIp(const std::string& ip) const {
    for (const auto& l3 : configuredL3Interfaces()) {
        if (!l3.ipAddress.empty() && ipFromCidr(l3.ipAddress) == ip) {
            for (const auto& stored : l3Interfaces)
                if (stored.port == l3.port && stored.vlanId == l3.vlanId)
                    return &stored;
            for (auto& [port, iface] : interfaces)
                if (iface->ipAddress == l3.ipAddress) {
                    static thread_local L3Interface tmp;
                    tmp = l3;
                    return &tmp;
                }
        }
    }
    return nullptr;
}

const Router::L3Interface* Router::findIngressL3(int port, int vlan, const std::string& targetIp) const {
    auto all = configuredL3Interfaces();
    auto ipMatches = [&](const L3Interface& l3) {
        return targetIp.empty() || ipFromCidr(l3.ipAddress) == targetIp;
    };
    for (const auto& l3 : all)
        if (l3.port == port && l3.vlanId == vlan && ipMatches(l3))
            return findL3ByPortVlan(l3.port, l3.vlanId);
    for (const auto& l3 : all)
        if (l3.port == port && l3.vlanId < 0 && ipMatches(l3))
            return findL3ByPortVlan(l3.port, l3.vlanId);
    if (targetIp.empty()) {
        for (const auto& l3 : all)
            if (l3.port == port && l3.vlanId == vlan)
                return findL3ByPortVlan(l3.port, l3.vlanId);
        for (const auto& l3 : all)
            if (l3.port == port && l3.vlanId < 0)
                return findL3ByPortVlan(l3.port, l3.vlanId);
    }
    return nullptr;
}

const Router::L3Interface* Router::findOutputL3(const RoutingEntry& route, const std::string& targetIp) const {
    auto all = configuredL3Interfaces();
    auto sameSubnet = [&](const L3Interface& l3) {
        if (l3.ipAddress.empty()) return false;
        try { return inSameSubnet(ipFromCidr(l3.ipAddress), targetIp, prefixFromCidr(l3.ipAddress)); }
        catch (...) { return false; }
    };
    if (route.vlanId >= 0) {
        for (const auto& l3 : all)
            if (l3.port == route.interface && l3.vlanId == route.vlanId && sameSubnet(l3))
                return findL3ByPortVlan(l3.port, l3.vlanId);
        for (const auto& l3 : all)
            if (l3.port == route.interface && l3.vlanId == route.vlanId)
                return findL3ByPortVlan(l3.port, l3.vlanId);
    }
    for (const auto& l3 : all)
        if (l3.port == route.interface && sameSubnet(l3))
            return findL3ByPortVlan(l3.port, l3.vlanId);
    for (const auto& l3 : all)
        if (l3.port == route.interface && l3.vlanId < 0)
            return findL3ByPortVlan(l3.port, l3.vlanId);
    for (const auto& l3 : all)
        if (l3.port == route.interface)
            return findL3ByPortVlan(l3.port, l3.vlanId);
    return nullptr;
}

int Router::outputVlanFor(const RoutingEntry& route, const L3Interface* outL3) const {
    if (route.vlanId >= 0) return route.vlanId;
    if (outL3 && outL3->vlanId >= 0) return outL3->vlanId;
    if (outL3) {
        auto it = vlanForPort.find(outL3->port);
        if (it != vlanForPort.end()) return it->second;
    }
    return -1;
}

std::string Router::sourceIpFor(Interface& iface, int vlan, const std::string& preferredIp) const {
    if (!preferredIp.empty()) {
        if (auto l3 = findIngressL3(iface.portNumber, vlan, preferredIp))
            return ipFromCidr(l3->ipAddress);
        if (ownsIp(preferredIp)) return preferredIp;
    }
    if (auto l3 = findIngressL3(iface.portNumber, vlan))
        return ipFromCidr(l3->ipAddress);
    if (!iface.ipAddress.empty())
        return ipFromCidr(iface.ipAddress);
    return preferredIp;
}

std::pair<bool, RoutingEntry> Router::findRoute(const std::string& dstIp) const {
    auto dstB = ipToBytes(dstIp);
    uint32_t dst = (uint32_t(dstB[0])<<24)|(uint32_t(dstB[1])<<16)|(uint32_t(dstB[2])<<8)|dstB[3];

    RoutingEntry best;
    int bestLen = -1;
    bool found  = false;

    for (const auto& l3 : configuredL3Interfaces()) {
        if (l3.ipAddress.empty()) continue;
        int      prefix = prefixFromCidr(l3.ipAddress);
        auto     ifB    = ipToBytes(ipFromCidr(l3.ipAddress));
        uint32_t ifAddr = (uint32_t(ifB[0])<<24)|(uint32_t(ifB[1])<<16)|(uint32_t(ifB[2])<<8)|ifB[3];
        uint32_t mask   = prefix == 0 ? 0 : (~uint32_t(0)) << (32 - prefix);
        uint32_t net    = ifAddr & mask;

        if ((dst & mask) == net && prefix > bestLen) {
            uint8_t nb[4] = {uint8_t(net>>24),uint8_t(net>>16),uint8_t(net>>8),uint8_t(net)};
            best.destination = bytesToIp(nb) + "/" + std::to_string(prefix);
            best.nextHop  = "";
            best.interface = l3.port;
            best.vlanId = l3.vlanId;
            bestLen = prefix;
            found   = true;
        }
    }

    for (auto& entry : routingTable) {
        int      prefix = prefixFromCidr(entry.destination);
        auto     netB   = ipToBytes(ipFromCidr(entry.destination));
        uint32_t net    = (uint32_t(netB[0])<<24)|(uint32_t(netB[1])<<16)|(uint32_t(netB[2])<<8)|netB[3];
        uint32_t mask   = prefix == 0 ? 0 : (~uint32_t(0)) << (32 - prefix);

        if ((dst & mask) == net && prefix > bestLen) {
            best    = entry;
            bestLen = prefix;
            found   = true;
        }
    }
    return {found, best};
}

void Router::sendArpRequest(const std::string& targetIp, Interface& out, int vlan,
                            const std::string& sourceIp) {
    std::string myIp = sourceIp;
    if (myIp.empty()) {
        RoutingEntry fakeRoute;
        fakeRoute.interface = out.portNumber;
        fakeRoute.vlanId = vlan;
        const L3Interface* l3 = findOutputL3(fakeRoute, targetIp);
        if (l3) myIp = ipFromCidr(l3->ipAddress);
    }
    if (myIp.empty() && !out.ipAddress.empty()) myIp = ipFromCidr(out.ipAddress);
    if (myIp.empty()) return;

    std::cout << "[" << name << "] ARP Request: siapa " << targetIp
              << "? (dari " << myIp << " / " << out.macAddress;
    if (vlan >= 0) std::cout << " / VLAN " << vlan;
    std::cout << ")\n";
    ARPMessage arp(ARP_REQUEST, out.macAddress, myIp, "00:00:00:00:00:00", targetIp);
    EthernetFrame frame(BROADCAST_MAC, out.macAddress, ETHERTYPE_ARP, arp.toBytes(), vlan);
    out.send(frame.toBytes());
}

void Router::sendArpReply(const std::string& dstMac, const std::string& dstIp,
                          Interface& out, int vlan, const std::string& sourceIp) {
    std::string myIp = sourceIp;
    if (myIp.empty()) myIp = sourceIpFor(out, vlan);
    if (myIp.empty()) return;

    std::cout << "[" << name << "] ARP Reply: " << myIp
              << " ada di " << out.macAddress << " -> " << dstIp;
    if (vlan >= 0) std::cout << " (VLAN " << vlan << ")";
    std::cout << "\n";
    ARPMessage arp(ARP_REPLY, out.macAddress, myIp, dstMac, dstIp);
    EthernetFrame frame(dstMac, out.macAddress, ETHERTYPE_ARP, arp.toBytes(), vlan);
    out.send(frame.toBytes());
}

void Router::processArp(Interface& inIface, const EthernetFrame&,
                        const ARPMessage& arp, int inVlan) {
    arpCache.learn(arp.senderIp, arp.senderMac);
    flushPendingFor(arp.senderIp);

    if (arp.isRequest()) {
        const L3Interface* l3 = findIngressL3(inIface.portNumber, inVlan, arp.targetIp);
        if (l3)
            sendArpReply(arp.senderMac, arp.senderIp, inIface, inVlan, ipFromCidr(l3->ipAddress));
    }
}


std::vector<IPv4Packet> Router::fragmentForOutgoingLink(const IPv4Packet& ip, const Interface& outIface) const {
    if (!outIface.link || outIface.link->mtu <= 0 || ip.toBytes().size() <= static_cast<size_t>(outIface.link->mtu)) {
        return {ip};
    }

    try {
        auto fragments = ip.fragment(static_cast<size_t>(outIface.link->mtu));
        if (fragments.size() > 1) {
            std::cout << "[" << name << "] Fragmentasi IPv4 id=" << ip.id
                      << ": " << ip.toBytes().size() << " bytes > MTU " << outIface.link->mtu
                      << " -> " << fragments.size() << " fragment(s)\n";
            for (const auto& frag : fragments) {
                std::cout << "[" << name << "]   Frag offset=" << (frag.fragmentOffset * 8)
                          << " len=" << frag.payload.size()
                          << " MF=" << (frag.moreFragments ? "1" : "0") << "\n";
            }
        }
        return fragments;
    } catch (std::exception& e) {
        std::cout << "[" << name << "] Fragmentasi IPv4 gagal: " << e.what()
                  << " — paket di-drop.\n";
        return {};
    }
}

void Router::sendResolvedIPv4(const IPv4Packet& ip, Interface& outIface,
                              const std::string& dstMac, int outVlan) {
    auto fragments = fragmentForOutgoingLink(ip, outIface);
    for (const auto& frag : fragments) {
        EthernetFrame frame(dstMac, outIface.macAddress, ETHERTYPE_IPV4, frag.toBytes(), outVlan);
        outIface.send(frame.toBytes());
    }
}

void Router::queueForwardIPv4(const IPv4Packet& ip, Interface& outIface,
                              const std::string& nextHopIp, int outVlan) {
    bool alreadyPending = pendingIPv4_.count(nextHopIp) && !pendingIPv4_[nextHopIp].empty();
    pendingIPv4_[nextHopIp].push_back({ip, outIface.portNumber, outVlan, nextHopIp});

    std::cout << "[" << name << "] MAC " << nextHopIp
              << " belum diketahui — paket router diantrekan";
    if (outVlan >= 0) std::cout << " (VLAN " << outVlan << ")";
    std::cout << ".\n";

    if (!alreadyPending) {
        RoutingEntry fakeRoute;
        fakeRoute.interface = outIface.portNumber;
        fakeRoute.vlanId = outVlan;
        const L3Interface* outL3 = findOutputL3(fakeRoute, nextHopIp);
        std::string sourceIp = outL3 ? ipFromCidr(outL3->ipAddress) : "";
        sendArpRequest(nextHopIp, outIface, outVlan, sourceIp);

        if (arpCache.lookup(nextHopIp).empty()) {
            dropPendingWithUnreachable(nextHopIp);
        }
    }
}

void Router::dropPendingWithUnreachable(const std::string& nextHopIp) {
    auto it = pendingIPv4_.find(nextHopIp);
    if (it == pendingIPv4_.end() || it->second.empty()) return;

    auto pending = std::move(it->second);
    pendingIPv4_.erase(it);

    if (ingressPort_ < 0) {
        std::cout << "[" << name << "] ARP timeout untuk " << nextHopIp
                  << " — " << pending.size() << " paket di-drop (ingress tidak diketahui).\n";
        return;
    }

    auto inIt = interfaces.find(ingressPort_);
    if (inIt == interfaces.end()) return;
    Interface& inIface = *inIt->second;

    std::cout << "[" << name << "] ARP timeout untuk " << nextHopIp
              << " — kirim ICMP Host Unreachable ke ";

    for (const auto& item : pending) {
        std::cout << item.packet.srcIp << "\n";
        sendIcmpUnreachable(item.packet, inIface, ingressVlan_, ICMP_CODE_HOST_UNREACH);
    }
}

void Router::flushPendingFor(const std::string& nextHopIp) {
    auto it = pendingIPv4_.find(nextHopIp);
    if (it == pendingIPv4_.end() || it->second.empty()) return;

    std::string mac = arpCache.lookup(nextHopIp);
    if (mac.empty()) return;

    auto pending = std::move(it->second);
    pendingIPv4_.erase(it);

    std::cout << "[" << name << "] ARP resolved: melepas " << pending.size()
              << " paket tertunda ke " << nextHopIp << "\n";

    for (const auto& item : pending) {
        auto outIt = interfaces.find(item.outPort);
        if (outIt == interfaces.end() || !outIt->second->isConnected()) {
            std::cout << "[" << name << "] Port" << item.outPort
                      << " tidak aktif — paket tertunda di-drop.\n";
            continue;
        }
        sendResolvedIPv4(item.packet, *outIt->second, mac, item.outVlan);
    }
}

void Router::sendIPv4(IPv4Packet ip, Interface& outIface, int outVlan) {
    std::string nextHopIp = ip.dstIp;
    auto mac = arpCache.lookup(nextHopIp);
    if (mac.empty()) {
        queueForwardIPv4(ip, outIface, nextHopIp, outVlan);
        return;
    }
    sendResolvedIPv4(ip, outIface, mac, outVlan);
}

void Router::forwardIPv4(IPv4Packet ip, Interface& outIface,
                         const std::string& nextHopIp, int outVlan) {
    std::string resolvedHop = nextHopIp.empty() ? ip.dstIp : nextHopIp;
    auto mac = arpCache.lookup(resolvedHop);
    if (mac.empty()) {
        queueForwardIPv4(ip, outIface, resolvedHop, outVlan);
        return;
    }
    sendResolvedIPv4(ip, outIface, mac, outVlan);
}

void Router::sendIcmpTimeExceeded(const IPv4Packet& orig,
                                  Interface& inIface, int vlan) {
    std::string myIp = sourceIpFor(inIface, vlan);
    if (myIp.empty()) return;
    std::cout << "[" << name << "] ICMP Time Exceeded -> " << orig.srcIp << "\n";
    auto icmp = ICMPMessage::makeTimeExceeded(orig.toBytes());
    IPv4Packet reply(myIp, orig.srcIp, IPPROTO_ICMP, icmp.toBytes());
    auto [found, route] = findRoute(orig.srcIp);
    if (!found) return;
    auto outIt = interfaces.find(route.interface);
    if (outIt == interfaces.end()) return;
    const L3Interface* outL3 = findOutputL3(route, route.nextHop.empty() ? orig.srcIp : route.nextHop);
    int outVlan = outputVlanFor(route, outL3);
    forwardIPv4(reply, *outIt->second, route.nextHop, outVlan);
}

void Router::sendIcmpUnreachable(const IPv4Packet& orig, Interface& inIface,
                                  int vlan, uint8_t code) {
    std::string myIp = sourceIpFor(inIface, vlan);
    if (myIp.empty()) return;
    std::cout << "[" << name << "] ICMP Destination Unreachable (code=" << (int)code
              << ") -> " << orig.srcIp << "\n";
    auto icmp = ICMPMessage::makeUnreachable(code, orig.toBytes());
    IPv4Packet reply(myIp, orig.srcIp, IPPROTO_ICMP, icmp.toBytes());
    auto [found, route] = findRoute(orig.srcIp);
    if (!found) return;
    auto outIt = interfaces.find(route.interface);
    if (outIt == interfaces.end()) return;
    const L3Interface* outL3 = findOutputL3(route, route.nextHop.empty() ? orig.srcIp : route.nextHop);
    int outVlan = outputVlanFor(route, outL3);
    forwardIPv4(reply, *outIt->second, route.nextHop, outVlan);
}

void Router::sendIcmpEchoReply(const IPv4Packet& orig, const ICMPMessage& req,
                                Interface& inIface, int vlan) {
    std::string myIp = sourceIpFor(inIface, vlan, orig.dstIp);
    if (myIp.empty()) myIp = orig.dstIp;
    auto icmp  = ICMPMessage::makeEchoReply(req.identifier, req.sequence, req.payload);
    IPv4Packet reply(myIp, orig.srcIp, IPPROTO_ICMP, icmp.toBytes());
    std::cout << "[" << name << "] ICMP Echo Reply -> " << orig.srcIp << "\n";
    auto [found, route] = findRoute(orig.srcIp);
    if (!found) return;
    auto outIt = interfaces.find(route.interface);
    if (outIt == interfaces.end()) return;
    const L3Interface* outL3 = findOutputL3(route, route.nextHop.empty() ? orig.srcIp : route.nextHop);
    int outVlan = outputVlanFor(route, outL3);
    forwardIPv4(reply, *outIt->second, route.nextHop, outVlan);
}

void Router::routeIPv4(Interface& inIface, const EthernetFrame&,
                       const IPv4Packet& ip, int inVlan) {
    if (!findIngressL3(inIface.portNumber, inVlan)) {
        std::cout << "[" << name << "] Port" << inIface.portNumber;
        if (inVlan >= 0) std::cout << " VLAN " << inVlan;
        std::cout << " bukan L3 interface router — paket di-drop.\n";
        return;
    }

    IPv4Packet work = ip;
    if (!applyDestinationNat(work, inIface.portNumber)) {
        return;
    }

    if (ownsIp(work.dstIp)) {
        if (work.protocol == IPPROTO_ICMP) {
            try {
                auto icmp = ICMPMessage::decode(work.payload);
                if (icmp.isEchoRequest())
                    sendIcmpEchoReply(work, icmp, inIface, inVlan);
            } catch (...) {}
        } else if (work.protocol == IPPROTO_UDP) {
            try {
                auto udp = UDPSegment::decode(work.payload, work.srcIp, work.dstIp);
                processLocalUDP(work.srcIp, udp);
            } catch (std::exception& e) {
                std::cout << "[" << name << "] UDP error: " << e.what() << "\n";
            }
        }
        return;
    }

    uint16_t aclSrcPort = 0;
    uint16_t aclDstPort = 0;
    bool nonInitialFragment = work.fragmentOffset > 0;
    if (work.protocol == IPPROTO_TCP && !nonInitialFragment) {
        try {
            auto tcp = TCPSegment::decode(work.payload);
            aclSrcPort = tcp.srcPort;
            aclDstPort = tcp.dstPort;
        } catch (...) {
            std::cout << "[" << name << "] ACL/TCP parse error -- paket di-drop.\n";
            return;
        }
    } else if (work.protocol == IPPROTO_UDP && !nonInitialFragment) {
        try {
            auto udp = UDPSegment::decode(work.payload);
            aclSrcPort = udp.srcPort;
            aclDstPort = udp.dstPort;
        } catch (...) {
            std::cout << "[" << name << "] ACL/UDP parse error -- paket di-drop.\n";
            return;
        }
    }

    if (!aclAllows(work, aclSrcPort, aclDstPort)) {
        return;
    }

    if (work.ttl <= 1) {
        sendIcmpTimeExceeded(work, inIface, inVlan);
        return;
    }

    IPv4Packet fwd = work;
    fwd.ttl--;

    auto [found, route] = findRoute(fwd.dstIp);
    if (!found) {
        sendIcmpUnreachable(work, inIface, inVlan, ICMP_CODE_NET_UNREACH);
        return;
    }

    auto outIt = interfaces.find(route.interface);
    if (outIt == interfaces.end()) return;
    Interface& outIface = *outIt->second;

    if (!applySourceNat(fwd, inIface.portNumber, outIface.portNumber)) {
        return;
    }

    std::string resolvedHop = route.nextHop.empty() ? fwd.dstIp : route.nextHop;
    const L3Interface* outL3 = findOutputL3(route, resolvedHop);
    int outVlan = outputVlanFor(route, outL3);

    std::cout << "[" << name << "] Route " << fwd.srcIp << " -> " << fwd.dstIp
              << " via Port" << route.interface;
    if (outVlan >= 0) std::cout << " VLAN " << outVlan;
    std::cout << " TTL=" << (int)fwd.ttl << "\n";

    ingressPort_ = inIface.portNumber;
    ingressVlan_ = inVlan;
    forwardIPv4(fwd, outIface, resolvedHop, outVlan);
    ingressPort_ = -1;
    ingressVlan_ = -1;
}

void Router::handleReceive(Interface& inIface, const std::vector<uint8_t>& raw) {
    EthernetFrame frame;
    try { frame = EthernetFrame::decode(raw); }
    catch (...) { return; }

    if (!ownsMac(frame.dstMac)) return;

    int inVlan = frame.vlanId;
    if (inVlan >= 0)
        vlanForPort[inIface.portNumber] = inVlan;

    if (frame.etherType == ETHERTYPE_ARP) {
        try {
            auto arp = ARPMessage::decode(frame.payload);
            processArp(inIface, frame, arp, inVlan);
        } catch (...) {}

    } else if (frame.etherType == ETHERTYPE_IPV4) {
        try {
            auto ip = IPv4Packet::decode(frame.payload);
            routeIPv4(inIface, frame, ip, inVlan);
        } catch (std::exception& e) {
            std::cout << "[" << name << "] IPv4 error: " << e.what() << "\n";
        }
    }
}

void Router::showRoutingTable() const {
    std::cout << "\n=== Routing Table: " << name << " ===\n";
    std::cout << "  " << std::left << std::setw(22) << "Destination"
              << std::setw(18) << "Next Hop"
              << std::setw(10) << "Interface"
              << std::setw(8)  << "VLAN"
              << std::setw(10) << "Proto"
              << "Metric\n";
    std::cout << "  " << std::string(82, '-') << "\n";

    for (const auto& l3 : configuredL3Interfaces()) {
        if (l3.ipAddress.empty()) continue;
        int      prefix = prefixFromCidr(l3.ipAddress);
        auto     ifB    = ipToBytes(ipFromCidr(l3.ipAddress));
        uint32_t ifAddr = (uint32_t(ifB[0])<<24)|(uint32_t(ifB[1])<<16)|(uint32_t(ifB[2])<<8)|ifB[3];
        uint32_t mask   = prefix == 0 ? 0 : (~uint32_t(0)) << (32 - prefix);
        uint32_t net    = ifAddr & mask;
        uint8_t  nb[4]  = {uint8_t(net>>24),uint8_t(net>>16),uint8_t(net>>8),uint8_t(net)};
        std::string dest = bytesToIp(nb) + "/" + std::to_string(prefix);
        std::cout << "  " << std::setw(22) << dest
                  << std::setw(18) << "directly connected"
                  << std::setw(10) << ("Port" + std::to_string(l3.port))
                  << std::setw(8)  << (l3.vlanId >= 0 ? std::to_string(l3.vlanId) : "-")
                  << std::setw(10) << "connected"
                  << "0\n";
    }

    for (auto& e : routingTable)
        std::cout << "  " << std::setw(22) << e.destination
                  << std::setw(18) << e.nextHop
                  << std::setw(10) << ("Port" + std::to_string(e.interface))
                  << std::setw(8)  << (e.vlanId >= 0 ? std::to_string(e.vlanId) : "-")
                  << std::setw(10) << (e.ripDynamic ? "rip" : "static")
                  << e.metric << "\n";
    std::cout << "==============================\n\n";
}

void Router::showArpCache() const {
    std::cout << "\n=== ARP Cache: " << name << " ===\n";
    arpCache.print();
    if (!pendingIPv4_.empty()) {
        std::cout << "  Pending router packets:\n";
        for (const auto& [ip, pkts] : pendingIPv4_)
            std::cout << "    " << ip << ": " << pkts.size() << " packet(s)\n";
    }
    std::cout << "==============================\n\n";
}

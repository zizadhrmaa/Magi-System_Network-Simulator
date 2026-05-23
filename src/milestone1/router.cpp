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

    if (ownsIp(ip.dstIp)) {
        if (ip.protocol == IPPROTO_ICMP) {
            try {
                auto icmp = ICMPMessage::decode(ip.payload);
                if (icmp.isEchoRequest())
                    sendIcmpEchoReply(ip, icmp, inIface, inVlan);
            } catch (...) {}
        }
        return;
    }

    uint16_t aclSrcPort = 0;
    uint16_t aclDstPort = 0;
    bool nonInitialFragment = ip.fragmentOffset > 0;
    if (ip.protocol == IPPROTO_TCP && !nonInitialFragment) {
        try {
            auto tcp = TCPSegment::decode(ip.payload);
            aclSrcPort = tcp.srcPort;
            aclDstPort = tcp.dstPort;
        } catch (...) {
            std::cout << "[" << name << "] ACL/TCP parse error -- paket di-drop.\n";
            return;
        }
    } else if (ip.protocol == IPPROTO_UDP && !nonInitialFragment) {
        try {
            auto udp = UDPSegment::decode(ip.payload);
            aclSrcPort = udp.srcPort;
            aclDstPort = udp.dstPort;
        } catch (...) {
            std::cout << "[" << name << "] ACL/UDP parse error -- paket di-drop.\n";
            return;
        }
    }

    if (!aclAllows(ip, aclSrcPort, aclDstPort)) {
        return;
    }

    if (ip.ttl <= 1) {
        sendIcmpTimeExceeded(ip, inIface, inVlan);
        return;
    }

    IPv4Packet fwd = ip;
    fwd.ttl--;

    auto [found, route] = findRoute(fwd.dstIp);
    if (!found) {
        sendIcmpUnreachable(ip, inIface, inVlan, ICMP_CODE_NET_UNREACH);
        return;
    }

    auto outIt = interfaces.find(route.interface);
    if (outIt == interfaces.end()) return;
    Interface& outIface = *outIt->second;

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
              << "VLAN\n";
    std::cout << "  " << std::string(60, '-') << "\n";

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
                  << (l3.vlanId >= 0 ? std::to_string(l3.vlanId) : "-") << "\n";
    }

    for (auto& e : routingTable)
        std::cout << "  " << std::setw(22) << e.destination
                  << std::setw(18) << e.nextHop
                  << std::setw(10) << ("Port" + std::to_string(e.interface))
                  << (e.vlanId >= 0 ? std::to_string(e.vlanId) : "-") << "\n";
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

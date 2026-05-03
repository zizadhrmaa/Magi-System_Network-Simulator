#include "milestone1/router.hpp"
#include "milestone0/interface.hpp"
#include <iostream>
#include <iomanip>

Router::Router(const std::string& name) : Node(name, NodeType::ROUTER) {}

bool Router::ownsMac(const std::string& mac) const {
    if (mac == BROADCAST_MAC) return true;
    for (auto& [p, iface] : interfaces)
        if (iface->macAddress == mac) return true;
    return false;
}

bool Router::ownsIp(const std::string& ip) const {
    for (auto& [p, iface] : interfaces)
        if (!iface->ipAddress.empty() && ipFromCidr(iface->ipAddress) == ip)
            return true;
    return false;
}

std::pair<bool, RoutingEntry> Router::findRoute(const std::string& dstIp) const {
    auto dstB = ipToBytes(dstIp);
    uint32_t dst = (dstB[0]<<24)|(dstB[1]<<16)|(dstB[2]<<8)|dstB[3];

    RoutingEntry best;
    int bestLen = -1;
    bool found  = false;

    for (auto& [port, iface] : interfaces) {
        if (iface->ipAddress.empty()) continue;
        int      prefix = prefixFromCidr(iface->ipAddress);
        auto     ifB    = ipToBytes(ipFromCidr(iface->ipAddress));
        uint32_t ifAddr = (ifB[0]<<24)|(ifB[1]<<16)|(ifB[2]<<8)|ifB[3];
        uint32_t mask   = prefix == 0 ? 0 : (~uint32_t(0)) << (32 - prefix);
        uint32_t net    = ifAddr & mask;

        if ((dst & mask) == net && prefix > bestLen) {
            uint8_t nb[4] = {uint8_t(net>>24),uint8_t(net>>16),uint8_t(net>>8),uint8_t(net)};
            best.destination = bytesToIp(nb) + "/" + std::to_string(prefix);
            best.nextHop  = "";
            best.interface = port;
            bestLen = prefix;
            found   = true;
        }
    }

    for (auto& entry : routingTable) {
        int      prefix = prefixFromCidr(entry.destination);
        auto     netB   = ipToBytes(ipFromCidr(entry.destination));
        uint32_t net    = (netB[0]<<24)|(netB[1]<<16)|(netB[2]<<8)|netB[3];
        uint32_t mask   = prefix == 0 ? 0 : (~uint32_t(0)) << (32 - prefix);

        if ((dst & mask) == net && prefix > bestLen) {
            best    = entry;
            bestLen = prefix;
            found   = true;
        }
    }
    return {found, best};
}

void Router::sendArpRequest(const std::string& targetIp, Interface& out, int vlan) {
    if (out.ipAddress.empty()) return;
    std::string myIp = ipFromCidr(out.ipAddress);
    std::cout << "[" << name << "] ARP Request: siapa " << targetIp
              << "? (dari " << myIp << " / " << out.macAddress << ")\n";
    ARPMessage arp(ARP_REQUEST, out.macAddress, myIp, "00:00:00:00:00:00", targetIp);
    EthernetFrame frame(BROADCAST_MAC, out.macAddress, ETHERTYPE_ARP, arp.toBytes(), vlan);
    out.send(frame.toBytes());
}

void Router::sendArpReply(const std::string& dstMac, const std::string& dstIp,
                          Interface& out, int vlan) {
    if (out.ipAddress.empty()) return;
    std::string myIp = ipFromCidr(out.ipAddress);
    std::cout << "[" << name << "] ARP Reply: " << myIp
              << " ada di " << out.macAddress << " -> " << dstIp << "\n";
    ARPMessage arp(ARP_REPLY, out.macAddress, myIp, dstMac, dstIp);
    EthernetFrame frame(dstMac, out.macAddress, ETHERTYPE_ARP, arp.toBytes(), vlan);
    out.send(frame.toBytes());
}

void Router::processArp(Interface& inIface, const EthernetFrame& ,
                        const ARPMessage& arp, int inVlan) {
    arpCache.learn(arp.senderIp, arp.senderMac);
    if (arp.isRequest() && ownsIp(arp.targetIp))
        sendArpReply(arp.senderMac, arp.senderIp, inIface, inVlan);
}

void Router::sendIPv4(IPv4Packet ip, Interface& outIface, int outVlan) {
    std::string nextHopIp = ip.dstIp;
    auto mac = arpCache.lookup(nextHopIp);
    if (mac.empty()) {
        sendArpRequest(nextHopIp, outIface, outVlan);
        mac = arpCache.lookup(nextHopIp);
    }
    if (mac.empty()) {
        std::cout << "[" << name << "] Tidak bisa resolve MAC " << nextHopIp << " — drop.\n";
        return;
    }
    EthernetFrame frame(mac, outIface.macAddress, ETHERTYPE_IPV4, ip.toBytes(), outVlan);
    outIface.send(frame.toBytes());
}

void Router::forwardIPv4(IPv4Packet ip, Interface& outIface,
                         const std::string& nextHopIp, int outVlan) {
    std::string resolvedHop = nextHopIp.empty() ? ip.dstIp : nextHopIp;
    auto mac = arpCache.lookup(resolvedHop);
    if (mac.empty()) {
        sendArpRequest(resolvedHop, outIface, outVlan);
        mac = arpCache.lookup(resolvedHop);
    }
    if (mac.empty()) {
        std::cout << "[" << name << "] Tidak bisa resolve MAC " << resolvedHop << " — drop.\n";
        return;
    }
    EthernetFrame frame(mac, outIface.macAddress, ETHERTYPE_IPV4, ip.toBytes(), outVlan);
    outIface.send(frame.toBytes());
}

void Router::sendIcmpTimeExceeded(const IPv4Packet& orig,
                                  Interface& inIface, int ) {
    std::string myIp = ipFromCidr(inIface.ipAddress);
    std::cout << "[" << name << "] ICMP Time Exceeded -> " << orig.srcIp << "\n";
    auto icmp = ICMPMessage::makeTimeExceeded(orig.toBytes());
    IPv4Packet reply(myIp, orig.srcIp, IPPROTO_ICMP, icmp.toBytes());
    auto [found, route] = findRoute(orig.srcIp);
    if (!found) return;
    auto outIt = interfaces.find(route.interface);
    if (outIt == interfaces.end()) return;
    auto ovit_ = vlanForPort.find(route.interface);
    int outVlan = (ovit_ != vlanForPort.end()) ? ovit_->second : -1;
    forwardIPv4(reply, *outIt->second, route.nextHop, outVlan);
}

void Router::sendIcmpUnreachable(const IPv4Packet& orig, Interface& inIface,
                                  int , uint8_t code) {
    std::string myIp = ipFromCidr(inIface.ipAddress);
    std::cout << "[" << name << "] ICMP Destination Unreachable (code=" << (int)code
              << ") -> " << orig.srcIp << "\n";
    auto icmp = ICMPMessage::makeUnreachable(code, orig.toBytes());
    IPv4Packet reply(myIp, orig.srcIp, IPPROTO_ICMP, icmp.toBytes());
    auto [found, route] = findRoute(orig.srcIp);
    if (!found) return;
    auto outIt = interfaces.find(route.interface);
    if (outIt == interfaces.end()) return;
    auto ovit_ = vlanForPort.find(route.interface);
    int outVlan = (ovit_ != vlanForPort.end()) ? ovit_->second : -1;
    forwardIPv4(reply, *outIt->second, route.nextHop, outVlan);
}

void Router::sendIcmpEchoReply(const IPv4Packet& orig, const ICMPMessage& req,
                                Interface& inIface, int ) {
    std::string myIp = ipFromCidr(inIface.ipAddress);
    auto icmp  = ICMPMessage::makeEchoReply(req.identifier, req.sequence, req.payload);
    IPv4Packet reply(myIp, orig.srcIp, IPPROTO_ICMP, icmp.toBytes());
    std::cout << "[" << name << "] ICMP Echo Reply -> " << orig.srcIp << "\n";
    auto [found, route] = findRoute(orig.srcIp);
    if (!found) return;
    auto outIt = interfaces.find(route.interface);
    if (outIt == interfaces.end()) return;
    auto ovit_ = vlanForPort.find(route.interface);
    int outVlan = (ovit_ != vlanForPort.end()) ? ovit_->second : -1;
    forwardIPv4(reply, *outIt->second, route.nextHop, outVlan);
}

void Router::routeIPv4(Interface& inIface, const EthernetFrame& ,
                       const IPv4Packet& ip, int inVlan) {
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

    auto ovit = vlanForPort.find(outIface.portNumber);
    int outVlan = (ovit != vlanForPort.end()) ? ovit->second : -1;

    std::string resolvedHop = route.nextHop.empty() ? fwd.dstIp : route.nextHop;
    if (arpCache.lookup(resolvedHop).empty()) {
        sendArpRequest(resolvedHop, outIface, outVlan);
    }
    if (arpCache.lookup(resolvedHop).empty()) {
        std::cout << "[" << name << "] ARP gagal untuk " << resolvedHop
                  << " — kirim ICMP Host Unreachable ke " << ip.srcIp << "\n";
        sendIcmpUnreachable(ip, inIface, inVlan, ICMP_CODE_HOST_UNREACH);
        return;
    }

    std::cout << "[" << name << "] Route " << fwd.srcIp << " -> " << fwd.dstIp
              << " via Port" << route.interface
              << " TTL=" << (int)fwd.ttl << "\n";

    forwardIPv4(fwd, outIface, route.nextHop, outVlan);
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
            arpCache.learn(arp.senderIp, arp.senderMac);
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
              << std::setw(18) << "Next Hop" << "Interface\n";
    std::cout << "  " << std::string(50, '-') << "\n";

    for (auto& [port, iface] : interfaces) {
        if (iface->ipAddress.empty()) continue;
        int      prefix = prefixFromCidr(iface->ipAddress);
        auto     ifB    = ipToBytes(ipFromCidr(iface->ipAddress));
        uint32_t ifAddr = (ifB[0]<<24)|(ifB[1]<<16)|(ifB[2]<<8)|ifB[3];
        uint32_t mask   = prefix == 0 ? 0 : (~uint32_t(0)) << (32 - prefix);
        uint32_t net    = ifAddr & mask;
        uint8_t  nb[4]  = {uint8_t(net>>24),uint8_t(net>>16),uint8_t(net>>8),uint8_t(net)};
        std::string dest = bytesToIp(nb) + "/" + std::to_string(prefix);
        std::cout << "  " << std::setw(22) << dest
                  << std::setw(18) << "directly connected"
                  << "Port" << port << "\n";
    }

    for (auto& e : routingTable)
        std::cout << "  " << std::setw(22) << e.destination
                  << std::setw(18) << e.nextHop
                  << "Port" << e.interface << "\n";
    std::cout << "==============================\n\n";
}

void Router::showArpCache() const {
    std::cout << "\n=== ARP Cache: " << name << " ===\n";
    arpCache.print();
    std::cout << "==============================\n\n";
}

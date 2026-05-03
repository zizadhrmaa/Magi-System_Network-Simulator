#include "milestone1/router.hpp"
#include "milestone0/interface.hpp"
#include <iostream>
#include <iomanip>

Router::Router(const std::string& name) : Node(name, NodeType::ROUTER) {}

bool Router::ownsMac(const std::string& mac) const {
    if (mac == BROADCAST_MAC) return true;
    for (auto& [port, iface] : interfaces)
        if (iface->macAddress == mac) return true;
    return false;
}

bool Router::ownsIp(const std::string& ip) const {
    for (auto& [port, iface] : interfaces)
        if (!iface->ipAddress.empty() && ipFromCidr(iface->ipAddress) == ip) return true;
    return false;
}

void Router::handleReceive(Interface& iface, const std::vector<uint8_t>& raw) {
    EthernetFrame frame;
    try { frame = EthernetFrame::decode(raw); }
    catch (...) { return; }

    if (!ownsMac(frame.dstMac)) return;

    if (frame.etherType == ETHERTYPE_ARP) {
        try {
            auto arp = ARPMessage::decode(frame.payload);
            arpCache.learn(arp.senderIp, arp.senderMac);
            if (arp.isRequest() && ownsIp(arp.targetIp)) {
                std::cout << "[" << name << "] ARP Request untuk " << arp.targetIp
                          << " (milik saya) — akan dibalas di Milestone 2.\n";
            }
        } catch (...) {}
    } else if (frame.etherType == ETHERTYPE_IPV4) {
        std::cout << "[" << name << "] IP packet diterima di Port " << iface.portNumber
                  << " — routing diimplementasikan di Milestone 2.\n";
    }
}

void Router::showRoutingTable() const {
    std::cout << "\n=== Routing Table: " << name << " ===\n";
    if (routingTable.empty()) { std::cout << "  (kosong)\n"; }
    else {
        std::cout << "  " << std::left << std::setw(20) << "Destination"
                  << std::setw(18) << "Next Hop" << "Interface\n";
        std::cout << "  " << std::string(48, '-') << "\n";
        for (auto& e : routingTable)
            std::cout << "  " << std::setw(20) << e.destination
                      << std::setw(18) << e.nextHop << e.interface << "\n";
    }
    std::cout << "==============================\n\n";
}

void Router::showArpCache() const {
    std::cout << "\n=== ARP Cache: " << name << " ===\n";
    arpCache.print();
    std::cout << "==============================\n\n";
}

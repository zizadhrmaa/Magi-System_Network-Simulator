#include "milestone1/host.hpp"
#include "milestone0/interface.hpp"
#include <iostream>
#include <iomanip>
#include <stdexcept>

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
    for (auto& [port, iface] : interfaces)
        if (iface->isConnected()) return iface.get();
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

    if (arp.isRequest() && arp.targetIp == myIp()) {
        sendArpReply(arp.senderMac, arp.senderIp);
    } else if (arp.isReply() && arp.targetIp == myIp()) {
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

void Host::processFrame(const EthernetFrame& frame) {
    Interface* out = getOutInterface();
    if (out && frame.dstMac != out->macAddress && !frame.isBroadcast()) return;
    if (frame.etherType == ETHERTYPE_ARP) {
        try { processArp(ARPMessage::decode(frame.payload)); }
        catch (std::exception& e) {
            std::cout << "[" << name << "] ARP error: " << e.what() << "\n";
        }
    } else if (frame.etherType == ETHERTYPE_IPV4) {
        std::cout << "[" << name << "] Menerima IP packet ("
                  << frame.payload.size() << " bytes) — diproses di Milestone 2.\n";
    }
}

void Host::handleReceive(Interface& /*iface*/, const std::vector<uint8_t>& raw) {
    try { processFrame(EthernetFrame::decode(raw)); }
    catch (std::exception& e) {
        std::cout << "[" << name << "] Frame rusak: " << e.what() << "\n";
    }
}

void Host::sendL3Packet(const std::string& dstIp, const std::vector<uint8_t>& l3) {
    std::string nextHop = resolveNextHop(dstIp);
    std::string mac = arpCache.lookup(nextHop);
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
    std::cout << "[" << name << "] Mengirim ICMP Echo Request ke " << dstIp << "...\n";
    if (ipAddress.empty()) {
        std::cout << "[" << name << "] Error: IP belum dikonfigurasi.\n";
        return;
    }
    std::vector<uint8_t> icmp = {
        0x08, 0x00, 0x00, 0x00,
        0x00, 0x01, 0x00, 0x01,
        'M','a','g','i'
    };
    sendL3Packet(dstIp, icmp);
    std::cout << "[" << name << "] Ping selesai"
              << " (ICMP reply tersedia di Milestone 2)\n";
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

#include "milestone1/switch.hpp"
#include "milestone0/interface.hpp"
#include <iostream>
#include <iomanip>
#include <sstream>

Switch::Switch(const std::string& name) : Node(name, NodeType::SWITCH) {}

int Switch::effectiveVlanIn(const Interface& iface, int frameVlan) const {
    if (iface.vlanMode == "trunk")
        return frameVlan;
    return iface.vlanId > 0 ? iface.vlanId : 1;
}

bool Switch::portAllowsVlan(const Interface& iface, int vlanId) const {
    if (iface.vlanMode == "trunk") return true;
    int configured = iface.vlanId > 0 ? iface.vlanId : 1;
    return configured == vlanId;
}

void Switch::learnMac(int port, int vlanId, const std::string& mac) {
    if (mac == BROADCAST_MAC) return;
    std::string key = std::to_string(vlanId) + ":" + mac;
    if (!macTable.count(key) || macTable[key] != port) {
        macTable[key] = port;
        std::cout << "[" << name << "] Belajar MAC " << mac
                  << " di Port " << port << " VLAN " << vlanId << "\n";
    }
}

void Switch::sendOnPort(Interface& out, EthernetFrame frame, int vlanId) const {
    if (!out.isConnected()) return;
    frame.vlanId = (out.vlanMode == "trunk") ? vlanId : -1;
    out.send(frame.toBytes());
}

void Switch::flood(Interface& inIface, const EthernetFrame& frame, int vlanId) {
    std::vector<Interface*> targets;
    std::ostringstream portList;
    bool first = true;
    for (auto& [port, iface] : interfaces) {
        if (port == inIface.portNumber) continue;
        if (!iface->isConnected()) continue;
        if (!portAllowsVlan(*iface, vlanId)) continue;
        targets.push_back(iface.get());
        if (!first) portList << ", ";
        portList << "Port " << port;
        first = false;
    }
    std::cout << "[" << name << "] Flooding dari Port " << inIface.portNumber
              << " ke " << (portList.str().empty() ? "(tidak ada)" : portList.str())
              << " (VLAN " << vlanId << ")\n";
    for (auto* iface : targets)
        sendOnPort(*iface, frame, vlanId);
}

void Switch::handleReceive(Interface& inIface, const std::vector<uint8_t>& raw) {
    EthernetFrame frame;
    try { frame = EthernetFrame::decode(raw); }
    catch (std::exception& e) {
        std::cout << "[" << name << "] Frame rusak di Port "
                  << inIface.portNumber << ": " << e.what() << "\n";
        return;
    }
    int vlanId = effectiveVlanIn(inIface, frame.vlanId);
    if (vlanId < 0) {
        std::cout << "[" << name << ":Port" << inIface.portNumber
                  << "] Frame tanpa VLAN tag di trunk port — di-drop.\n";
        return;
    }
    learnMac(inIface.portNumber, vlanId, frame.srcMac);
    std::string key = std::to_string(vlanId) + ":" + frame.dstMac;
    auto it = macTable.find(key);
    if (frame.isBroadcast() || it == macTable.end()) {
        flood(inIface, frame, vlanId);
    } else {
        int dstPort   = it->second;
        auto ifIt     = interfaces.find(dstPort);
        if (ifIt == interfaces.end()) return;
        std::cout << "[" << name << "] Forward " << frame.srcMac
                  << " -> " << frame.dstMac << " ke Port " << dstPort
                  << " (VLAN " << vlanId << ")\n";
        sendOnPort(*ifIt->second, frame, vlanId);
    }
}

void Switch::showMacTable() const {
    std::cout << "\n=== MAC Table: " << name << " ===\n";
    if (macTable.empty()) { std::cout << "  (kosong)\n"; }
    else {
        std::cout << "  " << std::left << std::setw(8) << "VLAN"
                  << std::setw(20) << "MAC Address" << "Port\n";
        std::cout << "  " << std::string(36, '-') << "\n";
        for (auto& [key, port] : macTable) {
            auto c = key.find(':');
            std::cout << "  " << std::setw(8) << key.substr(0, c)
                      << std::setw(20) << key.substr(c + 1) << port << "\n";
        }
    }
    std::cout << "==============================\n\n";
}

void Switch::clearPort(int port) {
    auto it = macTable.begin();
    while (it != macTable.end()) {
        if (it->second == port) {
            std::cout << "[" << name << "] Hapus MAC " << it->first.substr(it->first.find(':') + 1)
                      << " dari Port " << port << " (port dicabut)\n";
            it = macTable.erase(it);
        } else {
            ++it;
        }
    }
}

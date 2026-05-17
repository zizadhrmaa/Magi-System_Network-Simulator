#include "milestone0/interface.hpp"
#include "milestone0/link.hpp"
#include "milestone0/node.hpp"
#include <iostream>
#include <sstream>
#include <iomanip>

int Interface::macCounter = 0;

Interface::Interface(std::shared_ptr<Node> node, int portNumber)
    : portNumber(portNumber), link(nullptr), nodeWeak_(node) {
    macAddress = generateMAC();
}

std::string Interface::generateMAC() {
    int id = macCounter++;
    std::ostringstream oss;
    oss << "02:00:00:"
        << std::hex << std::setw(2) << std::setfill('0') << ((id >> 16) & 0xFF) << ":"
        << std::hex << std::setw(2) << std::setfill('0') << ((id >>  8) & 0xFF) << ":"
        << std::hex << std::setw(2) << std::setfill('0') << ( id        & 0xFF);
    return oss.str();
}

void Interface::send(const std::vector<uint8_t>& raw) {
    if (!link) {
        auto n = getNode();
        std::cout << "[" << (n ? n->name : "?") << ":Port" << portNumber
                  << "] Tidak ada link — paket di-drop.\n";
        return;
    }
    link->transmit(this, raw);
}

void Interface::receive(const std::vector<uint8_t>& raw) {
    auto n = getNode();
    if (!n) {
        return;
    }
    n->handleReceive(*this, raw);
}

std::string Interface::description() const {
    auto n = getNode();
    std::string s = (n ? n->name : "[destroyed]")
                    + ":Port" + std::to_string(portNumber)
                    + " [" + macAddress + "]";
    if (!ipAddress.empty()) s += " IP=" + ipAddress;
    return s;
}

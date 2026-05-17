#include "milestone0/node.hpp"
#include "milestone0/interface.hpp"
#include "milestone0/link.hpp"
#include <iostream>

Node::Node(const std::string& name, NodeType type)
    : name(name), type(type) {}

std::string Node::typeName() const {
    switch (type) {
        case NodeType::HOST:   return "host";
        case NodeType::SWITCH: return "switch";
        case NodeType::ROUTER: return "router";
        default:               return "unknown";
    }
}

std::shared_ptr<Interface> Node::getOrCreateInterface(int port) {
    auto it = interfaces.find(port);
    if (it != interfaces.end()) return it->second;




    auto iface = std::make_shared<Interface>(shared_from_this(), port);
    interfaces[port] = iface;
    return iface;
}

int Node::getNextPort() const {
    for (auto& [port, iface] : interfaces)
        if (!iface->isConnected()) return port;
    if (interfaces.empty()) return 1;
    return interfaces.rbegin()->first + 1;
}

bool Node::isPortConnected(int port) const {
    auto it = interfaces.find(port);
    if (it == interfaces.end()) return false;
    return it->second->isConnected();
}

void Node::handleReceive(Interface& iface,
                         const std::vector<uint8_t>& raw) {
    std::cout << "[" << name << "] Menerima " << raw.size()
              << " bytes pada Port " << iface.portNumber
              << " (MAC=" << iface.macAddress << ")\n";
}

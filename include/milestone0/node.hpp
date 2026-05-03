#pragma once
#include <string>
#include <map>
#include <memory>
#include <vector>
#include <cstdint>

class Interface;

enum class NodeType {
    HOST,
    SWITCH,
    ROUTER
};

struct RoutingEntry {
    std::string destination; 
    std::string nextHop;     
    int         interface;   
};
class Node : public std::enable_shared_from_this<Node> {
public:
    std::string name;
    NodeType    type;

    std::map<int, std::shared_ptr<Interface>> interfaces;

    std::string ipAddress;      
    std::string defaultGateway; 

    int numPorts = 0;

    std::vector<RoutingEntry> routingTable;

    Node(const std::string& name, NodeType type);
    virtual ~Node() = default;

    std::shared_ptr<Interface> getOrCreateInterface(int port);

    int getNextPort() const;
    virtual void handleReceive(Interface& iface,
                               const std::vector<uint8_t>& raw);

    std::string typeName() const;
    bool isPortConnected(int port) const;
};


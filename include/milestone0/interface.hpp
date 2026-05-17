#pragma once
#include <string>
#include <vector>
#include <cstdint>
#include <memory>

class Node;
class Link;

class Interface {
public:
    int   portNumber;
    std::string macAddress;
    Link* link;        
    std::string ipAddress;  
    std::string vlanMode;   
    int vlanId = 0;

    Interface(std::shared_ptr<Node> node, int portNumber);

    std::shared_ptr<Node> getNode() const { return nodeWeak_.lock(); }

    void send(const std::vector<uint8_t>& raw);

    void receive(const std::vector<uint8_t>& raw);

    bool isConnected() const { return link != nullptr; }

    std::string description() const;

    static void resetCounter() { macCounter = 0; }

private:
    std::weak_ptr<Node> nodeWeak_;  

    static std::string generateMAC();
    static int macCounter;
};

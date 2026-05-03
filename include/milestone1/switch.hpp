#pragma once
#include "milestone0/node.hpp"
#include "milestone1/ethernet.hpp"
#include <map>
#include <string>

class Switch : public Node {
public:
    std::map<std::string, int> macTable;

    explicit Switch(const std::string& name);

    void handleReceive(Interface& iface, const std::vector<uint8_t>& raw) override;
    void showMacTable() const;
    void clearPort(int port);

private:
    int  effectiveVlanIn(const Interface& iface, int frameVlan) const;
    bool portAllowsVlan(const Interface& iface, int vlanId) const;
    void learnMac(int port, int vlanId, const std::string& mac);
    void sendOnPort(Interface& out, EthernetFrame frame, int vlanId) const;
    void flood(Interface& inIface, const EthernetFrame& frame, int vlanId);
};

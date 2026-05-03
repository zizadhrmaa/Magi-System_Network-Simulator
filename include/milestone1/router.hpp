#pragma once
#include "milestone0/node.hpp"
#include "milestone1/arp.hpp"
#include "milestone1/ethernet.hpp"

class Router : public Node {
public:
    ARPCache arpCache;

    explicit Router(const std::string& name);

    void handleReceive(Interface& iface, const std::vector<uint8_t>& raw) override;
    void showRoutingTable() const;
    void showArpCache() const;

private:
    bool ownsIp(const std::string& ip) const;
    bool ownsMac(const std::string& mac) const;
};

#pragma once
#include "milestone0/node.hpp"
#include "milestone1/arp.hpp"
#include "milestone1/ethernet.hpp"
#include <string>
#include <vector>
#include <cstdint>

class Host : public Node {
public:
    ARPCache arpCache;

    explicit Host(const std::string& name);

    void handleReceive(Interface& iface, const std::vector<uint8_t>& raw) override;
    void sendL3Packet(const std::string& dstIp, const std::vector<uint8_t>& l3);
    void showArpCache() const;
    void ping(const std::string& dstIp);
    void invalidateArpCache();

private:
    Interface*  getOutInterface()              const;
    std::string myIp()                         const;
    bool        isLocalSubnet(const std::string& dstIp) const;
    std::string resolveNextHop(const std::string& dstIp) const;

    void sendArpRequest(const std::string& targetIp);
    void sendArpReply(const std::string& dstMac, const std::string& dstIp);
    void processArp(const ARPMessage& arp);
    void processFrame(const EthernetFrame& frame);
    void sendFrame(const std::string& dstMac, uint16_t etherType,
                   const std::vector<uint8_t>& payload);
};

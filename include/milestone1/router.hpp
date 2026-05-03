#pragma once
#include "milestone0/node.hpp"
#include "milestone1/arp.hpp"
#include "milestone1/ethernet.hpp"
#include "milestone2/ipv4.hpp"
#include "milestone2/icmp.hpp"
#include <map>
#include <string>
#include <utility>

class Router : public Node {
public:
    ARPCache             arpCache;
    std::map<int, int>   vlanForPort;

    explicit Router(const std::string& name);

    void handleReceive(Interface& iface, const std::vector<uint8_t>& raw) override;
    void showRoutingTable() const;
    void showArpCache()     const;

private:
    bool ownsMac(const std::string& mac)  const;
    bool ownsIp (const std::string& ip)   const;

    std::pair<bool, RoutingEntry> findRoute(const std::string& dstIp) const;

    void processArp(Interface& inIface, const EthernetFrame& frame,
                    const ARPMessage& arp, int inVlan);
    void routeIPv4 (Interface& inIface, const EthernetFrame& frame,
                    const IPv4Packet& ip,  int inVlan);
    void forwardIPv4(IPv4Packet ip, Interface& outIface,
                     const std::string& nextHopIp, int outVlan);

    void sendArpRequest(const std::string& targetIp, Interface& out, int vlan);
    void sendArpReply  (const std::string& dstMac, const std::string& dstIp,
                        Interface& out, int vlan);
    void sendIcmpTimeExceeded(const IPv4Packet& orig, Interface& inIface, int vlan);
    void sendIcmpUnreachable (const IPv4Packet& orig, Interface& inIface,
                               int vlan, uint8_t code);
    void sendIcmpEchoReply   (const IPv4Packet& orig, const ICMPMessage& req,
                               Interface& inIface, int vlan);
    void sendIPv4(IPv4Packet ip, Interface& outIface, int outVlan);
};

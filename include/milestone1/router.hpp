#pragma once
#include "milestone0/node.hpp"
#include "milestone1/arp.hpp"
#include "milestone1/ethernet.hpp"
#include "milestone2/ipv4.hpp"
#include "milestone2/icmp.hpp"
#include <map>
#include <string>
#include <utility>
#include <vector>

class Router : public Node {
public:
    struct L3Interface {
        int         port = 0;
        int         vlanId = -1;
        std::string ipAddress;
    };

    ARPCache             arpCache;
    std::map<int, int>   vlanForPort;
    std::vector<L3Interface> l3Interfaces;

    explicit Router(const std::string& name);

    void addL3Interface(int port, const std::string& ipAddress, int vlanId = -1);
    void clearL3Interfaces();

    void handleReceive(Interface& iface, const std::vector<uint8_t>& raw) override;
    void showRoutingTable() const;
    void showArpCache()     const;

private:
    struct PendingIPv4 {
        IPv4Packet packet;
        int         outPort = 0;
        int         outVlan = -1;
        std::string nextHopIp;
    };

    std::map<std::string, std::vector<PendingIPv4>> pendingIPv4_;

    int ingressPort_ = -1;
    int ingressVlan_ = -1;

    std::vector<L3Interface> configuredL3Interfaces() const;
    bool ownsMac(const std::string& mac)  const;
    bool ownsIp (const std::string& ip)   const;

    std::pair<bool, RoutingEntry> findRoute(const std::string& dstIp) const;
    const L3Interface* findL3ByIp(const std::string& ip) const;
    const L3Interface* findL3ByPortVlan(int port, int vlanId) const;
    const L3Interface* findIngressL3(int port, int vlan, const std::string& targetIp = "") const;
    const L3Interface* findOutputL3(const RoutingEntry& route, const std::string& targetIp) const;
    int outputVlanFor(const RoutingEntry& route, const L3Interface* outL3) const;
    std::string sourceIpFor(Interface& iface, int vlan, const std::string& preferredIp = "") const;

    void processArp(Interface& inIface, const EthernetFrame& frame,
                    const ARPMessage& arp, int inVlan);
    void routeIPv4 (Interface& inIface, const EthernetFrame& frame,
                    const IPv4Packet& ip,  int inVlan);
    void forwardIPv4(IPv4Packet ip, Interface& outIface,
                     const std::string& nextHopIp, int outVlan);
    void sendResolvedIPv4(const IPv4Packet& ip, Interface& outIface,
                          const std::string& dstMac, int outVlan);
    void queueForwardIPv4(const IPv4Packet& ip, Interface& outIface,
                          const std::string& nextHopIp, int outVlan);
    void flushPendingFor(const std::string& nextHopIp);
    void dropPendingWithUnreachable(const std::string& nextHopIp);

    void sendArpRequest(const std::string& targetIp, Interface& out, int vlan,
                        const std::string& sourceIp = "");
    void sendArpReply  (const std::string& dstMac, const std::string& dstIp,
                        Interface& out, int vlan, const std::string& sourceIp = "");
    void sendIcmpTimeExceeded(const IPv4Packet& orig, Interface& inIface, int vlan);
    void sendIcmpUnreachable (const IPv4Packet& orig, Interface& inIface,
                               int vlan, uint8_t code);
    void sendIcmpEchoReply   (const IPv4Packet& orig, const ICMPMessage& req,
                               Interface& inIface, int vlan);
    void sendIPv4(IPv4Packet ip, Interface& outIface, int outVlan);
};

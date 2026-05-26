#pragma once
#include "milestone0/node.hpp"
#include "milestone1/arp.hpp"
#include "milestone1/ethernet.hpp"
#include "milestone2/ipv4.hpp"
#include "milestone2/icmp.hpp"
#include "milestone3/udp.hpp"
#include <map>
#include <string>
#include <utility>
#include <vector>
#include <cstdint>
#include <deque>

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

    enum class AclAction { PERMIT, DENY };
    enum class AclProtocol { ANY, ICMP, TCP, UDP };

    struct AclRule {
        AclAction   action = AclAction::PERMIT;
        AclProtocol protocol = AclProtocol::ANY;
        std::string src = "any";
        std::string dst = "any";
        int         srcPort = -1;
        int         dstPort = -1;
    };

    std::vector<AclRule> aclRules;

    struct NatConfig {
        bool        enabled = false;
        int         insidePort = -1;
        int         outsidePort = -1;
        std::string publicIp;
        uint16_t    nextPatPort = 40000;
    };

    struct NatMapping {
        uint8_t     protocol = 0;
        std::string insideIp;
        uint16_t    insidePort = 0;
        std::string remoteIp;
        uint16_t    remotePort = 0;
        uint16_t    publicPort = 0;
    };

    NatConfig natConfig;
    std::vector<NatMapping> natMappings;

    struct RipConfig {
        bool enabled = false;
        int intervalCommands = 3;
    };

    RipConfig ripConfig;

    struct UdpDatagram {
        std::string srcIp;
        uint16_t    srcPort = 0;
        std::vector<uint8_t> payload;
    };
    std::map<uint16_t, std::deque<UdpDatagram>> udpSockets;

    explicit Router(const std::string& name);

    void addL3Interface(int port, const std::string& ipAddress, int vlanId = -1);
    void clearL3Interfaces();

    void handleReceive(Interface& iface, const std::vector<uint8_t>& raw) override;
    void showRoutingTable() const;
    void showArpCache()     const;

    bool addAclRule(const std::string& action, const std::string& protocol,
                    const std::string& src, const std::string& dst,
                    const std::string& srcPort = "any",
                    const std::string& dstPort = "any");
    void clearAclRules();
    void showAclRules() const;

    bool configureNat(int insidePort, int outsidePort, const std::string& publicIp = "");
    void disableNat();
    void showNat() const;

    bool enableRip(int intervalCommands = 3);
    void disableRip();
    void showRip() const;
    void clearRipRoutes();
    void addRipRoute(const std::string& destination, const std::string& nextHop,
                     int outPort, int vlanId, int metric);
    std::vector<L3Interface> getL3Interfaces() const;

    void sendUdpDatagram(const std::string& srcIp, uint16_t srcPort,
                         const std::string& dstIp, uint16_t dstPort,
                         const std::vector<uint8_t>& payload);
    void processLocalUDP(const std::string& srcIp, const UDPSegment& seg);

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
    std::vector<IPv4Packet> fragmentForOutgoingLink(const IPv4Packet& ip, const Interface& outIface) const;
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

    std::string natPublicIp() const;
    uint16_t allocateNatPort();
    bool isNatInsidePort(int port) const;
    bool isNatOutsidePort(int port) const;
    bool applySourceNat(IPv4Packet& ip, int inPort, int outPort);
    bool applyDestinationNat(IPv4Packet& ip, int inPort);
    bool rewriteTcpSource(IPv4Packet& ip, uint16_t newSrcPort, const std::string& newSrcIp) const;
    bool rewriteTcpDestination(IPv4Packet& ip, uint16_t newDstPort, const std::string& newDstIp) const;
    bool rewriteUdpSource(IPv4Packet& ip, uint16_t newSrcPort, const std::string& newSrcIp) const;
    bool rewriteUdpDestination(IPv4Packet& ip, uint16_t newDstPort, const std::string& newDstIp) const;
    bool rewriteIcmpIdentifier(IPv4Packet& ip, uint16_t newIdentifier) const;

    static std::string aclActionName(AclAction action);
    static std::string aclProtocolName(AclProtocol protocol);
    static bool parseAclProtocol(const std::string& text, AclProtocol& out);
    static bool parseAclAction(const std::string& text, AclAction& out);
    static bool parseAclPort(const std::string& text, int& out);
    static bool aclAddressMatches(const std::string& rule, const std::string& ip);
    bool aclAllows(const IPv4Packet& ip, uint16_t srcPort, uint16_t dstPort) const;
};

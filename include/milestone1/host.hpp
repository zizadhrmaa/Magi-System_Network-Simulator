#pragma once
#include "milestone0/node.hpp"
#include "milestone1/arp.hpp"
#include "milestone1/ethernet.hpp"
#include "milestone2/ipv4.hpp"
#include "milestone2/icmp.hpp"
#include "milestone3/tcp_socket.hpp"
#include "milestone3/udp.hpp"
#include <string>
#include <vector>
#include <map>
#include <deque>
#include <cstdint>
#include <tuple>
#include <cstddef>

class Host : public Node {
public:
    ARPCache arpCache;

    struct IcmpResult {
        bool        valid         = false;
        bool        isReply       = false;
        bool        isExceeded    = false;
        bool        isUnreachable = false;
        std::string fromIp;
        int         ttl           = 0;
        uint16_t    seq           = 0;
    };
    IcmpResult lastIcmpResult;
    bool       collectingIcmp = false;

    struct TCPConnectionKey
    {
        std::string localIp;
        uint16_t localPort = 0;
        std::string remoteIp;
        uint16_t remotePort = 0;

        bool operator<(const TCPConnectionKey& other) const
        {
            return std::tie(localIp, localPort, remoteIp, remotePort) < std::tie(other.localIp, other.localPort, other.remoteIp, other.remotePort);
        }
    };

    std::map<uint16_t, TCPSocket> tcpListeners;
    std::map<TCPConnectionKey, TCPSocket> tcpConnections;
    struct FragmentKey {
        std::string srcIp;
        std::string dstIp;
        uint16_t id = 0;
        uint8_t protocol = 0;

        bool operator<(const FragmentKey& other) const {
            return std::tie(srcIp, dstIp, id, protocol) < std::tie(other.srcIp, other.dstIp, other.id, other.protocol);
        }
    };

    struct FragmentBuffer {
        std::map<size_t, std::vector<uint8_t>> chunks;
        size_t totalLen = 0;
        bool haveLast = false;
    };

    std::map<FragmentKey, FragmentBuffer> fragmentBuffers;
    struct UdpDatagram {
        std::string srcIp;
        uint16_t    srcPort = 0;
        std::vector<uint8_t> payload;
    };
    std::map<uint16_t, std::deque<UdpDatagram>> udpSockets;

    explicit Host(const std::string& name);

    void handleReceive(Interface& iface, const std::vector<uint8_t>& raw) override;
    void sendL3Packet(const std::string& dstIp, const std::vector<uint8_t>& l3,
                      uint8_t ttl = DEFAULT_TTL);
    void showArpCache()      const;
    void invalidateArpCache();
    void ping(const std::string& dstIp, size_t payloadSize = 4);
    void traceroute(const std::string& dstIp, int maxHops = 30);
    uint16_t tcpConnect(const std::string& dstIp, uint16_t dstPort, uint16_t srcPort = 0);
    void tcpListen(uint16_t port);
    void tcpClose(uint16_t localPort);
    void tcpCloseConnection(const TCPConnectionKey& key);
    void sendTCPSegment(const std::string& dstIp, const TCPSegment& seg);

    bool isTCPLocalPortUsed(uint16_t port) const;
    TCPSocket* findTCPConnection(const TCPConnectionKey& key);
    const TCPSocket* findTCPConnection(const TCPConnectionKey& key) const;

    void httpServerStart(const std::string& filePath = "");
    void httpServerStop();
    void httpGet(const std::string& url);

private:
    static uint16_t nextEphemeralPort_;

    Interface*  getOutInterface()                   const;
    std::string myIp()                              const;
    bool        isLocalSubnet(const std::string& ip) const;
    std::string resolveNextHop(const std::string& ip) const;

    void sendArpRequest(const std::string& targetIp);
    void sendArpReply(const std::string& dstMac, const std::string& dstIp);
    void processArp(const ARPMessage& arp);
    void processIPv4(const EthernetFrame& frame);
    bool reassembleIPv4Fragment(const IPv4Packet& fragment, IPv4Packet& reassembled);
    std::vector<std::vector<uint8_t>> fragmentForOutgoingLink(const std::vector<uint8_t>& l3, const Interface& out) const;
    void processICMP(const std::string& srcIp, const ICMPMessage& icmp, int ttl);
    void processTCP(const std::string& srcIp, const TCPSegment& seg);
    void processUDP(const std::string& srcIp, const UDPSegment& seg);
    void sendFrame(const std::string& dstMac, uint16_t etherType,
                   const std::vector<uint8_t>& payload);

    void cleanupTCPConnectionIfDone(const TCPConnectionKey& key);
};

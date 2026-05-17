#pragma once
#include "milestone0/packet.hpp"
#include <string>
#include <vector>
#include <map>
#include <cstdint>

constexpr uint16_t ARP_REQUEST = 1;
constexpr uint16_t ARP_REPLY   = 2;

class ARPMessage : public Packet {
public:
    uint16_t    opcode    = ARP_REQUEST;
    std::string senderMac;
    std::string senderIp;
    std::string targetMac = "00:00:00:00:00:00";
    std::string targetIp;

    ARPMessage() = default;
    ARPMessage(uint16_t op, const std::string& sMAC, const std::string& sIP,
               const std::string& tMAC, const std::string& tIP)
        : opcode(op), senderMac(sMAC), senderIp(sIP), targetMac(tMAC), targetIp(tIP) {}

    std::vector<uint8_t>    toBytes()   const override;
    std::shared_ptr<Packet> fromBytes(const std::vector<uint8_t>& raw) const override;
    std::string             getType()   const override { return "ARP"; }

    static ARPMessage decode(const std::vector<uint8_t>& raw);
    bool isRequest() const { return opcode == ARP_REQUEST; }
    bool isReply()   const { return opcode == ARP_REPLY; }
};

class ARPCache {
public:
    std::map<std::string, std::string>                    table;
    std::map<std::string, std::vector<std::vector<uint8_t>>> queue;

    bool        has(const std::string& ip)    const;
    std::string lookup(const std::string& ip) const;
    void        learn(const std::string& ip, const std::string& mac);
    void        enqueue(const std::string& ip, const std::vector<uint8_t>& l3);
    std::vector<std::vector<uint8_t>> dequeue(const std::string& ip);
    bool        hasPending(const std::string& ip) const;
    void        clear();
    void        print() const;
};

#pragma once
#include "milestone0/packet.hpp"
#include "milestone1/ethernet.hpp"
#include <cstdint>
#include <vector>
#include <string>

constexpr uint8_t TCP_FIN = 0x01;
constexpr uint8_t TCP_SYN = 0x02;
constexpr uint8_t TCP_RST = 0x04;
constexpr uint8_t TCP_PSH = 0x08;
constexpr uint8_t TCP_ACK = 0x10;

class TCPSegment : public Packet {
public:
    uint16_t srcPort   = 0;
    uint16_t dstPort   = 0;
    uint32_t seqNum    = 0;
    uint32_t ackNum    = 0;
    uint8_t  flags     = 0;
    uint16_t windowSize = 65535;
    std::vector<uint8_t> payload;

    TCPSegment() = default;
    TCPSegment(uint16_t sp, uint16_t dp, uint32_t seq, uint32_t ack,
               uint8_t fl, const std::vector<uint8_t>& data = {})
        : srcPort(sp), dstPort(dp), seqNum(seq), ackNum(ack),
          flags(fl), payload(data) {}

    std::vector<uint8_t>    toBytes()   const override;
    std::shared_ptr<Packet> fromBytes(const std::vector<uint8_t>& raw) const override;
    std::string             getType()   const override { return "TCP"; }

    static TCPSegment decode(const std::vector<uint8_t>& raw);
    static TCPSegment decode(const std::vector<uint8_t>& raw,
                             const std::string& srcIp, const std::string& dstIp);

    static bool isChecksumValid(const std::string& srcIp, const std::string& dstIp,
                                const std::vector<uint8_t>& tcpBytes);

    static uint16_t calcChecksum(const std::string& srcIp, const std::string& dstIp,
                                  const std::vector<uint8_t>& tcpBytes);

    bool hasSYN() const { return flags & TCP_SYN; }
    bool hasACK() const { return flags & TCP_ACK; }
    bool hasFIN() const { return flags & TCP_FIN; }
    bool hasPSH() const { return flags & TCP_PSH; }
    bool hasRST() const { return flags & TCP_RST; }
};

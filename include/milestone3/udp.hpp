#pragma once
#include "milestone0/packet.hpp"
#include "milestone1/ethernet.hpp"
#include <cstdint>
#include <vector>
#include <string>

class UDPSegment : public Packet {
public:
    uint16_t srcPort  = 0;
    uint16_t dstPort  = 0;
    std::vector<uint8_t> payload;

    UDPSegment() = default;
    UDPSegment(uint16_t sp, uint16_t dp, const std::vector<uint8_t>& data)
        : srcPort(sp), dstPort(dp), payload(data) {}

    std::vector<uint8_t>    toBytes()   const override;
    std::shared_ptr<Packet> fromBytes(const std::vector<uint8_t>& raw) const override;
    std::string             getType()   const override { return "UDP"; }

    static UDPSegment decode(const std::vector<uint8_t>& raw);
    static UDPSegment decode(const std::vector<uint8_t>& raw,
                             const std::string& srcIp, const std::string& dstIp);

    static bool isChecksumValid(const std::string& srcIp, const std::string& dstIp,
                                const std::vector<uint8_t>& udpBytes);

    static uint16_t calcChecksum(const std::string& srcIp, const std::string& dstIp,
                                  const std::vector<uint8_t>& udpBytes);
};

#pragma once
#include "milestone0/packet.hpp"
#include <vector>
#include <cstdint>
#include <string>

constexpr uint8_t ICMP_ECHO_REPLY       = 0;
constexpr uint8_t ICMP_DEST_UNREACHABLE = 3;
constexpr uint8_t ICMP_ECHO_REQUEST     = 8;
constexpr uint8_t ICMP_TIME_EXCEEDED    = 11;

constexpr uint8_t ICMP_CODE_NET_UNREACH  = 0;
constexpr uint8_t ICMP_CODE_HOST_UNREACH = 1;
constexpr uint8_t ICMP_CODE_TTL_TRANSIT  = 0;

class ICMPMessage : public Packet {
public:
    uint8_t  type = ICMP_ECHO_REQUEST;
    uint8_t  code = 0;
    uint16_t identifier = 0;
    uint16_t sequence   = 0;
    std::vector<uint8_t> payload;

    ICMPMessage() = default;
    ICMPMessage(uint8_t t, uint8_t c, uint16_t id = 0, uint16_t seq = 0)
        : type(t), code(c), identifier(id), sequence(seq) {}

    std::vector<uint8_t>    toBytes()   const override;
    std::shared_ptr<Packet> fromBytes(const std::vector<uint8_t>& raw) const override;
    std::string             getType()   const override { return "ICMP"; }

    static ICMPMessage decode(const std::vector<uint8_t>& raw);
    static uint16_t    calcChecksum(const uint8_t* data, size_t len);

    bool isEchoRequest()  const { return type == ICMP_ECHO_REQUEST; }
    bool isEchoReply()    const { return type == ICMP_ECHO_REPLY; }
    bool isTimeExceeded() const { return type == ICMP_TIME_EXCEEDED; }
    bool isUnreachable()  const { return type == ICMP_DEST_UNREACHABLE; }

    static ICMPMessage makeEchoRequest(uint16_t id, uint16_t seq);
    static ICMPMessage makeEchoReply(uint16_t id, uint16_t seq,
                                     const std::vector<uint8_t>& data = {});
    static ICMPMessage makeTimeExceeded(const std::vector<uint8_t>& origIpBytes);
    static ICMPMessage makeUnreachable(uint8_t code,
                                       const std::vector<uint8_t>& origIpBytes);
};

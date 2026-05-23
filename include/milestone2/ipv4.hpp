#pragma once
#include "milestone0/packet.hpp"
#include "milestone1/ethernet.hpp"
#include <string>
#include <vector>
#include <cstdint>
#include <memory>

constexpr uint8_t IPPROTO_ICMP = 1;
constexpr uint8_t IPPROTO_TCP  = 6;
constexpr uint8_t IPPROTO_UDP  = 17;
constexpr uint8_t DEFAULT_TTL  = 64;

class IPv4Packet : public Packet {
public:
    uint16_t id       = 0;
    uint8_t  ttl      = DEFAULT_TTL;
    uint8_t  protocol = IPPROTO_ICMP;
    bool     dontFragment = false;
    bool     moreFragments = false;
    uint16_t fragmentOffset = 0;
    std::string srcIp;
    std::string dstIp;
    std::vector<uint8_t> payload;

    IPv4Packet() : id(nextId_++) {}
    IPv4Packet(const std::string& src, const std::string& dst,
               uint8_t proto, const std::vector<uint8_t>& data,
               uint8_t ttl = DEFAULT_TTL)
        : id(nextId_++), ttl(ttl), protocol(proto), srcIp(src), dstIp(dst), payload(data) {}

    std::vector<uint8_t>    toBytes()   const override;
    std::shared_ptr<Packet> fromBytes(const std::vector<uint8_t>& raw) const override;
    std::string             getType()   const override { return "IPv4"; }

    static IPv4Packet decode(const std::vector<uint8_t>& raw);
    static uint16_t   calcChecksum(const uint8_t* data, size_t len);
    bool isFragmented() const { return moreFragments || fragmentOffset != 0; }
    std::vector<IPv4Packet> fragment(size_t mtu) const;
    static std::vector<std::vector<uint8_t>> fragmentRaw(const std::vector<uint8_t>& raw, size_t mtu);

private:
    static uint16_t nextId_;
};

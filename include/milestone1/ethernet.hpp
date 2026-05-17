#pragma once
#include "milestone0/packet.hpp"
#include <string>
#include <vector>
#include <cstdint>
#include <sstream>
#include <iomanip>
#include <stdexcept>
#include <cctype>

constexpr uint16_t ETHERTYPE_IPV4 = 0x0800;
constexpr uint16_t ETHERTYPE_ARP  = 0x0806;
constexpr uint16_t ETHERTYPE_VLAN = 0x8100;
inline const char* BROADCAST_MAC  = "ff:ff:ff:ff:ff:ff";

inline std::vector<uint8_t> macToBytes(const std::string& mac) {
    std::vector<uint8_t> r;
    r.reserve(6);
    std::istringstream ss(mac);
    std::string b;
    while (std::getline(ss, b, ':')) {
        if (b.empty() || b.size() > 2)
            throw std::invalid_argument("MAC tidak valid: " + mac);
        for (char ch : b)
            if (!std::isxdigit(static_cast<unsigned char>(ch)))
                throw std::invalid_argument("MAC tidak valid: " + mac);
        int v = std::stoi(b, nullptr, 16);
        if (v < 0 || v > 255)
            throw std::invalid_argument("MAC tidak valid: " + mac);
        r.push_back(static_cast<uint8_t>(v));
    }
    if (r.size() != 6) throw std::invalid_argument("MAC tidak valid: " + mac);
    return r;
}

inline std::string bytesToMac(const uint8_t* b) {
    std::ostringstream o;
    for (int i = 0; i < 6; ++i) {
        if (i) o << ":";
        o << std::hex << std::setw(2) << std::setfill('0') << (int)b[i];
    }
    return o.str();
}

inline std::vector<uint8_t> ipToBytes(const std::string& ip) {
    std::vector<uint8_t> r;
    r.reserve(4);
    std::istringstream ss(ip);
    std::string o;
    while (std::getline(ss, o, '.')) {
        if (o.empty()) throw std::invalid_argument("IP tidak valid: " + ip);
        for (char ch : o)
            if (!std::isdigit(static_cast<unsigned char>(ch)))
                throw std::invalid_argument("IP tidak valid: " + ip);
        int v = std::stoi(o);
        if (v < 0 || v > 255) throw std::invalid_argument("IP tidak valid: " + ip);
        r.push_back(static_cast<uint8_t>(v));
    }
    if (r.size() != 4) throw std::invalid_argument("IP tidak valid: " + ip);
    return r;
}

inline std::string bytesToIp(const uint8_t* b) {
    return std::to_string(b[0]) + "." + std::to_string(b[1]) + "." +
           std::to_string(b[2]) + "." + std::to_string(b[3]);
}

inline std::string ipFromCidr(const std::string& cidr) {
    auto p = cidr.find('/');
    return p != std::string::npos ? cidr.substr(0, p) : cidr;
}

inline int prefixFromCidr(const std::string& cidr) {
    auto p = cidr.find('/');
    if (p == std::string::npos) return 32;
    std::string text = cidr.substr(p + 1);
    if (text.empty()) throw std::invalid_argument("CIDR tidak valid: " + cidr);
    for (char ch : text)
        if (!std::isdigit(static_cast<unsigned char>(ch)))
            throw std::invalid_argument("CIDR tidak valid: " + cidr);
    int prefix = std::stoi(text);
    if (prefix < 0 || prefix > 32)
        throw std::invalid_argument("Prefix CIDR harus 0..32: " + cidr);
    return prefix;
}

inline bool inSameSubnet(const std::string& ip1, const std::string& ip2, int prefix) {
    if (prefix < 0 || prefix > 32)
        throw std::invalid_argument("Prefix CIDR harus 0..32");
    auto b1 = ipToBytes(ip1);
    auto b2 = ipToBytes(ip2);
    uint32_t mask = prefix == 0 ? 0 : (~uint32_t(0)) << (32 - prefix);
    uint32_t a = (b1[0]<<24)|(b1[1]<<16)|(b1[2]<<8)|b1[3];
    uint32_t b = (b2[0]<<24)|(b2[1]<<16)|(b2[2]<<8)|b2[3];
    return (a & mask) == (b & mask);
}

class EthernetFrame : public Packet {
public:
    std::string          dstMac;
    std::string          srcMac;
    uint16_t             etherType = ETHERTYPE_IPV4;
    int                  vlanId    = -1;
    std::vector<uint8_t> payload;

    EthernetFrame() = default;
    EthernetFrame(const std::string& dst, const std::string& src,
                  uint16_t type, const std::vector<uint8_t>& data, int vlan = -1)
        : dstMac(dst), srcMac(src), etherType(type), vlanId(vlan), payload(data) {}

    std::vector<uint8_t>    toBytes()   const override;
    std::shared_ptr<Packet> fromBytes(const std::vector<uint8_t>& raw) const override;
    std::string             getType()   const override { return "ETHERNET"; }

    static EthernetFrame decode(const std::vector<uint8_t>& raw);
    bool isBroadcast() const { return dstMac == BROADCAST_MAC; }
};

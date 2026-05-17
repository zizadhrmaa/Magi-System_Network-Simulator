#include "milestone3/udp.hpp"
#include <stdexcept>

std::vector<uint8_t> UDPSegment::toBytes() const {
    std::vector<uint8_t> buf;
    uint16_t len = uint16_t(8 + payload.size());
    buf.push_back((srcPort >> 8) & 0xFF); buf.push_back(srcPort & 0xFF);
    buf.push_back((dstPort >> 8) & 0xFF); buf.push_back(dstPort & 0xFF);
    buf.push_back((len >> 8) & 0xFF);     buf.push_back(len & 0xFF);
    buf.push_back(0); buf.push_back(0);
    buf.insert(buf.end(), payload.begin(), payload.end());
    return buf;
}

UDPSegment UDPSegment::decode(const std::vector<uint8_t>& raw) {
    if (raw.size() < 8) throw std::runtime_error("UDP terlalu pendek");
    UDPSegment s;
    s.srcPort = (uint16_t(raw[0]) << 8) | raw[1];
    s.dstPort = (uint16_t(raw[2]) << 8) | raw[3];
    uint16_t len = (uint16_t(raw[4]) << 8) | raw[5];
    if (len < 8 || raw.size() < len) throw std::runtime_error("UDP length tidak valid");
    s.payload.assign(raw.begin() + 8, raw.begin() + len);
    return s;
}

UDPSegment UDPSegment::decode(const std::vector<uint8_t>& raw,
                              const std::string& srcIp, const std::string& dstIp) {
    if (!isChecksumValid(srcIp, dstIp, raw))
        throw std::runtime_error("UDP checksum tidak valid");
    return decode(raw);
}

std::shared_ptr<Packet> UDPSegment::fromBytes(const std::vector<uint8_t>& raw) const {
    return std::make_shared<UDPSegment>(decode(raw));
}

bool UDPSegment::isChecksumValid(const std::string& srcIp, const std::string& dstIp,
                                 const std::vector<uint8_t>& udpBytes) {
    if (udpBytes.size() < 8) return false;
    uint16_t len = (uint16_t(udpBytes[4]) << 8) | udpBytes[5];
    if (len < 8 || udpBytes.size() < len) return false;

    std::vector<uint8_t> bytes(udpBytes.begin(), udpBytes.begin() + len);
    uint16_t checksum = (uint16_t(bytes[6]) << 8) | bytes[7];
    if (checksum == 0) return false;
    return calcChecksum(srcIp, dstIp, bytes) == 0;
}

uint16_t UDPSegment::calcChecksum(const std::string& srcIp, const std::string& dstIp,
                                   const std::vector<uint8_t>& udpBytes) {
    auto sB = ipToBytes(srcIp);
    auto dB = ipToBytes(dstIp);
    uint16_t len = uint16_t(udpBytes.size());

    std::vector<uint8_t> pseudo;
    pseudo.insert(pseudo.end(), sB.begin(), sB.end());
    pseudo.insert(pseudo.end(), dB.begin(), dB.end());
    pseudo.push_back(0);
    pseudo.push_back(17);
    pseudo.push_back((len >> 8) & 0xFF);
    pseudo.push_back(len & 0xFF);
    pseudo.insert(pseudo.end(), udpBytes.begin(), udpBytes.end());
    if (pseudo.size() % 2) pseudo.push_back(0);

    uint32_t sum = 0;
    for (size_t i = 0; i < pseudo.size(); i += 2)
        sum += (uint16_t(pseudo[i]) << 8) | pseudo[i+1];
    while (sum >> 16) sum = (sum & 0xFFFF) + (sum >> 16);
    return ~uint16_t(sum);
}

#include "milestone3/tcp.hpp"
#include <stdexcept>

std::vector<uint8_t> TCPSegment::toBytes() const {
    uint8_t dataOffset = 5;
    std::vector<uint8_t> buf(dataOffset * 4, 0);

    buf[0] = (srcPort >> 8) & 0xFF;  buf[1] = srcPort & 0xFF;
    buf[2] = (dstPort >> 8) & 0xFF;  buf[3] = dstPort & 0xFF;
    buf[4] = (seqNum >> 24) & 0xFF;  buf[5] = (seqNum >> 16) & 0xFF;
    buf[6] = (seqNum >>  8) & 0xFF;  buf[7] =  seqNum        & 0xFF;
    buf[8] = (ackNum >> 24) & 0xFF;  buf[9] = (ackNum >> 16) & 0xFF;
    buf[10]= (ackNum >>  8) & 0xFF;  buf[11]=  ackNum        & 0xFF;
    buf[12]= uint8_t(dataOffset << 4);
    buf[13]= flags;
    buf[14]= (windowSize >> 8) & 0xFF; buf[15]= windowSize & 0xFF;

    buf.insert(buf.end(), payload.begin(), payload.end());
    return buf;
}

TCPSegment TCPSegment::decode(const std::vector<uint8_t>& raw) {
    if (raw.size() < 20) throw std::runtime_error("TCP terlalu pendek");
    uint8_t dataOffset = (raw[12] >> 4) * 4;
    if (dataOffset < 20 || raw.size() < dataOffset)
        throw std::runtime_error("TCP header tidak valid");

    TCPSegment s;
    s.srcPort    = (uint16_t(raw[0]) << 8) | raw[1];
    s.dstPort    = (uint16_t(raw[2]) << 8) | raw[3];
    s.seqNum     = (uint32_t(raw[4]) << 24) | (uint32_t(raw[5]) << 16)
                 | (uint32_t(raw[6]) <<  8) |  uint32_t(raw[7]);
    s.ackNum     = (uint32_t(raw[8]) << 24) | (uint32_t(raw[9]) << 16)
                 | (uint32_t(raw[10])<< 8)  |  uint32_t(raw[11]);
    s.flags      = raw[13];
    s.windowSize = (uint16_t(raw[14]) << 8) | raw[15];
    s.payload.assign(raw.begin() + dataOffset, raw.end());
    return s;
}

TCPSegment TCPSegment::decode(const std::vector<uint8_t>& raw,
                              const std::string& srcIp, const std::string& dstIp) {
    if (!isChecksumValid(srcIp, dstIp, raw))
        throw std::runtime_error("TCP checksum tidak valid");
    return decode(raw);
}

std::shared_ptr<Packet> TCPSegment::fromBytes(const std::vector<uint8_t>& raw) const {
    return std::make_shared<TCPSegment>(decode(raw));
}

bool TCPSegment::isChecksumValid(const std::string& srcIp, const std::string& dstIp,
                                 const std::vector<uint8_t>& tcpBytes) {
    if (tcpBytes.size() < 20) return false;
    uint8_t dataOffset = (tcpBytes[12] >> 4) * 4;
    if (dataOffset < 20 || tcpBytes.size() < dataOffset) return false;
    return calcChecksum(srcIp, dstIp, tcpBytes) == 0;
}

uint16_t TCPSegment::calcChecksum(const std::string& srcIp, const std::string& dstIp,
                                   const std::vector<uint8_t>& tcpBytes) {
    auto sB = ipToBytes(srcIp);
    auto dB = ipToBytes(dstIp);
    uint16_t len = uint16_t(tcpBytes.size());

    std::vector<uint8_t> pseudo;
    pseudo.insert(pseudo.end(), sB.begin(), sB.end());
    pseudo.insert(pseudo.end(), dB.begin(), dB.end());
    pseudo.push_back(0);
    pseudo.push_back(6);
    pseudo.push_back((len >> 8) & 0xFF);
    pseudo.push_back(len & 0xFF);
    pseudo.insert(pseudo.end(), tcpBytes.begin(), tcpBytes.end());
    if (pseudo.size() % 2) pseudo.push_back(0);

    uint32_t sum = 0;
    for (size_t i = 0; i < pseudo.size(); i += 2)
        sum += (uint16_t(pseudo[i]) << 8) | pseudo[i+1];
    while (sum >> 16) sum = (sum & 0xFFFF) + (sum >> 16);
    return ~uint16_t(sum);
}

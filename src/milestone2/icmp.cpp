#include "milestone2/icmp.hpp"
#include <stdexcept>

uint16_t ICMPMessage::calcChecksum(const uint8_t* data, size_t len) {
    uint32_t sum = 0;
    for (size_t i = 0; i < len; i += 2) {
        uint16_t w = uint16_t(data[i]) << 8;
        if (i + 1 < len) w |= data[i + 1];
        sum += w;
    }
    while (sum >> 16) sum = (sum & 0xFFFF) + (sum >> 16);
    return ~uint16_t(sum);
}

std::vector<uint8_t> ICMPMessage::toBytes() const {
    std::vector<uint8_t> buf;
    buf.push_back(type);
    buf.push_back(code);
    buf.push_back(0); buf.push_back(0);

    if (type == ICMP_ECHO_REQUEST || type == ICMP_ECHO_REPLY) {
        buf.push_back((identifier >> 8) & 0xFF);
        buf.push_back(identifier & 0xFF);
        buf.push_back((sequence >> 8) & 0xFF);
        buf.push_back(sequence & 0xFF);
    } else {
        buf.push_back(0); buf.push_back(0);
        buf.push_back(0); buf.push_back(0);
    }
    buf.insert(buf.end(), payload.begin(), payload.end());

    uint16_t cs = calcChecksum(buf.data(), buf.size());
    buf[2] = (cs >> 8) & 0xFF;
    buf[3] = cs & 0xFF;
    return buf;
}

ICMPMessage ICMPMessage::decode(const std::vector<uint8_t>& raw) {
    if (raw.size() < 8) throw std::runtime_error("ICMP terlalu pendek");
    if (calcChecksum(raw.data(), raw.size()) != 0)
        throw std::runtime_error("ICMP checksum tidak valid");

    ICMPMessage m;
    m.type       = raw[0];
    m.code       = raw[1];
    m.identifier = (uint16_t(raw[4]) << 8) | raw[5];
    m.sequence   = (uint16_t(raw[6]) << 8) | raw[7];
    if (raw.size() > 8)
        m.payload.assign(raw.begin() + 8, raw.end());
    return m;
}

std::shared_ptr<Packet> ICMPMessage::fromBytes(const std::vector<uint8_t>& raw) const {
    return std::make_shared<ICMPMessage>(decode(raw));
}

ICMPMessage ICMPMessage::makeEchoRequest(uint16_t id, uint16_t seq) {
    ICMPMessage m(ICMP_ECHO_REQUEST, 0, id, seq);
    m.payload = {'M','a','g','i'};
    return m;
}

ICMPMessage ICMPMessage::makeEchoReply(uint16_t id, uint16_t seq,
                                       const std::vector<uint8_t>& data) {
    ICMPMessage m(ICMP_ECHO_REPLY, 0, id, seq);
    m.payload = data;
    return m;
}

ICMPMessage ICMPMessage::makeTimeExceeded(const std::vector<uint8_t>& origIpBytes) {
    ICMPMessage m(ICMP_TIME_EXCEEDED, ICMP_CODE_TTL_TRANSIT);
    size_t copy = std::min(origIpBytes.size(), size_t(28));
    m.payload.assign(origIpBytes.begin(), origIpBytes.begin() + copy);
    return m;
}

ICMPMessage ICMPMessage::makeUnreachable(uint8_t code,
                                          const std::vector<uint8_t>& origIpBytes) {
    ICMPMessage m(ICMP_DEST_UNREACHABLE, code);
    size_t copy = std::min(origIpBytes.size(), size_t(28));
    m.payload.assign(origIpBytes.begin(), origIpBytes.begin() + copy);
    return m;
}

#include "milestone2/ipv4.hpp"
#include <stdexcept>
#include <algorithm>

uint16_t IPv4Packet::nextId_ = 1;

uint16_t IPv4Packet::calcChecksum(const uint8_t* data, size_t len) {
    uint32_t sum = 0;
    for (size_t i = 0; i < len; i += 2) {
        uint16_t w = uint16_t(data[i]) << 8;
        if (i + 1 < len) w |= data[i + 1];
        sum += w;
    }
    while (sum >> 16) sum = (sum & 0xFFFF) + (sum >> 16);
    return ~uint16_t(sum);
}

std::vector<uint8_t> IPv4Packet::toBytes() const {
    if (fragmentOffset > 0x1FFF) {
        throw std::runtime_error("IPv4 fragment offset terlalu besar");
    }
    if (payload.size() > 65515) {
        throw std::runtime_error("IPv4 payload terlalu besar");
    }

    std::vector<uint8_t> buf(20 + payload.size(), 0);
    buf[0]  = 0x45;
    uint16_t tl = uint16_t(20 + payload.size());
    buf[2]  = (tl >> 8) & 0xFF; buf[3] = tl & 0xFF;
    buf[4]  = (id >> 8) & 0xFF; buf[5] = id & 0xFF;

    uint16_t flagsOffset = fragmentOffset & 0x1FFF;
    if (dontFragment)  flagsOffset |= 0x4000;
    if (moreFragments) flagsOffset |= 0x2000;
    buf[6]  = (flagsOffset >> 8) & 0xFF;
    buf[7]  = flagsOffset & 0xFF;

    buf[8]  = ttl;
    buf[9]  = protocol;
    auto sB = ipToBytes(srcIp);
    buf[12] = sB[0]; buf[13] = sB[1]; buf[14] = sB[2]; buf[15] = sB[3];
    auto dB = ipToBytes(dstIp);
    buf[16] = dB[0]; buf[17] = dB[1]; buf[18] = dB[2]; buf[19] = dB[3];
    uint16_t cs = calcChecksum(buf.data(), 20);
    buf[10] = (cs >> 8) & 0xFF; buf[11] = cs & 0xFF;
    std::copy(payload.begin(), payload.end(), buf.begin() + 20);
    return buf;
}

IPv4Packet IPv4Packet::decode(const std::vector<uint8_t>& raw) {
    if (raw.size() < 20) throw std::runtime_error("IPv4 terlalu pendek");

    uint8_t version = raw[0] >> 4;
    if (version != 4) throw std::runtime_error("Bukan paket IPv4");

    uint8_t ihl = (raw[0] & 0x0F) * 4;
    if (ihl < 20) throw std::runtime_error("IPv4 IHL tidak valid");
    if (raw.size() < ihl) throw std::runtime_error("IPv4 header terpotong");

    uint16_t totalLen = (uint16_t(raw[2]) << 8) | raw[3];
    if (totalLen < ihl) throw std::runtime_error("IPv4 total length tidak valid");
    if (raw.size() < totalLen) throw std::runtime_error("IPv4 payload terpotong");

    std::vector<uint8_t> hdr(raw.begin(), raw.begin() + ihl);
    uint16_t storedCS = (uint16_t(raw[10]) << 8) | raw[11];
    hdr[10] = hdr[11] = 0;
    if (calcChecksum(hdr.data(), ihl) != storedCS)
        throw std::runtime_error("IPv4 checksum tidak valid");

    IPv4Packet p;
    p.id       = (uint16_t(raw[4]) << 8) | raw[5];
    uint16_t flagsOffset = (uint16_t(raw[6]) << 8) | raw[7];
    p.dontFragment   = (flagsOffset & 0x4000) != 0;
    p.moreFragments  = (flagsOffset & 0x2000) != 0;
    p.fragmentOffset = flagsOffset & 0x1FFF;
    p.ttl      = raw[8];
    p.protocol = raw[9];
    p.srcIp    = bytesToIp(&raw[12]);
    p.dstIp    = bytesToIp(&raw[16]);
    p.payload.assign(raw.begin() + ihl, raw.begin() + totalLen);
    return p;
}

std::vector<IPv4Packet> IPv4Packet::fragment(size_t mtu) const {
    const size_t headerLen = 20;
    if (mtu >= headerLen + payload.size()) return {*this};
    if (dontFragment) throw std::runtime_error("IPv4 DF set — packet tidak boleh difragmentasi");
    if (mtu <= headerLen + 7) throw std::runtime_error("MTU terlalu kecil untuk fragmentasi IPv4");

    size_t maxPayload = ((mtu - headerLen) / 8) * 8;
    if (maxPayload == 0) throw std::runtime_error("MTU terlalu kecil untuk fragmentasi IPv4");

    std::vector<IPv4Packet> out;
    size_t baseOffsetBytes = size_t(fragmentOffset) * 8;

    for (size_t off = 0; off < payload.size(); off += maxPayload) {
        size_t remaining = payload.size() - off;
        size_t chunkLen = std::min(maxPayload, remaining);
        bool lastChunkOfThisPacket = (off + chunkLen) >= payload.size();

        IPv4Packet frag;
        frag.id = id;
        frag.ttl = ttl;
        frag.protocol = protocol;
        frag.srcIp = srcIp;
        frag.dstIp = dstIp;
        frag.dontFragment = false;
        frag.moreFragments = moreFragments || !lastChunkOfThisPacket;
        frag.fragmentOffset = static_cast<uint16_t>((baseOffsetBytes + off) / 8);
        frag.payload.assign(payload.begin() + off, payload.begin() + off + chunkLen);
        out.push_back(frag);
    }
    return out;
}

std::vector<std::vector<uint8_t>> IPv4Packet::fragmentRaw(const std::vector<uint8_t>& raw, size_t mtu) {
    IPv4Packet ip = decode(raw);
    auto fragments = ip.fragment(mtu);
    std::vector<std::vector<uint8_t>> bytes;
    bytes.reserve(fragments.size());
    for (const auto& frag : fragments) bytes.push_back(frag.toBytes());
    return bytes;
}

std::shared_ptr<Packet> IPv4Packet::fromBytes(const std::vector<uint8_t>& raw) const {
    return std::make_shared<IPv4Packet>(decode(raw));
}

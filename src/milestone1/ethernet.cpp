#include "milestone1/ethernet.hpp"
#include <stdexcept>

std::vector<uint8_t> EthernetFrame::toBytes() const {
    std::vector<uint8_t> buf;
    auto dm = macToBytes(dstMac);
    buf.insert(buf.end(), dm.begin(), dm.end());
    auto sm = macToBytes(srcMac);
    buf.insert(buf.end(), sm.begin(), sm.end());
    if (vlanId >= 0) {
        buf.push_back(0x81); buf.push_back(0x00);
        uint16_t tci = static_cast<uint16_t>(vlanId & 0x0FFF);
        buf.push_back((tci >> 8) & 0xFF);
        buf.push_back(tci & 0xFF);
    }
    buf.push_back((etherType >> 8) & 0xFF);
    buf.push_back(etherType & 0xFF);
    buf.insert(buf.end(), payload.begin(), payload.end());
    return buf;
}

EthernetFrame EthernetFrame::decode(const std::vector<uint8_t>& raw) {
    if (raw.size() < 14)
        throw std::runtime_error("Frame terlalu pendek");
    EthernetFrame f;
    size_t pos = 0;
    f.dstMac = bytesToMac(&raw[pos]); pos += 6;
    f.srcMac = bytesToMac(&raw[pos]); pos += 6;
    uint16_t next = (uint16_t(raw[pos]) << 8) | raw[pos+1];
    if (next == ETHERTYPE_VLAN) {
        pos += 2;
        if (pos + 2 > raw.size()) throw std::runtime_error("Frame terpotong di VLAN TCI");
        f.vlanId = ((uint16_t(raw[pos]) << 8) | raw[pos+1]) & 0x0FFF;
        pos += 2;
        if (pos + 2 > raw.size()) throw std::runtime_error("Frame terpotong di EtherType");
        f.etherType = (uint16_t(raw[pos]) << 8) | raw[pos+1];
        pos += 2;
    } else {
        f.vlanId    = -1;
        f.etherType = next;
        pos += 2;
    }
    f.payload.assign(raw.begin() + pos, raw.end());
    return f;
}

std::shared_ptr<Packet> EthernetFrame::fromBytes(const std::vector<uint8_t>& raw) const {
    return std::make_shared<EthernetFrame>(decode(raw));
}

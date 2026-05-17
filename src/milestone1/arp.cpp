#include "milestone1/arp.hpp"
#include "milestone1/ethernet.hpp"
#include <stdexcept>
#include <iostream>
#include <iomanip>

std::vector<uint8_t> ARPMessage::toBytes() const {
    std::vector<uint8_t> buf;
    buf.push_back(0x00); buf.push_back(0x01);
    buf.push_back(0x08); buf.push_back(0x00);
    buf.push_back(6);
    buf.push_back(4);
    buf.push_back((opcode >> 8) & 0xFF);
    buf.push_back(opcode & 0xFF);
    auto sm = macToBytes(senderMac); buf.insert(buf.end(), sm.begin(), sm.end());
    auto si = ipToBytes(senderIp);   buf.insert(buf.end(), si.begin(), si.end());
    auto tm = macToBytes(targetMac); buf.insert(buf.end(), tm.begin(), tm.end());
    auto ti = ipToBytes(targetIp);   buf.insert(buf.end(), ti.begin(), ti.end());
    return buf;
}

ARPMessage ARPMessage::decode(const std::vector<uint8_t>& raw) {
    if (raw.size() < 28) throw std::runtime_error("ARP payload terlalu pendek");
    ARPMessage a;
    size_t pos = 6;
    a.opcode    = (uint16_t(raw[pos]) << 8) | raw[pos+1]; pos += 2;
    a.senderMac = bytesToMac(&raw[pos]); pos += 6;
    a.senderIp  = bytesToIp(&raw[pos]);  pos += 4;
    a.targetMac = bytesToMac(&raw[pos]); pos += 6;
    a.targetIp  = bytesToIp(&raw[pos]);
    return a;
}

std::shared_ptr<Packet> ARPMessage::fromBytes(const std::vector<uint8_t>& raw) const {
    return std::make_shared<ARPMessage>(decode(raw));
}

bool ARPCache::has(const std::string& ip) const { return table.count(ip) > 0; }

std::string ARPCache::lookup(const std::string& ip) const {
    auto it = table.find(ip);
    return it != table.end() ? it->second : "";
}

void ARPCache::learn(const std::string& ip, const std::string& mac) { table[ip] = mac; }

void ARPCache::enqueue(const std::string& ip, const std::vector<uint8_t>& l3) {
    queue[ip].push_back(l3);
}

std::vector<std::vector<uint8_t>> ARPCache::dequeue(const std::string& ip) {
    auto it = queue.find(ip);
    if (it == queue.end()) return {};
    auto pkts = std::move(it->second);
    queue.erase(it);
    return pkts;
}

bool ARPCache::hasPending(const std::string& ip) const {
    auto it = queue.find(ip);
    return it != queue.end() && !it->second.empty();
}

void ARPCache::clear() {
    table.clear();
    queue.clear();
}

void ARPCache::print() const {
    if (table.empty()) { std::cout << "  (kosong)\n"; return; }
    std::cout << "  " << std::left << std::setw(18) << "IP Address" << "MAC Address\n";
    std::cout << "  " << std::string(40, '-') << "\n";
    for (auto& [ip, mac] : table)
        std::cout << "  " << std::setw(18) << ip << mac << "\n";
}

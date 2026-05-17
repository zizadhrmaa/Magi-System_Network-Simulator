#include "milestone4/dhcp_server.hpp"
#include "milestone4/magi_socket.hpp"
#include "milestone1/host.hpp"
#include "milestone0/interface.hpp"
#include "milestone2/ipv4.hpp"
#include <iostream>
#include <iomanip>
#include <sstream>
#include <stdexcept>
#include <random>
#include <cstring>

static uint32_t randomXid() {
    static std::mt19937 rng(std::random_device{}());
    return rng();
}

static void pushU8(std::vector<uint8_t>& b, uint8_t v) {
    b.push_back(v);
}
static void pushU16(std::vector<uint8_t>& b, uint16_t v) {
    b.push_back((v >> 8) & 0xFF);
    b.push_back(v & 0xFF);
}
static void pushU32(std::vector<uint8_t>& b, uint32_t v) {
    b.push_back((v >> 24) & 0xFF);
    b.push_back((v >> 16) & 0xFF);
    b.push_back((v >> 8)  & 0xFF);
    b.push_back(v & 0xFF);
}

static uint16_t readU16(const std::vector<uint8_t>& b, size_t off) {
    return uint16_t(uint16_t(b[off]) << 8 | b[off + 1]);
}
static uint32_t readU32(const std::vector<uint8_t>& b, size_t off) {
    return uint32_t(b[off]) << 24 | uint32_t(b[off+1]) << 16
         | uint32_t(b[off+2]) << 8 | uint32_t(b[off+3]);
}

//  DHCPMessage helpers
uint32_t DHCPMessage::ipToU32(const std::string& ip) {
    uint32_t result = 0;
    int shift = 24;
    std::istringstream ss(ip);
    std::string octet;
    while (std::getline(ss, octet, '.') && shift >= 0) {
        result |= uint32_t(std::stoi(octet)) << shift;
        shift -= 8;
    }
    return result;
}

std::string DHCPMessage::u32ToIp(uint32_t v) {
    return std::to_string((v >> 24) & 0xFF) + "." +
           std::to_string((v >> 16) & 0xFF) + "." +
           std::to_string((v >>  8) & 0xFF) + "." +
           std::to_string(v & 0xFF);
}

std::string DHCPMessage::clientMac() const {
    std::ostringstream ss;
    for (int i = 0; i < 6; ++i) {
        if (i) ss << ":";
        ss << std::hex << std::setw(2) << std::setfill('0') << int(chaddr[i]);
    }
    return ss.str();
}

std::vector<uint8_t> DHCPMessage::toBytes() const {
    std::vector<uint8_t> b;
    b.reserve(300);

    pushU8(b, op);
    pushU8(b, htype);
    pushU8(b, hlen);
    pushU8(b, hops);
    pushU32(b, xid);
    pushU16(b, secs);
    pushU16(b, flags);
    pushU32(b, ciaddr);
    pushU32(b, yiaddr);
    pushU32(b, siaddr);
    pushU32(b, giaddr);

    // chaddr (16 byte) + sname (64 byte) + file (128 byte) = 208 byte padding
    for (int i = 0; i < 16; ++i) b.push_back(chaddr[i]);
    for (int i = 0; i < 64; ++i) b.push_back(0); // sname
    for (int i = 0; i < 128; ++i) b.push_back(0); // file

    // Magic cookie
    pushU32(b, DHCP_MAGIC_COOKIE);

    // Option 53: DHCP message type
    if (msgType) {
        pushU8(b, 53); pushU8(b, 1); pushU8(b, msgType);
    }
    // Option 1: subnet mask
    if (subnetMask) {
        pushU8(b, 1); pushU8(b, 4); pushU32(b, subnetMask);
    }
    // Option 3: router
    if (router) {
        pushU8(b, 3); pushU8(b, 4); pushU32(b, router);
    }
    // Option 6: DNS server
    if (dns) {
        pushU8(b, 6); pushU8(b, 4); pushU32(b, dns);
    }
    // Option 51: lease time
    if (leaseTime) {
        pushU8(b, 51); pushU8(b, 4); pushU32(b, leaseTime);
    }
    // Option 255: end
    pushU8(b, 255);

    return b;
}

DHCPMessage DHCPMessage::fromBytes(const std::vector<uint8_t>& raw) {
    if (raw.size() < 240)
        throw std::runtime_error("[DHCP] Paket terlalu pendek");

    DHCPMessage m;
    m.op    = raw[0];
    m.htype = raw[1];
    m.hlen  = raw[2];
    m.hops  = raw[3];
    m.xid   = readU32(raw, 4);
    m.secs  = readU16(raw, 8);
    m.flags = readU16(raw, 10);
    m.ciaddr = readU32(raw, 12);
    m.yiaddr = readU32(raw, 16);
    m.siaddr = readU32(raw, 20);
    m.giaddr = readU32(raw, 24);
    std::memcpy(m.chaddr, raw.data() + 28, 16);

    // Parse magic cookie
    uint32_t cookie = readU32(raw, 236);
    if (cookie != DHCP_MAGIC_COOKIE)
        throw std::runtime_error("[DHCP] Magic cookie tidak valid");

    // Parse options
    size_t off = 240;
    while (off < raw.size()) {
        uint8_t opt = raw[off++];
        if (opt == 255) break;    // END
        if (opt == 0) continue;   // PAD
        if (off >= raw.size()) break;
        uint8_t len = raw[off++];
        if (off + len > raw.size()) break;

        switch (opt) {
            case 53: m.msgType   = raw[off]; break;
            case 1:  m.subnetMask = readU32(raw, off); break;
            case 3:  m.router    = readU32(raw, off); break;
            case 6:  m.dns       = readU32(raw, off); break;
            case 51: m.leaseTime = readU32(raw, off); break;
            default: break;
        }
        off += len;
    }
    return m;
}

//  DHCPServer
DHCPServer::DHCPServer(Host& host) : host_(host) {
    host_.udpSockets[DHCP_SERVER_PORT];
}

void DHCPServer::configure(const std::string& poolStart,
                           const std::string& poolEnd,
                           const std::string& subnetMask,
                           const std::string& gateway,
                           const std::string& dnsServer) {
    poolStart_  = DHCPMessage::ipToU32(poolStart);
    poolEnd_    = DHCPMessage::ipToU32(poolEnd);
    subnetMask_ = DHCPMessage::ipToU32(subnetMask);
    gateway_    = DHCPMessage::ipToU32(gateway);
    dns_        = dnsServer.empty() ? 0 : DHCPMessage::ipToU32(dnsServer);
    nextIp_     = poolStart_;
    std::cout << "[DHCP:" << host_.name << "] Dikonfigurasi pool "
              << poolStart << " - " << poolEnd
              << " gateway=" << gateway << "\n";
}

uint32_t DHCPServer::allocateIp(const std::string& mac) {
    // Jika MAC sudah punya lease, gunakan IP yang sama
    auto it = leases_.find(mac);
    if (it != leases_.end()) return it->second;

    // Cari IP yang tersedia dari pool
    for (uint32_t ip = nextIp_; ip <= poolEnd_; ++ip) {
        bool used = false;
        for (auto& [m, assignedIp] : leases_)
            if (assignedIp == ip) { used = true; break; }
        if (!used) {
            leases_[mac] = ip;
            nextIp_ = ip + 1;
            return ip;
        }
    }
    return 0; // pool habis
}

void DHCPServer::sendReply(MagiSocket& sock, const DHCPMessage& msg) {
    std::cout << "[DHCP:" << host_.name << "] Mengirim reply via MagiSocket UDP "
              << DHCP_SERVER_PORT << " -> 255.255.255.255:"
              << DHCP_CLIENT_PORT << "\n";
    sock.connect("255.255.255.255", DHCP_CLIENT_PORT);
    sock.send(msg.toBytes());
}

void DHCPServer::sendOffer(MagiSocket& sock, const DHCPMessage& discover, uint32_t offeredIp) {
    DHCPMessage offer;
    offer.op      = DHCP_BOOTREPLY;
    offer.xid     = discover.xid;
    offer.yiaddr  = offeredIp;
    offer.siaddr  = DHCPMessage::ipToU32(ipFromCidr(host_.ipAddress));
    std::memcpy(offer.chaddr, discover.chaddr, 16);
    offer.msgType   = DHCP_OFFER;
    offer.subnetMask = subnetMask_;
    offer.router    = gateway_;
    offer.dns       = dns_;
    offer.leaseTime = leaseTime_;

    std::cout << "[DHCP:" << host_.name << "] OFFER dikirim ke "
              << discover.clientMac() << " -> "
              << DHCPMessage::u32ToIp(offeredIp) << "\n";

    sendReply(sock, offer);
}

void DHCPServer::sendAck(MagiSocket& sock, const DHCPMessage& request, uint32_t offeredIp) {
    DHCPMessage ack;
    ack.op      = DHCP_BOOTREPLY;
    ack.xid     = request.xid;
    ack.yiaddr  = offeredIp;
    ack.siaddr  = DHCPMessage::ipToU32(ipFromCidr(host_.ipAddress));
    std::memcpy(ack.chaddr, request.chaddr, 16);
    ack.msgType   = DHCP_ACK;
    ack.subnetMask = subnetMask_;
    ack.router    = gateway_;
    ack.dns       = dns_;
    ack.leaseTime = leaseTime_;

    std::cout << "[DHCP:" << host_.name << "] ACK dikirim ke "
              << request.clientMac() << " -> "
              << DHCPMessage::u32ToIp(offeredIp) << "\n";

    sendReply(sock, ack);
}

void DHCPServer::sendNak(MagiSocket& sock, const DHCPMessage& request) {
    DHCPMessage nak;
    nak.op      = DHCP_BOOTREPLY;
    nak.xid     = request.xid;
    nak.siaddr  = DHCPMessage::ipToU32(ipFromCidr(host_.ipAddress));
    std::memcpy(nak.chaddr, request.chaddr, 16);
    nak.msgType = DHCP_NAK;

    std::cout << "[DHCP:" << host_.name << "] NAK dikirim (pool habis).\n";

    sendReply(sock, nak);
}

void DHCPServer::serveOnce() {
    // Buka socket di port 67
    MagiSocket sock(host_, AF_INET, SOCK_DGRAM);
    sock.bind(ipFromCidr(host_.ipAddress), DHCP_SERVER_PORT);

    std::cout << "[DHCP:" << host_.name << "] MagiSocket UDP bind "
              << ipFromCidr(host_.ipAddress) << ":" << DHCP_SERVER_PORT
              << " dan menunggu DISCOVER/REQUEST...\n";

    const auto& raw = sock.recv(576);

    if (raw.empty()) {
        std::cout << "[DHCP:" << host_.name << "] Tidak ada DISCOVER masuk.\n";
        sock.close();
        host_.udpSockets[DHCP_SERVER_PORT];
        return;
    }

    DHCPMessage msg;
    try { msg = DHCPMessage::fromBytes(raw); }
    catch (const std::exception& e) {
        std::cout << "[DHCP:" << host_.name << "] Parse error: " << e.what() << "\n";
        sock.close();
        host_.udpSockets[DHCP_SERVER_PORT];
        return;
    }

    if (msg.msgType == DHCP_DISCOVER) {
        std::cout << "[DHCP:" << host_.name << "] DISCOVER diterima dari "
                  << msg.clientMac() << "\n";
        uint32_t offered = allocateIp(msg.clientMac());
        if (!offered) {
            sendNak(sock, msg);
        } else {
            sendOffer(sock, msg, offered);
        }
        sock.close();
        host_.udpSockets[DHCP_SERVER_PORT];
        return;
    }

    if (msg.msgType == DHCP_REQUEST) {
        std::cout << "[DHCP:" << host_.name << "] REQUEST diterima dari "
                  << msg.clientMac() << "\n";
        auto it = leases_.find(msg.clientMac());
        if (it == leases_.end()) sendNak(sock, msg);
        else sendAck(sock, msg, it->second);
        sock.close();
        host_.udpSockets[DHCP_SERVER_PORT];
        return;
    }

    std::cout << "[DHCP:" << host_.name << "] Tipe pesan DHCP "
              << int(msg.msgType) << " tidak didukung.\n";
    sock.close();
    host_.udpSockets[DHCP_SERVER_PORT];
}

void DHCPServer::showLeases() const {
    if (leases_.empty()) {
        std::cout << "[DHCP] Tidak ada lease aktif.\n";
        return;
    }
    std::cout << "=== DHCP Leases pada " << host_.name << " ===\n";
    std::cout << std::left << std::setw(20) << "MAC" << std::setw(16) << "IP" << "\n";
    std::cout << std::string(36, '-') << "\n";
    for (auto& [mac, ip] : leases_)
        std::cout << std::setw(20) << mac << std::setw(16)
                  << DHCPMessage::u32ToIp(ip) << "\n";
}

//  DHCPClient::discover
std::string DHCPClient::discover(Host& hostClient,
                               const std::string& serverIp,
                               DHCPServer* server) {
    std::string selectedServer = serverIp.empty() ? "255.255.255.255" : serverIp;
    std::cout << "[DHCP:" << hostClient.name << "] Memulai DORA via MagiSocket UDP; server target="
              << selectedServer << "\n";

    // Ambil MAC dari interface pertama
    Interface* iface = nullptr;
    for (auto& [port, ifptr] : hostClient.interfaces)
        if (ifptr) { iface = ifptr.get(); break; }

    if (!iface) {
        std::cout << "[DHCP:" << hostClient.name << "] Tidak ada interface.\n";
        return "";
    }

    MagiSocket clientSock(hostClient, AF_INET, SOCK_DGRAM);
    clientSock.bind("0.0.0.0", DHCP_CLIENT_PORT);
    clientSock.connect("255.255.255.255", DHCP_SERVER_PORT);

    // Bangun DISCOVER
    DHCPMessage discoverMsg;
    discoverMsg.op      = DHCP_BOOTREQUEST;
    discoverMsg.xid     = randomXid();
    discoverMsg.flags   = 0x8000;
    discoverMsg.msgType = DHCP_DISCOVER;

    // Isi chaddr dari MAC interface
    int idx = 0;
    std::istringstream mss(iface->macAddress);
    std::string byteStr;
    while (std::getline(mss, byteStr, ':') && idx < 6)
        discoverMsg.chaddr[idx++] = uint8_t(std::stoi(byteStr, nullptr, 16));

    std::cout << "[DHCP:" << hostClient.name << "] Mengirim DISCOVER via MagiSocket UDP "
              << clientSock.getLocalIp() << ":" << DHCP_CLIENT_PORT
              << " -> 255.255.255.255:" << DHCP_SERVER_PORT << " (broadcast)\n";

    if (!server) {
        std::cout << "[DHCP:" << hostClient.name
                  << "] Tidak ada DHCP server yang terkonfigurasi.\n";
        clientSock.close();
        return "";
    }

    clientSock.send(discoverMsg.toBytes());
    server->serveOnce();

    const auto& offerRaw = clientSock.recv(576);
    if (offerRaw.empty()) {
        std::cout << "[DHCP:" << hostClient.name << "] OFFER tidak diterima.\n";
        clientSock.close();
        return "";
    }

    DHCPMessage offer;
    try { offer = DHCPMessage::fromBytes(offerRaw); }
    catch (...) {
        std::cout << "[DHCP:" << hostClient.name << "] Parse OFFER gagal.\n";
        clientSock.close();
        return "";
    }

    if (offer.msgType != DHCP_OFFER) {
        std::cout << "[DHCP:" << hostClient.name << "] Bukan OFFER.\n";
        clientSock.close();
        return "";
    }

    std::string offeredIp = DHCPMessage::u32ToIp(offer.yiaddr);
    std::cout << "[DHCP:" << hostClient.name << "] OFFER diterima: " << offeredIp << "\n";

    // 3. Client kirim REQUEST
    DHCPMessage requestMsg;
    requestMsg.op      = DHCP_BOOTREQUEST;
    requestMsg.xid     = discoverMsg.xid;
    requestMsg.flags   = 0x8000;
    requestMsg.msgType = DHCP_REQUEST;
    std::memcpy(requestMsg.chaddr, discoverMsg.chaddr, 16);

    std::cout << "[DHCP:" << hostClient.name << "] Mengirim REQUEST untuk "
              << offeredIp << " via MagiSocket UDP " << DHCP_CLIENT_PORT
              << " -> 255.255.255.255:" << DHCP_SERVER_PORT << "\n";

    clientSock.connect("255.255.255.255", DHCP_SERVER_PORT);
    clientSock.send(requestMsg.toBytes());
    server->serveOnce();

    const auto& ackRaw = clientSock.recv(576);
    if (ackRaw.empty()) {
        std::cout << "[DHCP:" << hostClient.name << "] ACK tidak diterima.\n";
        clientSock.close();
        return "";
    }

    DHCPMessage ack;
    try { ack = DHCPMessage::fromBytes(ackRaw); }
    catch (...) {
        std::cout << "[DHCP:" << hostClient.name << "] Parse ACK gagal.\n";
        clientSock.close();
        return "";
    }

    if (ack.msgType != DHCP_ACK) {
        std::cout << "[DHCP:" << hostClient.name << "] Bukan ACK (mungkin NAK).\n";
        clientSock.close();
        return "";
    }

    std::string assignedIp = DHCPMessage::u32ToIp(ack.yiaddr);
    std::string gw         = DHCPMessage::u32ToIp(ack.router);

    int prefix = 0;
    uint32_t m = ack.subnetMask;
    while (m & 0x80000000) { ++prefix; m <<= 1; }

    hostClient.ipAddress     = assignedIp + "/" + std::to_string(prefix);
    hostClient.defaultGateway = gw;

    std::cout << "[DHCP:" << hostClient.name << "] ACK diterima! IP dikonfigurasi: "
              << hostClient.ipAddress << " GW=" << gw << "\n";

    clientSock.close();
    return assignedIp;
}
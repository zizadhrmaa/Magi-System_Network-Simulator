#include "milestone4/dns_server.hpp"
#include "milestone4/magi_socket.hpp"
#include "milestone1/host.hpp"
#include "milestone2/ipv4.hpp"
#include <iostream>
#include <iomanip>
#include <map>
#include <sstream>
#include <stdexcept>
#include <random>

static uint16_t randomDnsId() {
    static std::mt19937 rng(std::random_device{}());
    return uint16_t(rng() & 0xFFFF);
}

namespace {
std::map<std::string, DNSServer*> g_dnsServerByIp;
}

static void pushU16(std::vector<uint8_t>& buf, uint16_t v) {
    buf.push_back((v >> 8) & 0xFF);
    buf.push_back(v & 0xFF);
}

static uint16_t readU16(const std::vector<uint8_t>& raw, size_t& off) {
    if (off + 1 >= raw.size()) throw std::runtime_error("[DNS] Pesan terlalu pendek (readU16)");
    uint16_t v = (uint16_t(raw[off]) << 8) | raw[off + 1];
    off += 2;
    return v;
}

std::vector<uint8_t> DNSMessage::encodeName(const std::string& name) {
    std::vector<uint8_t> out;

    std::string label;
    std::istringstream ss(name);
    while (std::getline(ss, label, '.')) {
        if (label.empty()) continue;
        if (label.size() > 63)
            throw std::runtime_error("[DNS] Label nama terlalu panjang (maks 63 karakter)");
        out.push_back(uint8_t(label.size()));
        out.insert(out.end(), label.begin(), label.end());
    }
    out.push_back(0x00); // terminator
    return out;
}

std::string DNSMessage::decodeName(const std::vector<uint8_t>& raw, size_t& offset) {
    std::string name;
    bool first = true;
    while (offset < raw.size()) {
        uint8_t len = raw[offset++];
        if (len == 0) break;                           
        if ((len & 0xC0) == 0xC0) {                     
            if (offset >= raw.size())
                throw std::runtime_error("[DNS] Pointer nama tidak valid");
            size_t ptr = ((len & 0x3F) << 8) | raw[offset++];
            if (ptr >= raw.size())
                throw std::runtime_error("[DNS] Pointer nama di luar batas");
            std::string rest = decodeName(raw, ptr);
            if (!first) name += '.';
            name += rest;
            return name;
        }
        if (offset + len > raw.size())
            throw std::runtime_error("[DNS] Label nama di luar batas");
        if (!first) name += '.';
        name += std::string(raw.begin() + int(offset), raw.begin() + int(offset + len));
        offset += len;
        first = false;
    }
    return name;
}

std::vector<uint8_t> DNSMessage::toBytes() const {
    std::vector<uint8_t> buf;

    pushU16(buf, id);
    pushU16(buf, flags);
    pushU16(buf, 1);                         
    uint16_t ancount = (!rdata.empty() && isResponse() && !isNXDomain()) ? 1 : 0;
    pushU16(buf, ancount);                   
    pushU16(buf, 0);                        
    pushU16(buf, 0);                         

    auto encoded = encodeName(qname);
    buf.insert(buf.end(), encoded.begin(), encoded.end());
    pushU16(buf, qtype);
    pushU16(buf, qclass);

    if (ancount == 1) {
        buf.push_back(0xC0);
        buf.push_back(0x0C);
        pushU16(buf, DNS_TYPE_A);            
        pushU16(buf, DNS_CLASS_IN);         

        buf.push_back(0); buf.push_back(0);
        buf.push_back(0); buf.push_back(60);
        pushU16(buf, 4);                     

        std::istringstream ss(rdata);
        std::string octet;
        int count = 0;
        while (std::getline(ss, octet, '.') && count < 4) {
            buf.push_back(uint8_t(std::stoi(octet)));
            ++count;
        }
        if (count != 4)
            throw std::runtime_error("[DNS] Format IP tidak valid: " + rdata);
    }

    return buf;
}

DNSMessage DNSMessage::fromBytes(const std::vector<uint8_t>& raw) {
    if (raw.size() < 12)
        throw std::runtime_error("[DNS] Pesan DNS terlalu pendek");

    DNSMessage msg;
    size_t off = 0;

    msg.id    = readU16(raw, off);
    msg.flags = readU16(raw, off);

    uint16_t qdcount = readU16(raw, off);
    uint16_t ancount = readU16(raw, off);
    /* nscount */ readU16(raw, off);
    /* arcount */ readU16(raw, off);

    if (qdcount > 0) {
        msg.qname  = decodeName(raw, off);
        msg.qtype  = readU16(raw, off);
        msg.qclass = readU16(raw, off);
    }

    for (uint16_t i = 0; i < ancount; ++i) {
        /* name */ decodeName(raw, off);
        uint16_t type  = readU16(raw, off);
        /* cls */  readU16(raw, off);
        /* ttl */  off += 4;
        uint16_t rdlen = readU16(raw, off);

        if (type == DNS_TYPE_A && rdlen == 4 && off + 4 <= raw.size()) {
        
            std::string ip;
            for (int b = 0; b < 4; ++b) {
                if (b) ip += '.';
                ip += std::to_string(raw[off + b]);
            }
            msg.rdata = ip;
            off += rdlen;
        } else {
            off += rdlen; 
        }
    }
    return msg;
}

DNSServer::DNSServer(Host& host) : host_(host) {
    if (!host_.ipAddress.empty()) {
        g_dnsServerByIp[ipFromCidr(host_.ipAddress)] = this;
    }
    host_.udpSockets[DNS_SERVER_PORT];
}

void DNSServer::addRecord(const std::string& domain, const std::string& ip) {
    records_[domain] = ip;
    std::cout << "[DNS] Record ditambahkan: " << domain << " -> " << ip << "\n";
}

void DNSServer::loadRecords(const std::string& text) {
    std::istringstream ss(text);
    std::string domain, ip;
    while (ss >> domain >> ip) {
        records_[domain] = ip;
        std::cout << "[DNS] Record dimuat: " << domain << " -> " << ip << "\n";
    }
}

void DNSServer::showRecords() const {
    if (records_.empty()) {
        std::cout << "[DNS] Tidak ada record yang tersimpan.\n";
        return;
    }
    std::cout << "=== DNS Records pada " << host_.name << " ===\n";
    std::cout << std::left
              << std::setw(32) << "Domain"
              << std::setw(18) << "IP"
              << "\n";
    std::cout << std::string(50, '-') << "\n";
    for (auto& [domain, ip] : records_) {
        std::cout << std::setw(32) << domain
                  << std::setw(18) << ip
                  << "\n";
    }
}

DNSMessage DNSServer::buildResponse(const DNSMessage& query) const {
    DNSMessage resp;
    resp.id     = query.id;
    resp.qname  = query.qname;
    resp.qtype  = query.qtype;
    resp.qclass = query.qclass;
    resp.flags  = DNS_FLAG_QR | DNS_FLAG_AA | DNS_FLAG_RA;

    auto it = records_.find(query.qname);
    if (it != records_.end()) {
        resp.rdata = it->second;
        std::cout << "[DNS:" << host_.name << "] Query \"" << query.qname
                  << "\" -> resolved to " << resp.rdata << "\n";
    } else {
        // NXDOMAIN
        resp.flags |= DNS_RCODE_NXDOMAIN;
        std::cout << "[DNS:" << host_.name << "] Query \"" << query.qname
                  << "\" -> NXDOMAIN (tidak ditemukan)\n";
    }

    return resp;
}

void DNSServer::serveOnce() {
    MagiSocket sock(host_, AF_INET, SOCK_DGRAM);
    sock.bind(std::string(), DNS_SERVER_PORT);

    std::cout << "[DNS:" << host_.name << "] MagiSocket UDP bind "
              << ipFromCidr(host_.ipAddress) << ":" << DNS_SERVER_PORT
              << " dan menunggu query...\n";

    const auto& raw = sock.recv(512);
    if (raw.empty()) {
        std::cout << "[DNS:" << host_.name << "] Tidak ada query yang masuk.\n";
        sock.close();
        host_.udpSockets[DNS_SERVER_PORT];
        return;
    }

    DNSMessage query;
    try {
        query = DNSMessage::fromBytes(raw);
    } catch (const std::exception& e) {
        std::cout << "[DNS:" << host_.name << "] Gagal parse query: " << e.what() << "\n";
        sock.close();
        host_.udpSockets[DNS_SERVER_PORT];
        return;
    }

    if (query.isResponse()) {
        std::cout << "[DNS:" << host_.name << "] Menerima response, bukan query. Diabaikan.\n";
        sock.close();
        host_.udpSockets[DNS_SERVER_PORT];
        return;
    }

    std::cout << "[DNS:" << host_.name << "] Query diterima dari "
              << sock.getRemoteIp() << ":" << sock.getRemotePort()
              << " untuk \"" << query.qname << "\"\n";

    DNSMessage resp = buildResponse(query);
    auto respBytes  = resp.toBytes();

    std::cout << "[DNS:" << host_.name << "] Mengirim response via MagiSocket UDP "
              << DNS_SERVER_PORT << " -> " << sock.getRemoteIp()
              << ":" << sock.getRemotePort() << "\n";

    sock.connect(sock.getRemoteIp(), sock.getRemotePort());
    sock.send(respBytes);

    sock.close();
    host_.udpSockets[DNS_SERVER_PORT];
}

DNSServer* DNSServer::findServerByIp(const std::string& serverIp) {
    auto it = g_dnsServerByIp.find(serverIp);
    return it == g_dnsServerByIp.end() ? nullptr : it->second;
}

std::string DNSServer::resolve(Host& hostClient,
                               const std::string& serverIp,
                               const std::string& domain) {
    std::string targetServerIp = serverIp;
    DNSServer* targetServer = nullptr;

    if (!targetServerIp.empty()) {
        targetServer = findServerByIp(targetServerIp);
    }

    if (!targetServer && !g_dnsServerByIp.empty()) {
        targetServer = g_dnsServerByIp.begin()->second;
        targetServerIp = g_dnsServerByIp.begin()->first;
    }

    if (!targetServer) {
        std::cout << "[DNS:" << hostClient.name << "] Tidak ada DNS server aktif.\n";
        return "";
    }

    std::cout << "[DNS:" << hostClient.name << "] Resolving \"" << domain
              << "\" via MagiSocket UDP " << targetServerIp
              << ":" << DNS_SERVER_PORT << "...\n";

    constexpr uint16_t CLIENT_PORT = 53001;

    DNSMessage query;
    query.id     = randomDnsId();
    query.flags  = DNS_FLAG_RD;   
    query.qname  = domain;
    query.qtype  = DNS_TYPE_A;
    query.qclass = DNS_CLASS_IN;

    auto queryBytes = query.toBytes();

    MagiSocket clientSock(hostClient, AF_INET, SOCK_DGRAM);
    clientSock.bind(std::string(), CLIENT_PORT);
    clientSock.connect(targetServerIp, DNS_SERVER_PORT);
    std::cout << "[DNS:" << hostClient.name << "] Mengirim query via MagiSocket UDP "
              << clientSock.getLocalIp() << ":" << clientSock.getLocalPort()
              << " -> " << targetServerIp << ":" << DNS_SERVER_PORT << "\n";
    clientSock.send(queryBytes);

    std::cout << "[DNS:" << hostClient.name << "] Query DNS terkirim (id="
              << query.id << ", domain=\"" << domain << "\")\n";

    targetServer->serveOnce();

    const auto& respRaw = clientSock.recv(512);

    if (respRaw.empty()) {
        std::cout << "[DNS:" << hostClient.name
                  << "] Tidak ada response DNS (server belum menjawab).\n";
        clientSock.close();
        return "";
    }

    DNSMessage resp;
    try {
        resp = DNSMessage::fromBytes(respRaw);
    } catch (const std::exception& e) {
        std::cout << "[DNS:" << hostClient.name
                  << "] Gagal parse response DNS: " << e.what() << "\n";
        clientSock.close();
        return "";
    }

    clientSock.close();

    if (!resp.isResponse()) {
        std::cout << "[DNS:" << hostClient.name << "] Response DNS tidak valid (QR=0).\n";
        return "";
    }

    if (resp.isNXDomain()) {
        std::cout << "[DNS:" << hostClient.name << "] NXDOMAIN: domain \""
                  << domain << "\" tidak ditemukan.\n";
        return "";
    }

    std::cout << "[DNS:" << hostClient.name << "] Resolved \"" << domain
              << "\" -> " << resp.rdata << "\n";
    return resp.rdata;
}

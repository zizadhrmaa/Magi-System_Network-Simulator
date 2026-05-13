#include "milestone4/magi_socket.hpp"
#include "milestone1/host.hpp"
#include "milestone2/ipv4.hpp"
#include "milestone3/tcp.hpp"
#include "milestone3/udp.hpp"
#include <algorithm>
#include <stdexcept>

uint16_t MagiSocket::nextEphemeralPort_ = 49152;

namespace {
void sendTcpSegment(Host& host, const std::string& dstIp, const TCPSegment& seg) {
    auto raw = seg.toBytes();
    uint16_t checksum = TCPSegment::calcChecksum(ipFromCidr(host.ipAddress), dstIp, raw);
    raw[16] = (checksum >> 8) & 0xFF;
    raw[17] = checksum & 0xFF;

    IPv4Packet ip(ipFromCidr(host.ipAddress), dstIp, IPPROTO_TCP, raw);
    host.sendL3Packet(dstIp, ip.toBytes());
}

void sendUdpSegment(Host& host, const std::string& srcIp, uint16_t srcPort,
                    const std::string& dstIp, uint16_t dstPort,
                    const std::vector<uint8_t>& payload) {
    UDPSegment udp(srcPort, dstPort, payload);
    auto raw = udp.toBytes();
    uint16_t checksum = UDPSegment::calcChecksum(srcIp, dstIp, raw);
    raw[6] = (checksum >> 8) & 0xFF;
    raw[7] = checksum & 0xFF;

    IPv4Packet ip(srcIp, dstIp, IPPROTO_UDP, raw);
    host.sendL3Packet(dstIp, ip.toBytes());
}
}

MagiSocket::MagiSocket(Host& host_node, SocketFamily family, SocketType type)
    : host_(&host_node), family_(family), type_(type) {
    ensureInet();
}

void MagiSocket::ensureOpen() const {
    if (closed_) throw std::runtime_error("socket sudah ditutup");
    if (!host_) throw std::runtime_error("socket tidak memiliki host");
}

void MagiSocket::ensureInet() const {
    if (family_ != AF_INET) throw std::runtime_error("hanya AF_INET yang didukung");
    if (type_ != SOCK_STREAM && type_ != SOCK_DGRAM)
        throw std::runtime_error("tipe socket tidak didukung");
}

std::string MagiSocket::defaultLocalIp() const {
    if (!host_ || host_->ipAddress.empty())
        throw std::runtime_error("IP host belum dikonfigurasi");
    return ipFromCidr(host_->ipAddress);
}

uint16_t MagiSocket::allocateEphemeralPort() const {
    for (uint32_t attempts = 0; attempts < 16384; ++attempts) {
        uint16_t port = nextEphemeralPort_++;
        if (nextEphemeralPort_ == 0) nextEphemeralPort_ = 49152;
        if (port < 49152) continue;
        if (!host_->tcpSockets.count(port) && !host_->udpSockets.count(port)) return port;
    }
    throw std::runtime_error("tidak ada ephemeral port yang tersedia");
}

void MagiSocket::bind(std::string ip, uint16_t port) {
    ensureOpen();
    if (bound_) throw std::runtime_error("socket sudah bind");
    if (port == 0) port = allocateEphemeralPort();
    if (ip.empty() || ip == "0.0.0.0") ip = defaultLocalIp();

    ipToBytes(ip);
    if (type_ == SOCK_STREAM && host_->tcpSockets.count(port))
        throw std::runtime_error("port TCP sudah digunakan");
    if (type_ == SOCK_DGRAM && host_->udpSockets.count(port))
        throw std::runtime_error("port UDP sudah digunakan");

    localIp_ = ip;
    localPort_ = port;
    bound_ = true;

    if (type_ == SOCK_DGRAM) host_->udpSockets[localPort_];
}

void MagiSocket::listen(uint8_t backlog) {
    ensureOpen();
    if (type_ != SOCK_STREAM) throw std::runtime_error("listen hanya untuk SOCK_STREAM");
    if (!bound_) bind(defaultLocalIp(), 0);
    if (host_->tcpSockets.count(localPort_))
        throw std::runtime_error("port TCP sudah digunakan");

    TCPSocket& sock = host_->tcpSockets[localPort_];
    sock.sendFn = [host = host_, dstIp = remoteIp_](const TCPSegment& seg) {
        if (!dstIp.empty()) sendTcpSegment(*host, dstIp, seg);
    };
    sock.listen(localIp_, localPort_);

    backlog_ = backlog;
    listening_ = true;
}

std::tuple<MagiSocket, std::string, uint16_t> MagiSocket::accept() {
    ensureOpen();
    if (type_ != SOCK_STREAM) throw std::runtime_error("accept hanya untuk SOCK_STREAM");
    if (!listening_) throw std::runtime_error("socket belum listen");

    auto it = host_->tcpSockets.find(localPort_);
    if (it == host_->tcpSockets.end() || !it->second.isEstablished())
        throw std::runtime_error("belum ada koneksi TCP yang established");

    MagiSocket child(*host_, family_, type_);
    child.localIp_ = localIp_;
    child.localPort_ = localPort_;
    child.remoteIp_ = it->second.remoteIp;
    child.remotePort_ = it->second.remotePort;
    child.bound_ = true;
    child.connected_ = true;

    return {child, child.remoteIp_, child.remotePort_};
}

void MagiSocket::connect(std::string ip, uint16_t port) {
    ensureOpen();
    if (listening_) throw std::runtime_error("socket listen tidak bisa connect");
    ipToBytes(ip);
    if (port == 0) throw std::runtime_error("port tujuan tidak valid");

    if (!bound_) bind(defaultLocalIp(), 0);
    remoteIp_ = ip;
    remotePort_ = port;

    if (type_ == SOCK_DGRAM) {
        connected_ = true;
        return;
    }

    if (host_->tcpSockets.count(localPort_))
        throw std::runtime_error("port TCP sudah digunakan");

    TCPSocket& sock = host_->tcpSockets[localPort_];
    sock.localIp = localIp_;
    sock.localPort = localPort_;
    sock.remoteIp = remoteIp_;
    sock.remotePort = remotePort_;
    sock.sendFn = [host = host_, dstIp = remoteIp_](const TCPSegment& seg) {
        sendTcpSegment(*host, dstIp, seg);
    };

    sock.connect(localIp_, localPort_, remoteIp_, remotePort_);
    connected_ = sock.isEstablished();
    if (!connected_)
        throw std::runtime_error("handshake TCP belum selesai");
}

void MagiSocket::send(const std::vector<uint8_t>& data_bytes) {
    ensureOpen();
    if (!connected_) throw std::runtime_error("socket belum connect/accept");

    if (type_ == SOCK_DGRAM) {
        sendUdpSegment(*host_, localIp_, localPort_, remoteIp_, remotePort_, data_bytes);
        return;
    }

    auto it = host_->tcpSockets.find(localPort_);
    if (it == host_->tcpSockets.end()) throw std::runtime_error("socket TCP tidak ditemukan");
    it->second.send(data_bytes);
}

const std::vector<uint8_t>& MagiSocket::recv(uint16_t buffer_size) {
    ensureOpen();
    recvBuffer_.clear();

    if (type_ == SOCK_DGRAM) {
        auto it = host_->udpSockets.find(localPort_);
        if (it == host_->udpSockets.end() || it->second.empty()) return recvBuffer_;

        auto datagram = it->second.front();
        it->second.pop_front();
        const size_t n = std::min<size_t>(buffer_size, datagram.payload.size());
        recvBuffer_.assign(datagram.payload.begin(), datagram.payload.begin() + n);
        remoteIp_ = datagram.srcIp;
        remotePort_ = datagram.srcPort;
        connected_ = true;
        return recvBuffer_;
    }

    auto it = host_->tcpSockets.find(localPort_);
    if (it == host_->tcpSockets.end()) return recvBuffer_;

    auto& source = it->second.recvBuffer;
    const size_t n = std::min<size_t>(buffer_size, source.size());
    recvBuffer_.assign(source.begin(), source.begin() + n);
    source.erase(source.begin(), source.begin() + n);
    return recvBuffer_;
}

void MagiSocket::close() {
    if (closed_) return;

    if (host_ && bound_) {
        if (type_ == SOCK_STREAM) {
            auto it = host_->tcpSockets.find(localPort_);
            if (it != host_->tcpSockets.end()) {
                it->second.close();
                host_->tcpSockets.erase(it);
            }
        } else {
            host_->udpSockets.erase(localPort_);
        }
    }

    connected_ = false;
    listening_ = false;
    closed_ = true;
}

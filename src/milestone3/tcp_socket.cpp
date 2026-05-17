#include "milestone3/tcp_socket.hpp"
#include <iostream>
#include <random>

std::string tcpStateName(TCPState s) {
    switch (s) {
        case TCPState::CLOSED:      return "CLOSED";
        case TCPState::LISTEN:      return "LISTEN";
        case TCPState::SYN_SENT:    return "SYN_SENT";
        case TCPState::SYN_RCVD:    return "SYN_RCVD";
        case TCPState::ESTABLISHED: return "ESTABLISHED";
        case TCPState::FIN_WAIT_1:  return "FIN_WAIT_1";
        case TCPState::FIN_WAIT_2:  return "FIN_WAIT_2";
        case TCPState::CLOSE_WAIT:  return "CLOSE_WAIT";
        case TCPState::LAST_ACK:    return "LAST_ACK";
        case TCPState::TIME_WAIT:   return "TIME_WAIT";
        default:                    return "UNKNOWN";
    }
}

static uint32_t randomISN() {
    static std::mt19937 rng(std::random_device{}());
    return uint32_t(rng());
}

void TCPSocket::logState(const std::string& event) const {
    std::string tag = localIp + ":" + std::to_string(localPort);
    if (!remoteIp.empty())
        tag += " <-> " + remoteIp + ":" + std::to_string(remotePort);
    std::cout << "[TCP:" << tag << "] " << event
              << " => " << tcpStateName(state) << "\n";
}

void TCPSocket::sendSegment(uint8_t flags, const std::vector<uint8_t>& data) {
    TCPSegment seg(localPort, remotePort, seqNum, ackNum, flags, data);
    if (sendFn) sendFn(seg);
    if ((flags & TCP_SYN) || (flags & TCP_FIN)) seqNum++;
    if (!data.empty()) seqNum += uint32_t(data.size());
}

void TCPSocket::listen(const std::string& ip, uint16_t port) {
    localIp   = ip;
    localPort = port;
    state     = TCPState::LISTEN;
    logState("LISTEN");
}

bool TCPSocket::connect(const std::string& srcIp, uint16_t srcPort,
                        const std::string& dstIp, uint16_t dstPort) {
    localIp    = srcIp;
    localPort  = srcPort;
    remoteIp   = dstIp;
    remotePort = dstPort;
    seqNum     = randomISN();
    ackNum     = 0;

    state = TCPState::SYN_SENT;
    logState("Mengirim SYN");
    sendSegment(TCP_SYN);
    return state == TCPState::ESTABLISHED;
}

void TCPSocket::handleSegment(const TCPSegment& seg) {
    switch (state) {

    case TCPState::LISTEN:
        if (seg.hasSYN() && !seg.hasACK()) {
            remotePort = seg.srcPort;
            seqNum     = randomISN();
            ackNum     = seg.seqNum + 1;
            state      = TCPState::SYN_RCVD;
            logState("SYN diterima, kirim SYN-ACK");
            sendSegment(TCP_SYN | TCP_ACK);
        }
        break;

    case TCPState::SYN_SENT:
        if (seg.hasSYN() && seg.hasACK()) {
            ackNum = seg.seqNum + 1;
            state  = TCPState::ESTABLISHED;
            logState("SYN-ACK diterima, kirim ACK");
            sendSegment(TCP_ACK);
        }
        break;

    case TCPState::SYN_RCVD:
        if (seg.hasACK() && !seg.hasSYN()) {
            state = TCPState::ESTABLISHED;
            logState("ACK diterima — koneksi ESTABLISHED");
        }
        break;

    case TCPState::ESTABLISHED:
        if (seg.hasFIN()) {
            ackNum = seg.seqNum + 1;
            state  = TCPState::CLOSE_WAIT;
            logState("FIN diterima, kirim ACK");
            sendSegment(TCP_ACK);
            state = TCPState::LAST_ACK;
            logState("Kirim FIN");
            sendSegment(TCP_FIN | TCP_ACK);
        } else if (seg.hasPSH() || (!seg.payload.empty())) {
            recvBuffer.insert(recvBuffer.end(),
                              seg.payload.begin(), seg.payload.end());
            ackNum = seg.seqNum + uint32_t(seg.payload.size());
            logState("PSH diterima (" + std::to_string(seg.payload.size()) + " bytes)");
            sendSegment(TCP_ACK);
        } else if (seg.hasACK()) {
            logState("ACK diterima");
        }
        break;

    case TCPState::FIN_WAIT_1:
        if (seg.hasACK()) {
            state = TCPState::FIN_WAIT_2;
            logState("ACK diterima");
        }
        if (seg.hasFIN()) {
            ackNum = seg.seqNum + 1;
            state  = TCPState::TIME_WAIT;
            logState("FIN diterima, kirim ACK");
            sendSegment(TCP_ACK);
            state = TCPState::CLOSED;
            logState("TIME_WAIT selesai — CLOSED");
        }
        break;

    case TCPState::FIN_WAIT_2:
        if (seg.hasFIN()) {
            ackNum = seg.seqNum + 1;
            state  = TCPState::TIME_WAIT;
            logState("FIN diterima, kirim ACK");
            sendSegment(TCP_ACK);
            state = TCPState::CLOSED;
            logState("TIME_WAIT selesai — CLOSED");
        }
        break;

    case TCPState::LAST_ACK:
        if (seg.hasACK()) {
            state = TCPState::CLOSED;
            logState("ACK final diterima — CLOSED");
        }
        break;

    default:
        break;
    }
}

void TCPSocket::send(const std::vector<uint8_t>& data) {
    if (state != TCPState::ESTABLISHED) {
        std::cout << "[TCP] Tidak bisa kirim — state bukan ESTABLISHED ("
                  << tcpStateName(state) << ")\n";
        return;
    }
    logState("Kirim PSH (" + std::to_string(data.size()) + " bytes)");
    sendSegment(TCP_PSH | TCP_ACK, data);
}

void TCPSocket::close() {
    if (state != TCPState::ESTABLISHED) return;
    state = TCPState::FIN_WAIT_1;
    logState("Kirim FIN");
    sendSegment(TCP_FIN | TCP_ACK);
}

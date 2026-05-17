#pragma once
#include "milestone3/tcp.hpp"
#include <string>
#include <vector>
#include <cstdint>
#include <functional>
#include <map>

enum class TCPState {
    CLOSED,
    LISTEN,
    SYN_SENT,
    SYN_RCVD,
    ESTABLISHED,
    FIN_WAIT_1,
    FIN_WAIT_2,
    CLOSE_WAIT,
    LAST_ACK,
    TIME_WAIT
};

std::string tcpStateName(TCPState s);

class TCPSocket {
public:
    TCPState    state     = TCPState::CLOSED;
    std::string localIp;
    uint16_t    localPort = 0;
    std::string remoteIp;
    uint16_t    remotePort = 0;

    uint32_t seqNum      = 0;
    uint32_t ackNum      = 0;

    std::vector<uint8_t> recvBuffer;
    std::map<uint32_t, std::vector<uint8_t>> outOfOrderBuffer;

    using SendFn = std::function<void(const TCPSegment&)>;
    SendFn sendFn;

    TCPSocket() = default;

    void listen(const std::string& ip, uint16_t port);

    bool connect(const std::string& srcIp, uint16_t srcPort,
                 const std::string& dstIp, uint16_t dstPort);

    void handleSegment(const TCPSegment& seg);

    void send(const std::vector<uint8_t>& data);

    void close();

    bool isEstablished() const { return state == TCPState::ESTABLISHED; }
    bool isClosed()      const { return state == TCPState::CLOSED; }

private:
    void sendSegment(uint8_t flags, const std::vector<uint8_t>& data = {});
    bool acceptPayload(const TCPSegment& seg);
    bool isExpectedAck(uint32_t incomingAck) const;
    void logState(const std::string& event) const;
};

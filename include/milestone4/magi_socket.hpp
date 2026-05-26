#pragma once
#include <cstdint>
#include <string>
#include <tuple>
#include <vector>

class Host;
class Router;

enum SocketType {
    SOCK_STREAM = 1,
    SOCK_DGRAM
};

enum SocketFamily {
    AF_INET = 1
};

class MagiSocket
{
private:
    Host* host_ = nullptr;
    Router* router_ = nullptr;
    SocketFamily family_ = AF_INET;
    SocketType type_ = SOCK_STREAM;

    std::string localIp_;
    uint16_t localPort_ = 0;
    std::string remoteIp_;
    uint16_t remotePort_ = 0;

    uint8_t backlog_ = 0;
    bool bound_ = false;
    bool listening_ = false;
    bool connected_ = false;
    bool closed_ = false;

    std::vector<uint8_t> recvBuffer_;

    static uint16_t nextEphemeralPort_;

    void ensureOpen() const;
    void ensureInet() const;
    std::string defaultLocalIp() const;
    uint16_t allocateEphemeralPort() const;

public:
    MagiSocket(Host& host_node, SocketFamily family, SocketType type);
    MagiSocket(Router& router_node, SocketFamily family, SocketType type);
    void bind(std::string ip, uint16_t port);
    void listen(uint8_t backlog);
    std::tuple<MagiSocket, std::string, uint16_t> accept();
    void connect(std::string ip, uint16_t port);
    void send(const std::vector<uint8_t>& data_bytes);
    const std::vector<uint8_t>& recv(uint16_t buffer_size);
    void close();
    ~MagiSocket() = default;

    // Getter — diisi otomatis setelah recv() UDP (berisi info pengirim datagram)
    const std::string& getRemoteIp()   const { return remoteIp_;  }
    uint16_t           getRemotePort() const { return remotePort_; }
    const std::string& getLocalIp()    const { return localIp_;   }
    uint16_t           getLocalPort()  const { return localPort_;  }
};
#include "milestone4/http.hpp"
#include "milestone4/magi_socket.hpp"
#include "milestone2/ipv4.hpp"
#include <iostream>
#include <map>
#include <stdexcept>
#include <string>
#include <vector>

namespace {
struct HttpServerState {
    bool running = false;
    uint16_t port = 80;
};

std::map<Host*, HttpServerState> httpServers;

struct ParsedUrl {
    std::string ip;
    uint16_t port = 80;
    std::string path = "/";
    std::string hostHeader;
};

std::vector<uint8_t> toBytes(const std::string& text) {
    return std::vector<uint8_t>(text.begin(), text.end());
}

std::string bytesToString(const std::vector<uint8_t>& data) {
    return std::string(data.begin(), data.end());
}

std::string hostIp(const Host& host) {
    return ipFromCidr(host.ipAddress);
}

ParsedUrl parseHttpUrl(const std::string& url) {
    ParsedUrl out;
    std::string rest = url;
    const std::string scheme = "http://";

    if (rest.rfind(scheme, 0) == 0) {
        rest = rest.substr(scheme.size());
    }

    auto slashPos = rest.find('/');
    std::string hostPort = slashPos == std::string::npos ? rest : rest.substr(0, slashPos);

    out.path = slashPos == std::string::npos ? "/" : rest.substr(slashPos);

    if (out.path.empty()) out.path = "/";

    auto colonPos = hostPort.find(':');
    if (colonPos == std::string::npos) {
        out.ip = hostPort;
    } else {
        out.ip = hostPort.substr(0, colonPos);
        out.port = static_cast<uint16_t>(std::stoi(hostPort.substr(colonPos + 1)));
    }

    if (out.ip.empty()) {
        throw std::runtime_error("host/IP pada URL kosong");
    }

    ipToBytes(out.ip);

    out.hostHeader = out.ip;
    if (out.port != 80) {
        out.hostHeader += ":" + std::to_string(out.port);
    }

    return out;
}
}

void HTTPServer::start(Host& host, uint16_t port) {
    auto& state = httpServers[&host];

    if (state.running) {
        std::cout << "[HTTP:" << host.name << "] Server sudah aktif di " << hostIp(host) << ":" << state.port << "\n";
        return;
    }

    try {
        MagiSocket server(host, AF_INET, SOCK_STREAM);
        server.bind(hostIp(host), port);
        server.listen(5);

        state.running = true;
        state.port = port;

        std::cout << "[HTTP:" << host.name << "] Server started di " << hostIp(host) << ":" << port << "\n";
    } catch (const std::exception& e) {
        std::cout << "[HTTP:" << host.name << "] Gagal start server: " << e.what() << "\n";
    }
}

void HTTPServer::stop(Host& host) {
    auto it = httpServers.find(&host);
    uint16_t port = 80;

    if (it != httpServers.end()) {
        port = it->second.port;
        it->second.running = false;
    }

    host.tcpClose(port);
    httpServers.erase(&host);

    std::cout << "[HTTP:" << host.name << "] Server stopped; port " << port << " dibersihkan.\n";
}

bool HTTPServer::isRunning(const Host& host) {
    auto it = httpServers.find(const_cast<Host*>(&host));
    return it != httpServers.end() && it->second.running;
}

void HTTPServer::handleTCPData(Host& host, const Host::TCPConnectionKey& key) {
    auto stateIt = httpServers.find(&host);
    if (stateIt == httpServers.end() || !stateIt->second.running) return;
    if (key.localPort != stateIt->second.port) return;

    TCPSocket* sock = host.findTCPConnection(key);
    if (!sock || sock->recvBuffer.empty()) return;

    std::string request = bytesToString(sock->recvBuffer);

    if (request.rfind("GET ", 0) != 0) {
        std::cout << "[HTTP:" << host.name << "] Request bukan GET, diabaikan.\n";
        sock->recvBuffer.clear();
        return;
    }

    std::string requestLine = request.substr(0, request.find("\r\n"));

    std::cout << "[HTTP:" << host.name << "] Request diterima dari " << key.remoteIp << ":" << key.remotePort << ": " << requestLine << "\n";

    std::string body =
        "<html><body>"
        "<h1>Hello from Magi HTTP Server</h1>"
        "<p>Served by " + host.name + " at " + hostIp(host) + ":" + std::to_string(key.localPort) + "</p>"
        "</body></html>";

    std::string response =
        "HTTP/1.1 200 OK\r\n"
        "Content-Type: text/html; charset=utf-8\r\n"
        "Content-Length: " + std::to_string(body.size()) + "\r\n"
        "Connection: close\r\n"
        "\r\n" + body;

    sock->recvBuffer.clear();

    std::cout << "[HTTP:" << host.name << "] Mengirim HTTP/1.1 200 OK\n";
    sock->send(toBytes(response));

    std::cout << "[HTTP:" << host.name << "] Menutup koneksi HTTP.\n";
    host.tcpCloseConnection(key);
}

void HTTPClient::get(Host& host, const std::string& url) {
    ParsedUrl parsed;

    try {
        parsed = parseHttpUrl(url);
    } catch (const std::exception& e) {
        std::cout << "[HTTP:" << host.name << "] URL tidak valid: " << e.what() << "\n";
        return;
    }

    std::string request =
        "GET " + parsed.path + " HTTP/1.1\r\n"
        "Host: " + parsed.hostHeader + "\r\n"
        "Connection: close\r\n"
        "\r\n";

    try {
        MagiSocket client(host, AF_INET, SOCK_STREAM);
        client.connect(parsed.ip, parsed.port);

        std::cout << "[HTTP:" << host.name << "] Mengirim request: GET " << parsed.path << " HTTP/1.1\n";

        client.send(toBytes(request));

        const auto& responseBytes = client.recv(8192);
        std::string response = bytesToString(responseBytes);

        if (response.empty()) {
            std::cout << "[HTTP:" << host.name << "] Tidak ada response HTTP.\n";
        } else {
            std::cout << "[HTTP:" << host.name << "] Response diterima:\n" << response << "\n";
        }

        client.close();
    } catch (const std::exception& e) {
        std::cout << "[HTTP:" << host.name << "] http_get gagal: " << e.what() << "\n";
    }
}

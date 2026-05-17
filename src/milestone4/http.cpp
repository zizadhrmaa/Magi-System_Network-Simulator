#include "milestone4/http.hpp"
#include "milestone4/magi_socket.hpp"
#include "milestone4/dns_server.hpp"
#include "milestone2/ipv4.hpp"
#include <fstream>
#include <iostream>
#include <map>
#include <memory>
#include <sstream>
#include <stdexcept>
#include <string>
#include <vector>

namespace {
struct HttpServerState {
    bool running = false;
    uint16_t port = 80;
    std::string body;
    std::string sourceLabel;
    std::unique_ptr<MagiSocket> listener;
};

std::map<Host*, HttpServerState> httpServers;

struct ParsedUrl {
    std::string host;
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

// Cek apakah string adalah alamat IP (digit + titik), bukan nama domain
bool isIpAddress(const std::string& s) {
    for (char c : s)
        if (!std::isdigit(c) && c != '.') return false;
    return !s.empty();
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
        out.host = hostPort;
    } else {
        out.host = hostPort.substr(0, colonPos);
        out.port = static_cast<uint16_t>(std::stoi(hostPort.substr(colonPos + 1)));
    }

    if (out.host.empty()) {
        throw std::runtime_error("host/IP pada URL kosong");
    }

    if (isIpAddress(out.host)) {
        ipToBytes(out.host);
    }

    out.hostHeader = out.host;
    if (out.port != 80) {
        out.hostHeader += ":" + std::to_string(out.port);
    }

    return out;
}

std::string loadHttpBody(const std::string& filePath) {
    if (filePath.empty()) {
        return "<html><body><h1>Hello from Magi HTTP Server</h1></body></html>";
    }

    std::ifstream input(filePath);
    if (!input) {
        throw std::runtime_error("file HTTP tidak dapat dibuka: " + filePath);
    }

    std::ostringstream content;
    content << input.rdbuf();
    return content.str();
}
}

void HTTPServer::start(Host& host, uint16_t port, const std::string& filePath) {
    auto& state = httpServers[&host];

    if (state.running) {
        std::cout << "[HTTP:" << host.name << "] Server sudah aktif di " << hostIp(host) << ":" << state.port << "\n";
        return;
    }

    try {
        state.listener = std::make_unique<MagiSocket>(host, AF_INET, SOCK_STREAM);
        state.listener->bind(hostIp(host), port);
        state.listener->listen(5);
        state.body = loadHttpBody(filePath);
        state.sourceLabel = filePath.empty() ? "<builtin>" : filePath;

        state.running = true;
        state.port = port;

        std::cout << "[HTTP:" << host.name << "] Server started di " << hostIp(host) << ":" << port
                  << " (source=" << state.sourceLabel << ")\n";
    } catch (const std::exception& e) {
        state.listener.reset();
        state.body.clear();
        state.sourceLabel.clear();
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
    if (it != httpServers.end()) {
        it->second.listener.reset();
        it->second.body.clear();
        it->second.sourceLabel.clear();
    }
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
    if (!stateIt->second.listener) return;

    MagiSocket conn(host, AF_INET, SOCK_STREAM);
    std::string remoteIp;
    uint16_t remotePort = 0;

    try {
        auto accepted = stateIt->second.listener->accept();
        conn = std::move(std::get<0>(accepted));
        remoteIp = std::get<1>(accepted);
        remotePort = std::get<2>(accepted);
    } catch (const std::exception&) {
        return;
    }

    const auto& requestBytes = conn.recv(8192);
    if (requestBytes.empty()) return;
    std::string request = bytesToString(requestBytes);

    if (request.rfind("GET ", 0) != 0) {
        std::cout << "[HTTP:" << host.name << "] Request bukan GET, diabaikan.\n";
        conn.close();
        return;
    }

    std::string requestLine = request.substr(0, request.find("\r\n"));

    std::cout << "[HTTP:" << host.name << "] Request diterima dari "
              << remoteIp << ":" << remotePort << ": " << requestLine << "\n";

    std::string response =
        "HTTP/1.1 200 OK\r\n"
        "Content-Type: text/html; charset=utf-8\r\n"
        "Content-Length: " + std::to_string(stateIt->second.body.size()) + "\r\n"
        "Connection: close\r\n"
        "\r\n" + stateIt->second.body;

    std::cout << "[HTTP:" << host.name << "] Mengirim HTTP/1.1 200 OK\n";
    conn.send(toBytes(response));

    std::cout << "[HTTP:" << host.name << "] Menutup koneksi HTTP.\n";
    conn.close();
}

void HTTPClient::get(Host& host, const std::string& url) {
    ParsedUrl parsed;

    try {
        parsed = parseHttpUrl(url);
    } catch (const std::exception& e) {
        std::cout << "[HTTP:" << host.name << "] URL tidak valid: " << e.what() << "\n";
        return;
    }

    // Jika host pada URL bukan IP, resolve via DNS dulu
    if (!isIpAddress(parsed.host)) {
        std::string domain = parsed.host;
        std::cout << "[HTTP:" << host.name << "] Resolving domain \""
                  << domain << "\" via DNS...\n";

        std::string resolved = DNSServer::resolve(host, host.defaultGateway, domain);
        if (resolved.empty()) {
            std::cout << "[HTTP:" << host.name << "] Resolusi DNS gagal untuk \""
                      << domain << "\".\n";
            return;
        }
        parsed.host = resolved;
        std::cout << "[HTTP:" << host.name << "] Domain \"" << domain
                  << "\" resolved ke " << resolved << "\n";
    }

    std::string request =
        "GET " + parsed.path + " HTTP/1.1\r\n"
        "Host: " + parsed.hostHeader + "\r\n"
        "Connection: close\r\n"
        "\r\n";

    try {
        MagiSocket client(host, AF_INET, SOCK_STREAM);
        client.connect(parsed.host, parsed.port);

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

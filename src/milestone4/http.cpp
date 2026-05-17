#include "milestone4/http.hpp"
#include "milestone4/magi_socket.hpp"
#include "milestone4/dns_server.hpp"
#include "milestone2/ipv4.hpp"
#include <cctype>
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

struct HttpRequestLine {
    std::string method;
    std::string path;
    std::string version;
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

bool isIpAddress(const std::string& s) {
    bool hasDigit = false;
    for (char c : s) {
        if (std::isdigit(static_cast<unsigned char>(c))) hasDigit = true;
        else if (c != '.') return false;
    }
    return hasDigit;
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
        std::string portText = hostPort.substr(colonPos + 1);
        if (portText.empty()) throw std::runtime_error("port pada URL kosong");
        size_t parsed = 0;
        int port = std::stoi(portText, &parsed);
        if (parsed != portText.size() || port <= 0 || port > 65535)
            throw std::runtime_error("port pada URL tidak valid");
        out.port = static_cast<uint16_t>(port);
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

HttpRequestLine parseRequestLine(const std::string& request) {
    auto lineEnd = request.find("\r\n");
    std::string line = lineEnd == std::string::npos ? request : request.substr(0, lineEnd);
    std::istringstream iss(line);
    HttpRequestLine parsed;
    iss >> parsed.method >> parsed.path >> parsed.version;
    if (parsed.method.empty() || parsed.path.empty() || parsed.version.empty()) {
        throw std::runtime_error("request line tidak lengkap");
    }
    if (parsed.path.empty() || parsed.path[0] != '/') {
        throw std::runtime_error("path request harus diawali '/'");
    }
    return parsed;
}

std::string statusText(int statusCode) {
    switch (statusCode) {
        case 200: return "OK";
        case 400: return "Bad Request";
        case 404: return "Not Found";
        case 405: return "Method Not Allowed";
        default:  return "Error";
    }
}

std::string htmlErrorBody(int statusCode, const std::string& detail) {
    return "<html><body><h1>" + std::to_string(statusCode) + " " + statusText(statusCode) +
           "</h1><p>" + detail + "</p></body></html>";
}

std::string buildResponse(int statusCode, const std::string& body) {
    return "HTTP/1.1 " + std::to_string(statusCode) + " " + statusText(statusCode) + "\r\n"
           "Content-Type: text/html; charset=utf-8\r\n"
           "Content-Length: " + std::to_string(body.size()) + "\r\n"
           "Connection: close\r\n"
           "\r\n" + body;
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
        state.running = false;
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
    if (requestBytes.empty()) {
        std::cout << "[HTTP:" << host.name << "] Request kosong, koneksi ditutup.\n";
        conn.close();
        return;
    }

    std::string request = bytesToString(requestBytes);
    HttpRequestLine req;
    int status = 200;
    std::string body;

    try {
        req = parseRequestLine(request);
        std::cout << "[HTTP:" << host.name << "] Request diterima dari "
                  << remoteIp << ":" << remotePort << ": "
                  << req.method << " " << req.path << " " << req.version << "\n";

        if (req.method != "GET") {
            status = 405;
            body = htmlErrorBody(status, "Metode " + req.method + " belum didukung.");
        } else if (req.path != "/" && req.path != "/index.html") {
            status = 404;
            body = htmlErrorBody(status, "Path " + req.path + " tidak ditemukan.");
        } else {
            status = 200;
            body = stateIt->second.body;
        }
    } catch (const std::exception& e) {
        status = 400;
        body = htmlErrorBody(status, e.what());
        std::cout << "[HTTP:" << host.name << "] Request rusak: " << e.what() << "\n";
    }

    std::cout << "[HTTP:" << host.name << "] Mengirim HTTP/1.1 "
              << status << " " << statusText(status) << "\n";
    conn.send(toBytes(buildResponse(status, body)));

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

        std::cout << "[HTTP:" << host.name << "] Mengirim request: GET "
                  << parsed.path << " HTTP/1.1\n";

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

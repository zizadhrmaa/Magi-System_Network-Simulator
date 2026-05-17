#pragma once
#include "milestone1/host.hpp"
#include <cstdint>
#include <string>

class HTTPServer
{
public:
    explicit HTTPServer(Host& host);
    static void start(Host& host, uint16_t port = 80, const std::string& filePath = "");
    static void stop(Host& host);
    static bool isRunning(const Host& host);
    static void handleTCPData(Host& host, const Host::TCPConnectionKey& key);
};

class HTTPClient
{
public:
    static void get(Host& host, const std::string& url);
};

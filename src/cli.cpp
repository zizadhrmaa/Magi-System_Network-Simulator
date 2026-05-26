#include "cli.hpp"
#include "milestone0/simulator.hpp"
#include "milestone0/node.hpp"
#include "milestone1/host.hpp"
#include "milestone1/switch.hpp"
#include "milestone1/router.hpp"
#include "milestone4/dns_server.hpp"
#include "milestone4/dhcp_server.hpp"
#include <iostream>
#include <map>
#include <memory>
#include <sstream>
#include <algorithm>
#include <stdexcept>

// Global DNS server registry
static std::map<std::string, std::unique_ptr<DNSServer>> g_dnsServers;
// Global DHCP server registry
static std::map<std::string, std::unique_ptr<DHCPServer>> g_dhcpServers;

void CLI::printBanner() const {
    std::cout << R"(
  __  __    _    ____ ___
 |  \/  |  / \  / ___|_ _|
 | |\/| | / _ \| |  _ | |
 | |  | |/ ___ \ |_| || |
 |_|  |_/_/   \_\____|___|
  OSI Layer Network Simulator
  Ketik 'help' untuk daftar perintah.
)";
}

void CLI::run() {
    printBanner();
    std::string line;
    while (running_) {
        std::cout << "Magi> " << std::flush;
        if (!std::getline(std::cin, line)) { std::cout << "\n"; break; }
        size_t start = line.find_first_not_of(" \t\r\n");
        size_t end   = line.find_last_not_of(" \t\r\n");
        if (start == std::string::npos) continue;
        line = line.substr(start, end - start + 1);
        processCommand(line);
        if (!running_) break;
        Simulator::getInstance().tickRip(false);
    }
    std::cout << "[Magi] Simulator dimatikan. God's in his heaven...\n";
}

std::vector<std::string> CLI::tokenize(const std::string& line) const {
    std::vector<std::string> tokens;
    std::istringstream iss(line);
    std::string tok;
    while (iss >> tok) tokens.push_back(tok);
    return tokens;
}

void CLI::processCommand(const std::string& line) {
    auto args = tokenize(line);
    if (args.empty()) return;

    std::string cmd = args[0];
    std::transform(cmd.begin(), cmd.end(), cmd.begin(), ::tolower);

    if      (cmd == "create")               { cmdCreate(args);   return; }
    else if (cmd == "link")                 { cmdLink(args);     return; }
    else if (cmd == "unlink")               { cmdUnlink(args);   return; }
    else if (cmd == "topology")             { cmdTopology(args); return; }
    else if (cmd == "visualize")            { cmdVisualize(args); return; }
    else if (cmd == "save")                 { cmdSave(args);     return; }
    else if (cmd == "load")                 { cmdLoad(args);     return; }
    else if (cmd == "help" || cmd == "?")   { cmdHelp();         return; }
    else if (cmd == "exit" || cmd == "quit"){ running_ = false;  return; }

    static const std::vector<std::string> nodeSubcmds = {
        "ping", "traceroute", "tcp_listen", "tcp_connect", "tcp_close", "http_get", "http_server",
        "dhcp_discover", "dhcp_configure", "dhcp_leases",
        "dns_add", "dns_records", "dns_serve", "route", "mac", "arp", "acl", "nat", "rip"
    };

    auto& nodes = Simulator::getInstance().nodes;
    auto nodeIt = nodes.find(args[0]);
    bool isKnownNode = (nodeIt != nodes.end());

    if (args.size() >= 2) {
        std::string subcmd = args[1];
        std::transform(subcmd.begin(), subcmd.end(), subcmd.begin(), ::tolower);
        bool isNodeSubcmd = std::find(nodeSubcmds.begin(), nodeSubcmds.end(), subcmd)
                            != nodeSubcmds.end();

        if (isKnownNode) {
            auto& node = nodeIt->second;

            if (node->type == NodeType::HOST) {
                auto host = std::dynamic_pointer_cast<Host>(node);
                if (!host) { std::cout << "Error: node bukan Host.\n"; return; }
                if (subcmd == "ping") {
                    if (args.size() < 3) { std::cout << "Penggunaan: <host> ping <ip> [payload_bytes]\n"; return; }
                    size_t payloadSize = 4;
                    if (args.size() >= 4) {
                        try {
                            size_t parsed = 0;
                            unsigned long val = std::stoul(args[3], &parsed);
                            if (parsed != args[3].size()) throw std::runtime_error("bad");
                            payloadSize = static_cast<size_t>(val);
                        } catch (...) {
                            std::cout << "Error: payload_bytes harus angka non-negatif.\n";
                            return;
                        }
                    }
                    host->ping(args[2], payloadSize);
                } else if (subcmd == "traceroute") {
                    if (args.size() < 3) { std::cout << "Penggunaan: <host> traceroute <ip>\n"; return; }
                    host->traceroute(args[2]);
                } else if (subcmd == "arp") {
                    host->showArpCache();
                } else if (subcmd == "tcp_connect") {
                    if (args.size() < 4) { std::cout << "Penggunaan: <host> tcp_connect <ip> <port>\n"; return; }
                    try {
                        uint16_t port = uint16_t(std::stoi(args[3]));
                        host->tcpConnect(args[2], port);
                    } catch (...) {
                        std::cout << "Error: port harus angka valid.\n";
                    }
                } else if (subcmd == "tcp_close") {
                    if (args.size() < 3) { std::cout << "Penggunaan: <host> tcp_close <local_port>\n"; return; }
                    try {
                        uint16_t port = uint16_t(std::stoi(args[2]));
                        host->tcpClose(port);
                    } catch (...) {
                        std::cout << "Error: port harus angka valid.\n";
                    }
                } else if (subcmd == "tcp_listen") {
                    if (args.size() < 3) { std::cout << "Penggunaan: <host> tcp_listen <port>\n"; return; }
                    try {
                        uint16_t port = uint16_t(std::stoi(args[2]));
                        host->tcpListen(port);
                    } catch (...) {
                        std::cout << "Error: port harus angka valid.\n";
                    }
                } else if (subcmd == "http_get") {
                    if (args.size() < 3) {
                        std::cout << "Penggunaan: <host> http_get <url>\n";
                        return;
                    }

                    host->httpGet(args[2]);

                } else if (subcmd == "dns_add") {
                    if (args.size() < 4) {
                        std::cout << "Penggunaan: <host> dns_add <domain> <ip>\n";
                        return;
                    }
                    auto& srv = g_dnsServers[host->name];
                    if (!srv) srv = std::make_unique<DNSServer>(*host);
                    srv->addRecord(args[2], args[3]);

                } else if (subcmd == "dns_records") {
                    auto it = g_dnsServers.find(host->name);
                    if (it == g_dnsServers.end() || !it->second) {
                        std::cout << "[DNS] Tidak ada DNS server aktif di " << host->name << ".\n";
                    } else {
                        it->second->showRecords();
                    }

                } else if (subcmd == "dns_serve") {
                    auto& srv = g_dnsServers[host->name];
                    if (!srv) srv = std::make_unique<DNSServer>(*host);
                    srv->serveOnce();

                } else if (subcmd == "http_server") {
                    if (args.size() < 3) {
                        std::cout << "Penggunaan: <host> http_server <start|stop>\n";
                        return;
                    }

                    std::string action = args[2];
                    std::transform(action.begin(), action.end(), action.begin(), ::tolower);

                    if (action == "start") {
                        std::string filePath = args.size() >= 4 ? args[3] : "";
                        host->httpServerStart(filePath);
                    } else if (action == "stop") {
                        host->httpServerStop();
                    } else {
                        std::cout << "Penggunaan: <host> http_server <start|stop>\n";
                    }
                } else if (subcmd == "dhcp_discover") {
                    std::string requestedServerIp = args.size() >= 3 ? args[2] : "";
                    DHCPServer* srv = nullptr;

                    for (auto& [name, node] : Simulator::getInstance().nodes) {
                        if (node->type == NodeType::HOST) {
                            auto h = std::dynamic_pointer_cast<Host>(node);
                            auto it = g_dhcpServers.find(name);
                            if (!h || it == g_dhcpServers.end() || !it->second) continue;

                            if (!requestedServerIp.empty()) {
                                if (ipFromCidr(h->ipAddress) == requestedServerIp) {
                                    srv = it->second.get();
                                    requestedServerIp = ipFromCidr(h->ipAddress);
                                    break;
                                }
                            } else {
                                srv = it->second.get();
                                requestedServerIp = ipFromCidr(h->ipAddress);
                                break;
                            }
                        }
                    }

                    if (!srv) {
                        if (requestedServerIp.empty()) {
                            std::cout << "[DHCP] Tidak ada DHCP server aktif. Gunakan: <server> dhcp_configure ... terlebih dahulu.\n";
                        } else {
                            std::cout << "[DHCP] Tidak ada DHCP server aktif di " << requestedServerIp
                                      << ". Gunakan: <server> dhcp_configure ... terlebih dahulu.\n";
                        }
                        return;
                    }
                    DHCPClient::discover(*host, requestedServerIp, srv);

                } else if (subcmd == "dhcp_configure") {
                    // Konfigurasi DHCP server di host ini
                    // Penggunaan: <host> dhcp_configure <pool_start> <pool_end> <mask> <gateway>
                    if (args.size() < 6) {
                        std::cout << "Penggunaan: <host> dhcp_configure <pool_start> <pool_end> <mask> <gateway>\n";
                        return;
                    }
                    auto& srv = g_dhcpServers[host->name];
                    if (!srv) srv = std::make_unique<DHCPServer>(*host);
                    std::string dns = args.size() >= 7 ? args[6] : "";
                    srv->configure(args[2], args[3], args[4], args[5], dns);

                } else if (subcmd == "dhcp_leases") {
                    // Tampilkan lease table DHCP server di host ini
                    auto it = g_dhcpServers.find(host->name);
                    if (it == g_dhcpServers.end() || !it->second) {
                        std::cout << "[DHCP] Tidak ada DHCP server aktif di " << host->name << ".\n";
                    } else {
                        it->second->showLeases();
                    }
                } else {
                    std::cout << "Error: subperintah '" << subcmd << "' tidak dikenal untuk host.\n";
                }

            } else if (node->type == NodeType::SWITCH) {
                auto sw = std::dynamic_pointer_cast<Switch>(node);
                if (!sw) { std::cout << "Error: node bukan Switch.\n"; return; }
                if (subcmd == "mac") sw->showMacTable();
                else std::cout << "Error: subperintah '" << subcmd << "' tidak dikenal untuk switch.\n";

            } else if (node->type == NodeType::ROUTER) {
                auto router = std::dynamic_pointer_cast<Router>(node);
                if (!router) { std::cout << "Error: node bukan Router.\n"; return; }
                if      (subcmd == "route") router->showRoutingTable();
                else if (subcmd == "arp")   router->showArpCache();
                else if (subcmd == "acl") {
                    if (args.size() == 2 || (args.size() >= 3 && args[2] == "show")) {
                        router->showAclRules();
                    } else if (args.size() >= 3 && args[2] == "clear") {
                        router->clearAclRules();
                    } else if (args.size() >= 7 && args[2] == "add") {
                        std::string srcPort = args.size() >= 8 ? args[7] : "any";
                        std::string dstPort = args.size() >= 9 ? args[8] : "any";
                        router->addAclRule(args[3], args[4], args[5], args[6], srcPort, dstPort);
                    } else {
                        std::cout << "Penggunaan:\n"
                                  << "  <router> acl\n"
                                  << "  <router> acl show\n"
                                  << "  <router> acl clear\n"
                                  << "  <router> acl add <permit|deny> <any|icmp|tcp|udp> <src|any> <dst|any> [src_port|any] [dst_port|any]\n";
                    }
                } else if (subcmd == "nat") {
                    if (args.size() == 2 || (args.size() >= 3 && args[2] == "show")) {
                        router->showNat();
                    } else if (args.size() >= 3 && args[2] == "disable") {
                        router->disableNat();
                    } else if (args.size() >= 5 && args[2] == "enable") {
                        try {
                            size_t p1 = 0, p2 = 0;
                            int insidePort = std::stoi(args[3], &p1);
                            int outsidePort = std::stoi(args[4], &p2);
                            if (p1 != args[3].size() || p2 != args[4].size()) throw std::invalid_argument("port");
                            std::string publicIp = args.size() >= 6 ? args[5] : "";
                            router->configureNat(insidePort, outsidePort, publicIp);
                        } catch (...) {
                            std::cout << "Penggunaan: <router> nat enable <inside_port> <outside_port> [public_ip]\n";
                        }
                    } else {
                        std::cout << "Penggunaan:\n"
                                  << "  <router> nat\n"
                                  << "  <router> nat show\n"
                                  << "  <router> nat enable <inside_port> <outside_port> [public_ip]\n"
                                  << "  <router> nat disable\n";
                    }
                } else if (subcmd == "rip") {
                    if (args.size() == 2 || (args.size() >= 3 && args[2] == "show")) {
                        router->showRip();
                    } else if (args.size() >= 3 && args[2] == "enable") {
                        int interval = 3;
                        if (args.size() >= 4) {
                            try {
                                size_t p = 0;
                                interval = std::stoi(args[3], &p);
                                if (p != args[3].size()) throw std::invalid_argument("interval");
                            } catch (...) {
                                std::cout << "Penggunaan: <router> rip enable [interval_interaksi]\n";
                                return;
                            }
                        }
                        router->enableRip(interval);
                        Simulator::getInstance().tickRip(true);
                    } else if (args.size() >= 3 && args[2] == "disable") {
                        router->disableRip();
                    } else if (args.size() >= 3 && args[2] == "step") {
                        Simulator::getInstance().runRipRound(true);
                    } else {
                        std::cout << "Penggunaan:\n"
                                  << "  <router> rip\n"
                                  << "  <router> rip show\n"
                                  << "  <router> rip enable [interval_interaksi]\n"
                                  << "  <router> rip step\n"
                                  << "  <router> rip disable\n";
                    }
                }
                else std::cout << "Error: subperintah '" << subcmd << "' tidak dikenal untuk router.\n";
            }
            return;
        }

        if (isNodeSubcmd) {
            std::cout << "Error: Node '" << args[0] << "' tidak ditemukan.\n"
                      << "       Gunakan 'topology' untuk melihat daftar node aktif.\n";
            return;
        }
    }

    if (isKnownNode) {
        std::cout << "Error: Perintah tidak lengkap untuk node '" << args[0] << "'.\n"
                  << "       Contoh: " << args[0] << " ping <ip>\n";
        return;
    }

    std::cout << "Error: Perintah tidak dikenal '" << args[0]
              << "'. Ketik 'help' untuk daftar perintah.\n";
}

void CLI::cmdCreate(const std::vector<std::string>& args) {
    if (args.size() < 3) { std::cout << "Penggunaan: create <host|switch|router> <nama>\n"; return; }
    Simulator::getInstance().createNode(args[1], args[2]);
}

void CLI::cmdLink(const std::vector<std::string>& args) {
    if (args.size() < 3) { std::cout << "Penggunaan: link <dev1>[:<port>] <dev2>[:<port>] [delay_ms] [mtu]\n"; return; }
    int delay = 0;
    int mtu = DEFAULT_LINK_MTU;
    if (args.size() >= 4) {
        try {
            size_t parsed = 0;
            delay = std::stoi(args[3], &parsed);
            if (parsed != args[3].size()) {
                std::cout << "Error: delay_ms harus angka bulat non-negatif.\n";
                return;
            }
        } catch (...) {
            std::cout << "Error: delay_ms harus angka bulat non-negatif.\n";
            return;
        }
        if (delay < 0) {
            std::cout << "Error: delay_ms tidak boleh negatif.\n";
            return;
        }
    }
    if (args.size() >= 5) {
        try {
            size_t parsed = 0;
            mtu = std::stoi(args[4], &parsed);
            if (parsed != args[4].size()) {
                std::cout << "Error: mtu harus angka bulat minimal 28.\n";
                return;
            }
        } catch (...) {
            std::cout << "Error: mtu harus angka bulat minimal 28.\n";
            return;
        }
        if (mtu < 28) {
            std::cout << "Error: mtu harus minimal 28 byte.\n";
            return;
        }
    }
    Simulator::getInstance().linkDevices(args[1], args[2], delay, mtu);
}

void CLI::cmdUnlink(const std::vector<std::string>& args) {
    if (args.size() < 3) { std::cout << "Penggunaan: unlink <dev1>[:<port>] <dev2>[:<port>]\n"; return; }
    Simulator::getInstance().unlinkDevices(args[1], args[2]);
}

void CLI::cmdTopology(const std::vector<std::string>& args) {
    (void)args;
    Simulator::getInstance().printTopology();
}

void CLI::cmdVisualize(const std::vector<std::string>& args) {
    Simulator::getInstance().visualize(args.size() >= 2 ? args[1] : "topology.dot");
}

void CLI::cmdSave(const std::vector<std::string>& args) {
    Simulator::getInstance().save(args.size() >= 2 ? args[1] : "topology.json");
}

void CLI::cmdLoad(const std::vector<std::string>& args) {
    Simulator::getInstance().load(args.size() >= 2 ? args[1] : "topology.json");
}

void CLI::cmdHelp() {
    std::cout << R"(
=== Perintah Magi System ===

Manajemen Topologi (Milestone 0):
  create <host|switch|router> <nama>
  link   <dev1>[:<port>] <dev2>[:<port>] [delay_ms] [mtu]
  unlink <dev1>[:<port>] <dev2>[:<port>]
  topology
  visualize [file.svg|file.dot]
  save   [file.json]
  load   [file.json]

Milestone 1 — Data Link Layer:
  <host>   ping <ip> [payload_bytes]
  <host>   arp
  <switch> mac

Milestone 2 — Network Layer:
  <host>   traceroute <ip>
  <router> route
  <router> arp
  <router> acl
  <router> acl add <permit|deny> <any|icmp|tcp|udp> <src|any> <dst|any> [src_port|any] [dst_port|any]
  <router> acl clear
  <router> nat
  <router> nat enable <inside_port> <outside_port> [public_ip]
  <router> nat disable
  <router> rip
  <router> rip enable [interval_interaksi]
  <router> rip step
  <router> rip disable

Milestone 3 — Transport Layer:
  <host>   tcp_listen <port>
  <host>   tcp_connect <ip> <port>
  <host>   tcp_close <local_port>

Milestone 4 — Socket API & Application Layer:
  <host>   http_server start [file]
  <host>   http_server stop
  <host>   http_get <url>
  <host>   dns_add <domain> <ip>
  <host>   dns_records
  <host>   dns_serve
  <host>   dhcp_configure <pool_start> <pool_end> <mask> <gateway> [dns]
  <host>   dhcp_discover [server_ip]
  <host>   dhcp_leases

Milestone 5 Bonus:
  visualize [file.svg|file.dot]
  <router> acl / acl show / acl clear
  <router> acl add deny tcp any 10.0.0.5 any 80
  <router> acl add deny icmp 192.168.1.0/24 10.0.0.0/8
  <router> nat enable 1 2 203.0.113.1
  <router> rip enable 3
  <router> rip step
  link H1 SW1:1 0 68       # contoh MTU kecil untuk IP fragmentation

Umum:
  help / ?
  exit / quit
)";
}

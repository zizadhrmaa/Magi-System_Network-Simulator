#include "cli.hpp"
#include "milestone0/simulator.hpp"
#include "milestone0/node.hpp"
#include <iostream>
#include <sstream>
#include <algorithm>

void CLI::printBanner() const {
    std::cout << R"(
  __  __    _    ____ ___ 
 |  \/  |  / \  / ___|_ _|
 | |\/| | / _ \| |  _ | | 
 | |  | |/ ___ \ |_| || | 
 |_|  |_/_/   \_\____|___|
  OSI Layer Network Simulator
  Milestone 0 — Fondasi Simulasi
  Ketik 'help' untuk daftar perintah.
)";
}

void CLI::run() {
    printBanner();
    std::string line;

    while (running_) {
        std::cout << "Magi> " << std::flush;

        if (!std::getline(std::cin, line)) {
            std::cout << "\n";
            break;
        }

        size_t start = line.find_first_not_of(" \t\r\n");
        size_t end   = line.find_last_not_of(" \t\r\n");
        if (start == std::string::npos) continue;  
        line = line.substr(start, end - start + 1);

        processCommand(line);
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

    if      (cmd == "create")              { cmdCreate(args);   return; }
    else if (cmd == "link")                { cmdLink(args);     return; }
    else if (cmd == "unlink")              { cmdUnlink(args);   return; }
    else if (cmd == "topology")            { cmdTopology(args); return; }
    else if (cmd == "save")                { cmdSave(args);     return; }
    else if (cmd == "load")                { cmdLoad(args);     return; }
    else if (cmd == "help" || cmd == "?")  { cmdHelp();         return; }
    else if (cmd == "exit" || cmd == "quit") { running_ = false; return; }

    static const std::vector<std::string> nodeSubcmds = {
        "ping", "traceroute", "tcp_connect",
        "http_get", "http_server", "http_server",
        "dhcp_discover", "route", "mac", "arp"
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
            if (subcmd == "ping" || subcmd == "traceroute" || subcmd == "tcp_connect" ||
                subcmd == "http_get" || subcmd == "http_server" || subcmd == "dhcp_discover") {
                std::cout << "[Stub] '" << args[0] << " " << subcmd
                          << "' akan tersedia di Milestone 1+.\n";
            } else if (subcmd == "route") {
                if (node->type == NodeType::ROUTER)
                    std::cout << "[Stub] '<router> route' tersedia di Milestone 2+.\n";
                else
                    std::cout << "Error: Perintah 'route' hanya untuk router.\n";
            } else if (subcmd == "mac") {
                if (node->type == NodeType::SWITCH)
                    std::cout << "[Stub] '<switch> mac' tersedia di Milestone 1+.\n";
                else
                    std::cout << "Error: Perintah 'mac' hanya untuk switch.\n";
            } else if (subcmd == "arp") {
                if (node->type == NodeType::HOST || node->type == NodeType::ROUTER)
                    std::cout << "[Stub] '<host|router> arp' tersedia di Milestone 2+.\n";
                else
                    std::cout << "Error: Perintah 'arp' hanya untuk host atau router.\n";
            } else {
                std::cout << "Error: Subperintah '" << subcmd
                          << "' tidak dikenal untuk node '" << args[0] << "'.\n"
                          << "       Ketik 'help' untuk daftar perintah.\n";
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
                  << "       Contoh: " << args[0] << " ping <ip>\n"
                  << "       Ketik 'help' untuk daftar perintah.\n";
        return;
    }

    std::cout << "Error: Perintah tidak dikenal '" << args[0]
              << "'. Ketik 'help' untuk daftar perintah.\n";
}

void CLI::cmdCreate(const std::vector<std::string>& args) {
    if (args.size() < 3) {
        std::cout << "Penggunaan: create <host|switch|router> <nama>\n";
        return;
    }
    Simulator::getInstance().createNode(args[1], args[2]);
}

void CLI::cmdLink(const std::vector<std::string>& args) {
    if (args.size() < 3) {
        std::cout << "Penggunaan: link <dev1>[:<port>] <dev2>[:<port>] [delay_ms]\n";
        return;
    }
    int delay = 0;
    if (args.size() >= 4) {
        try {
            delay = std::stoi(args[3]);
        } catch (...) {
            std::cout << "Error: delay_ms harus berupa angka.\n";
            return;
        }
    }
    Simulator::getInstance().linkDevices(args[1], args[2], delay);
}

void CLI::cmdUnlink(const std::vector<std::string>& args) {
    if (args.size() < 3) {
        std::cout << "Penggunaan: unlink <dev1>[:<port>] <dev2>[:<port>]\n";
        return;
    }
    Simulator::getInstance().unlinkDevices(args[1], args[2]);
}

void CLI::cmdTopology(const std::vector<std::string>& args) {
    (void)args;
    Simulator::getInstance().printTopology();
}

void CLI::cmdSave(const std::vector<std::string>& args) {
    std::string filename = (args.size() >= 2) ? args[1] : "topology.json";
    Simulator::getInstance().save(filename);
}

void CLI::cmdLoad(const std::vector<std::string>& args) {
    std::string filename = (args.size() >= 2) ? args[1] : "topology.json";
    Simulator::getInstance().load(filename);
}

void CLI::cmdHelp() {
    std::cout << R"(
=== Perintah Magi System ===

Milestone 0 (Fondasi):
  create <host|switch|router> <nama>       Buat node baru
  link   <dev1>[:<port>] <dev2>[:<port>] [delay_ms]
                                            Sambungkan dua interface
  unlink <dev1>[:<port>] <dev2>[:<port>]   Putuskan sambungan
  topology                                  Tampilkan topologi aktif
  save   [nama_file.json]                   Simpan topologi ke JSON
  load   [nama_file.json]                   Muat topologi dari JSON

Milestone 1+ (belum diimplementasikan):
  <host> ping <ip>                          Kirim ICMP Echo Request
  <host> traceroute <ip>                    Lacak rute hop-by-hop
  <host> tcp_connect <ip> <port>            TCP Handshake
  <host> http_get <url>                     HTTP GET request
  <host> http_server start [file]           Jalankan web server
  <host> dhcp_discover                      Minta alokasi IP
  <router> route                            Tampilkan routing table
  <switch> mac                              Tampilkan MAC table
  <host|router> arp                         Tampilkan ARP cache

  exit / quit                               Keluar dari simulator

Contoh:
  create host H1
  create switch SW1
  create router R1
  link H1 SW1:1 10
  link SW1:24 R1:1 5
  topology
  save mynet.json
  load mynet.json
)";
}

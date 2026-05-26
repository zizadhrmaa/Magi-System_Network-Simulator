#include "milestone0/simulator.hpp"
#include "milestone0/interface.hpp"
#include "milestone1/host.hpp"
#include "milestone1/switch.hpp"
#include "milestone1/router.hpp"
#include "milestone4/magi_socket.hpp"
#include "json_minimal.hpp"

#include <iostream>
#include <fstream>
#include <sstream>
#include <algorithm>
#include <stdexcept>
#include <cctype>
#include <limits>
#include <queue>
#include <set>
#include <cstdint>
#include <cmath>

Simulator& Simulator::getInstance() {
    static Simulator instance;
    return instance;
}

std::optional<Simulator::Endpoint> Simulator::parseEndpoint(const std::string& ep) const {
    if (ep.empty()) {
        std::cout << "Error: Endpoint kosong.\n";
        return std::nullopt;
    }

    auto pos = ep.find(':');
    if (pos == std::string::npos) {
        return Endpoint{ep, -1, false};
    }

    if (ep.find(':', pos + 1) != std::string::npos) {
        std::cout << "Error: Format endpoint tidak valid dalam '" << ep << "'.\n";
        return std::nullopt;
    }

    std::string nodeName = ep.substr(0, pos);
    std::string portText = ep.substr(pos + 1);
    if (nodeName.empty() || portText.empty()) {
        std::cout << "Error: Format endpoint tidak valid dalam '" << ep << "'.\n";
        return std::nullopt;
    }

    for (char ch : portText) {
        if (!std::isdigit(static_cast<unsigned char>(ch))) {
            std::cout << "Error: Format port tidak valid dalam '" << ep
                      << "'. Port harus bilangan bulat positif.\n";
            return std::nullopt;
        }
    }

    long long parsed = 0;
    try {
        parsed = std::stoll(portText);
    } catch (...) {
        std::cout << "Error: Format port tidak valid dalam '" << ep << "'.\n";
        return std::nullopt;
    }
    if (parsed <= 0 || parsed > std::numeric_limits<int>::max()) {
        std::cout << "Error: Port pada '" << ep << "' harus berada pada rentang 1.."
                  << std::numeric_limits<int>::max() << ".\n";
        return std::nullopt;
    }

    return Endpoint{nodeName, static_cast<int>(parsed), true};
}

bool Simulator::validatePortForNode(const std::shared_ptr<Node>& node, int port) const {
    if (!node) return false;
    if (port <= 0) {
        std::cout << "Error: Port harus bilangan bulat positif.\n";
        return false;
    }
    if (node->type == NodeType::HOST && port != 1) {
        std::cout << "Error: Host '" << node->name
                  << "' hanya mendukung Port1 pada simulator ini.\n";
        return false;
    }
    if (node->type == NodeType::SWITCH && node->numPorts > 0 && port > node->numPorts) {
        std::cout << "Error: Switch '" << node->name << "' hanya memiliki "
                  << node->numPorts << " port; Port" << port << " tidak valid.\n";
        return false;
    }
    return true;
}

bool Simulator::resolveLinkPort(const std::shared_ptr<Node>& node, const Endpoint& endpoint, int& port) const {
    if (!node) return false;
    if (endpoint.hasExplicitPort) {
        port = endpoint.port;
    } else if (node->type == NodeType::HOST) {
        port = 1;
    } else {
        port = node->getNextPort();
    }
    return validatePortForNode(node, port);
}

bool Simulator::resolveUnlinkPort(const std::shared_ptr<Node>& node, const Endpoint& endpoint, int& port) const {
    if (!node) return false;
    if (endpoint.hasExplicitPort) {
        port = endpoint.port;
        return validatePortForNode(node, port);
    }
    port = (node->type == NodeType::HOST) ? 1 : -1;
    return true;
}

std::shared_ptr<Node> Simulator::createNode(const std::string& typeStr,
                                            const std::string& name) {
    if (nodes.count(name)) {
        std::cout << "Error: Node '" << name << "' sudah ada.\n";
        return nullptr;
    }

    std::shared_ptr<Node> node;
    if      (typeStr == "host")   node = std::make_shared<Host>(name);
    else if (typeStr == "switch") node = std::make_shared<Switch>(name);
    else if (typeStr == "router") node = std::make_shared<Router>(name);
    else {
        std::cout << "Error: Tipe tidak valid '" << typeStr
                  << "'. Gunakan: host | switch | router\n";
        return nullptr;
    }

    nodes[name] = node;
    std::cout << "[Simulator] Node " << typeStr << " '" << name << "' berhasil dibuat.\n";
    return node;
}

std::shared_ptr<Node> Simulator::getNode(const std::string& name) const {
    auto it = nodes.find(name);
    if (it == nodes.end()) {
        std::cout << "Error: Node '" << name << "' tidak ditemukan.\n";
        return nullptr;
    }
    return it->second;
}

bool Simulator::linkDevices(const std::string& ep1, const std::string& ep2, int delayMs, int mtu) {
    if (delayMs < 0) {
        std::cout << "Error: delay_ms tidak boleh negatif.\n";
        return false;
    }
    if (mtu < 28) {
        std::cout << "Error: mtu harus minimal 28 byte untuk membawa IPv4 fragment.\n";
        return false;
    }

    auto parsed1 = parseEndpoint(ep1);
    auto parsed2 = parseEndpoint(ep2);
    if (!parsed1 || !parsed2) return false;

    auto node1 = getNode(parsed1->nodeName);
    auto node2 = getNode(parsed2->nodeName);
    if (!node1 || !node2) return false;

    const std::string& name1 = parsed1->nodeName;
    const std::string& name2 = parsed2->nodeName;

    int port1 = -1;
    int port2 = -1;
    if (!resolveLinkPort(node1, *parsed1, port1)) return false;
    if (!resolveLinkPort(node2, *parsed2, port2)) return false;

    if (node1->isPortConnected(port1)) {
        std::cout << "Error: " << name1 << ":Port" << port1 << " sudah terhubung.\n";
        return false;
    }
    if (node2->isPortConnected(port2)) {
        std::cout << "Error: " << name2 << ":Port" << port2 << " sudah terhubung.\n";
        return false;
    }

    auto iface1 = node1->getOrCreateInterface(port1);
    auto iface2 = node2->getOrCreateInterface(port2);

    auto link = std::make_shared<Link>(iface1.get(), iface2.get(), delayMs, mtu);
    links.push_back(link);

    std::cout << "[Simulator] Link dibuat: "
              << name1 << ":Port" << port1
              << " (" << iface1->macAddress << ")"
              << " <--" << delayMs << "ms, MTU " << mtu << "--> "
              << name2 << ":Port" << port2
              << " (" << iface2->macAddress << ")\n";
    return true;
}

bool Simulator::unlinkDevices(const std::string& ep1, const std::string& ep2) {
    auto parsed1 = parseEndpoint(ep1);
    auto parsed2 = parseEndpoint(ep2);
    if (!parsed1 || !parsed2) return false;

    auto node1 = getNode(parsed1->nodeName);
    auto node2 = getNode(parsed2->nodeName);
    if (!node1 || !node2) return false;

    int port1 = -1;
    int port2 = -1;
    if (!resolveUnlinkPort(node1, *parsed1, port1)) return false;
    if (!resolveUnlinkPort(node2, *parsed2, port2)) return false;

    const std::string& name1 = parsed1->nodeName;
    const std::string& name2 = parsed2->nodeName;

    for (auto it = links.begin(); it != links.end(); ++it) {
        auto& lk = *it;
        if (!lk->isActive()) continue;

        Interface* a = lk->interfaceA;
        Interface* b = lk->interfaceB;


        auto matches = [&](Interface* x, const std::string& n, int p) {
            auto xn = x->getNode();
            return xn && xn->name == n && (p < 0 || x->portNumber == p);
        };

        bool found = (matches(a, name1, port1) && matches(b, name2, port2))
                  || (matches(a, name2, port2) && matches(b, name1, port1));

        if (found) {
            auto an = a->getNode();
            auto bn = b->getNode();
            std::cout << "[Simulator] Link diputus: "
                      << (an ? an->name : "?") << ":Port" << a->portNumber
                      << " <--> "
                      << (bn ? bn->name : "?") << ":Port" << b->portNumber << "\n";

            if (an && an->type == NodeType::SWITCH)
                if (auto sw = std::dynamic_pointer_cast<Switch>(an))
                    sw->clearPort(a->portNumber);
            if (bn && bn->type == NodeType::SWITCH)
                if (auto sw = std::dynamic_pointer_cast<Switch>(bn))
                    sw->clearPort(b->portNumber);

            if (an && an->type == NodeType::HOST)
                if (auto host = std::dynamic_pointer_cast<Host>(an))
                    host->invalidateArpCache();
            if (bn && bn->type == NodeType::HOST)
                if (auto host = std::dynamic_pointer_cast<Host>(bn))
                    host->invalidateArpCache();

            lk->disconnect();
            links.erase(it);
            return true;
        }
    }

    std::cout << "Error: Tidak ada link antara '"
              << ep1 << "' dan '" << ep2 << "'.\n";
    return false;
}

void Simulator::printTopology() const {
    std::cout << "\n=== Topologi Aktif ===\n";
    std::cout << "Nodes (" << nodes.size() << "):\n";
    for (auto& [name, node] : nodes) {
        std::cout << "  [" << node->typeName() << "] " << name;
        if (!node->ipAddress.empty())
            std::cout << "  IP=" << node->ipAddress
                      << "  GW=" << node->defaultGateway;
        std::cout << "\n";
        for (auto& [port, iface] : node->interfaces) {
            std::cout << "    Port" << port << " MAC=" << iface->macAddress;
            if (!iface->ipAddress.empty())
                std::cout << " IP=" << iface->ipAddress;
            if (iface->isConnected()) {
                Interface* other = iface->link->otherEnd(iface.get());
                auto on = other->getNode();
                std::cout << " --> "
                          << (on ? on->name : "?") << ":Port" << other->portNumber;
            } else {
                std::cout << " (unconnected)";
            }
            std::cout << "\n";
        }
    }

    std::cout << "\nLinks (" << links.size() << "):\n";
    for (auto& lk : links) {
        if (!lk->isActive()) continue;
        Interface* a = lk->interfaceA;
        Interface* b = lk->interfaceB;
        std::cout << "  " << (a->getNode() ? a->getNode()->name : "?") << ":Port" << a->portNumber
                  << " <--" << lk->delayMs << "ms, MTU " << lk->mtu << "--> "
                  << (b->getNode() ? b->getNode()->name : "?") << ":Port" << b->portNumber << "\n";
    }
    std::cout << "======================\n\n";
}

bool Simulator::save(const std::string& filename) const {
    Json root(Json::Object{});
    Json hosts(Json::Array{});
    Json switches(Json::Array{});
    Json routers(Json::Array{});
    Json linksArr(Json::Array{});

    for (auto& [name, node] : nodes) {
        Json n(Json::Object{});
        n["name"] = Json(name);

        if (node->type == NodeType::HOST) {
            n["ip_address"]      = Json(node->ipAddress);
            n["default_gateway"] = Json(node->defaultGateway);
            hosts.push_back(n);

        } else if (node->type == NodeType::SWITCH) {
            n["num_ports"] = Json(node->numPorts);
            Json vlans(Json::Array{});
            for (auto& [port, iface] : node->interfaces) {
                if (!iface->vlanMode.empty()) {
                    Json v(Json::Object{});
                    v["port"] = Json(port);
                    v["mode"] = Json(iface->vlanMode);
                    if (iface->vlanMode == "access")
                        v["vlan_id"] = Json(iface->vlanId);
                    vlans.push_back(v);
                }
            }
            n["vlans"] = vlans;
            switches.push_back(n);

        } else if (node->type == NodeType::ROUTER) {
            Json ifaceArr(Json::Array{});
            auto router = std::dynamic_pointer_cast<Router>(node);

            if (router && !router->l3Interfaces.empty()) {
                for (const auto& l3 : router->l3Interfaces) {
                    Json iv(Json::Object{});
                    iv["port"]       = Json(l3.port);
                    iv["ip_address"] = Json(l3.ipAddress);
                    if (l3.vlanId >= 0)
                        iv["vlan_id"] = Json(l3.vlanId);
                    ifaceArr.push_back(iv);
                }
            } else {
                for (auto& [port, iface] : node->interfaces) {
                    Json iv(Json::Object{});
                    iv["port"]       = Json(port);
                    iv["ip_address"] = Json(iface->ipAddress);
                    ifaceArr.push_back(iv);
                }
            }
            n["interfaces"] = ifaceArr;

            Json rtArr(Json::Array{});
            for (auto& entry : node->routingTable) {
                if (entry.ripDynamic) continue;
                Json re(Json::Object{});
                re["destination"] = Json(entry.destination);
                re["next_hop"]    = Json(entry.nextHop);
                re["interface"]   = Json(entry.interface);
                if (entry.vlanId >= 0)
                    re["vlan_id"] = Json(entry.vlanId);
                rtArr.push_back(re);
            }
            n["routing_table"] = rtArr;

            if (router && !router->aclRules.empty()) {
                Json aclArr(Json::Array{});
                for (const auto& rule : router->aclRules) {
                    Json ar(Json::Object{});
                    ar["action"] = Json(rule.action == Router::AclAction::DENY ? "deny" : "permit");
                    std::string proto = "any";
                    switch (rule.protocol) {
                        case Router::AclProtocol::ICMP: proto = "icmp"; break;
                        case Router::AclProtocol::TCP:  proto = "tcp";  break;
                        case Router::AclProtocol::UDP:  proto = "udp";  break;
                        case Router::AclProtocol::ANY:  proto = "any";  break;
                    }
                    ar["protocol"] = Json(proto);
                    ar["src"] = Json(rule.src);
                    ar["dst"] = Json(rule.dst);
                    if (rule.srcPort >= 0) ar["src_port"] = Json(rule.srcPort);
                    if (rule.dstPort >= 0) ar["dst_port"] = Json(rule.dstPort);
                    aclArr.push_back(ar);
                }
                n["acl_rules"] = aclArr;
            }

            if (router && router->natConfig.enabled) {
                Json nat(Json::Object{});
                nat["enabled"] = Json(true);
                nat["inside_port"] = Json(router->natConfig.insidePort);
                nat["outside_port"] = Json(router->natConfig.outsidePort);
                if (!router->natConfig.publicIp.empty())
                    nat["public_ip"] = Json(router->natConfig.publicIp);
                n["nat"] = nat;
            }

            if (router && router->ripConfig.enabled) {
                Json rip(Json::Object{});
                rip["enabled"] = Json(true);
                rip["interval"] = Json(router->ripConfig.intervalCommands);
                n["rip"] = rip;
            }

            routers.push_back(n);
        }
    }


    for (auto& lk : links) {
        if (!lk->isActive()) continue;
        Interface* a = lk->interfaceA;
        Interface* b = lk->interfaceB;

        Json lj(Json::Object{});
        Json eps(Json::Array{});

        auto epStr = [](Interface* iface) -> std::string {
            auto n = iface->getNode();
            return (n ? n->name : "?") + ":" + std::to_string(iface->portNumber);
        };
        eps.push_back(Json(epStr(a)));
        eps.push_back(Json(epStr(b)));
        lj["endpoints"] = eps;
        lj["delay"]     = Json(lk->delayMs);
        lj["mtu"]       = Json(lk->mtu);
        linksArr.push_back(lj);
    }

    root["hosts"]    = hosts;
    root["switches"] = switches;
    root["routers"]  = routers;
    root["links"]    = linksArr;

    std::ofstream f(filename);
    if (!f) {
        std::cout << "Error: Tidak dapat menulis ke '" << filename << "'\n";
        return false;
    }
    f << root.dump(2);
    std::cout << "[Simulator] Topologi disimpan ke '" << filename << "'\n";
    return true;
}

bool Simulator::visualize(const std::string& filename) const {
    auto lowerExt = [](const std::string& path) {
        auto dot = path.find_last_of('.');
        if (dot == std::string::npos) return std::string{};
        std::string ext = path.substr(dot + 1);
        std::transform(ext.begin(), ext.end(), ext.begin(), [](unsigned char ch) {
            return static_cast<char>(std::tolower(ch));
        });
        return ext;
    };

    auto escapeDot = [](const std::string& value) {
        std::string out;
        for (char ch : value) {
            if (ch == '\n') { out += "\\n"; continue; }
            if (ch == '"' || ch == '\\') out.push_back('\\');
            out.push_back(ch);
        }
        return out;
    };

    auto escapeXml = [](const std::string& value) {
        std::string out;
        for (char ch : value) {
            switch (ch) {
                case '&': out += "&amp;"; break;
                case '<': out += "&lt;"; break;
                case '>': out += "&gt;"; break;
                case '"': out += "&quot;"; break;
                case '\'': out += "&apos;"; break;
                default: out.push_back(ch); break;
            }
        }
        return out;
    };

    auto nodeLabel = [](const std::shared_ptr<Node>& node) {
        std::string label = node->typeName() + "\n" + node->name;
        if (!node->ipAddress.empty()) label += "\n" + node->ipAddress;
        if (node->type == NodeType::ROUTER) {
            auto router = std::dynamic_pointer_cast<Router>(node);
            if (router) {
                for (const auto& l3 : router->l3Interfaces) {
                    label += "\nP" + std::to_string(l3.port);
                    if (l3.vlanId >= 0) label += "." + std::to_string(l3.vlanId);
                    label += " " + l3.ipAddress;
                }
                if (!router->aclRules.empty())
                    label += "\nACL: " + std::to_string(router->aclRules.size()) + " rule(s)";
                if (router->natConfig.enabled)
                    label += "\nNAT: P" + std::to_string(router->natConfig.insidePort)
                           + " -> P" + std::to_string(router->natConfig.outsidePort);
                if (router->ripConfig.enabled)
                    label += "\nRIPv2: on (" + std::to_string(router->ripConfig.intervalCommands) + ")";
            }
        }
        return label;
    };

    const std::string ext = lowerExt(filename);

    if (ext == "svg") {
        std::ofstream f(filename);
        if (!f) {
            std::cout << "Error: Tidak dapat menulis visualisasi ke '" << filename << "'\n";
            return false;
        }

        const double width = 1000.0;
        const double height = 700.0;
        const double cx = width / 2.0;
        const double cy = height / 2.0 + 20.0;
        const double radius = std::max(120.0, std::min(width, height) * 0.33);
        const double pi = 3.14159265358979323846;

        std::map<std::string, std::pair<double, double>> pos;
        const std::size_t n = nodes.size();
        std::size_t idx = 0;
        for (const auto& [name, node] : nodes) {
            double angle = n <= 1 ? -pi / 2.0 : (-pi / 2.0 + 2.0 * pi * double(idx) / double(n));
            pos[name] = {cx + radius * std::cos(angle), cy + radius * std::sin(angle)};
            ++idx;
        }

        f << "<?xml version=\"1.0\" encoding=\"UTF-8\"?>\n";
        f << "<svg xmlns=\"http://www.w3.org/2000/svg\" width=\"" << width
          << "\" height=\"" << height << "\" viewBox=\"0 0 " << width << " " << height << "\">\n";
        f << "  <rect width=\"100%\" height=\"100%\" fill=\"white\"/>\n";
        f << "  <text x=\"" << cx << "\" y=\"36\" text-anchor=\"middle\" "
          << "font-family=\"Arial, sans-serif\" font-size=\"24\" font-weight=\"700\">Magi System Topology</text>\n";
        f << "  <g font-family=\"Arial, sans-serif\">\n";

        for (const auto& lk : links) {
            if (!lk->isActive()) continue;
            Interface* a = lk->interfaceA;
            Interface* b = lk->interfaceB;
            auto an = a && a->getNode() ? a->getNode()->name : "?";
            auto bn = b && b->getNode() ? b->getNode()->name : "?";
            auto pa = pos.count(an) ? pos[an] : std::make_pair(cx, cy);
            auto pb = pos.count(bn) ? pos[bn] : std::make_pair(cx, cy);
            const double mx = (pa.first + pb.first) / 2.0;
            const double my = (pa.second + pb.second) / 2.0;

            f << "    <line x1=\"" << pa.first << "\" y1=\"" << pa.second
              << "\" x2=\"" << pb.first << "\" y2=\"" << pb.second
              << "\" stroke=\"#475569\" stroke-width=\"2\"/>\n";
            f << "    <text x=\"" << mx << "\" y=\"" << my - 6
              << "\" text-anchor=\"middle\" font-size=\"12\" fill=\"#334155\">P"
              << (a ? a->portNumber : 0) << " &lt;-&gt; P" << (b ? b->portNumber : 0)
              << "</text>\n";
            f << "    <text x=\"" << mx << "\" y=\"" << my + 10
              << "\" text-anchor=\"middle\" font-size=\"12\" fill=\"#334155\">"
              << lk->delayMs << "ms | MTU " << lk->mtu << "</text>\n";
        }

        for (const auto& [name, node] : nodes) {
            auto [x, y] = pos[name];
            std::string fill = "#ffffff";
            if (node->type == NodeType::HOST) fill = "#dbeafe";
            else if (node->type == NodeType::SWITCH) fill = "#fef9c3";
            else if (node->type == NodeType::ROUTER) fill = "#dcfce7";

            if (node->type == NodeType::HOST) {
                f << "    <ellipse cx=\"" << x << "\" cy=\"" << y
                  << "\" rx=\"82\" ry=\"46\" fill=\"" << fill
                  << "\" stroke=\"#0f172a\" stroke-width=\"2\"/>\n";
            } else if (node->type == NodeType::ROUTER) {
                f << "    <polygon points=\"" << x << "," << y - 62 << " "
                  << x + 92 << "," << y << " " << x << "," << y + 62 << " "
                  << x - 92 << "," << y << "\" fill=\"" << fill
                  << "\" stroke=\"#0f172a\" stroke-width=\"2\"/>\n";
            } else {
                f << "    <rect x=\"" << x - 82 << "\" y=\"" << y - 48
                  << "\" width=\"164\" height=\"96\" rx=\"14\" fill=\"" << fill
                  << "\" stroke=\"#0f172a\" stroke-width=\"2\"/>\n";
            }

            std::vector<std::string> lines;
            std::istringstream labelStream(nodeLabel(node));
            std::string line;
            while (std::getline(labelStream, line)) lines.push_back(line);
            const double startY = y - (double(lines.size() - 1) * 8.0);
            for (std::size_t i = 0; i < lines.size(); ++i) {
                f << "    <text x=\"" << x << "\" y=\"" << startY + double(i) * 16.0
                  << "\" text-anchor=\"middle\" dominant-baseline=\"middle\" font-size=\"12\" fill=\"#0f172a\">"
                  << escapeXml(lines[i]) << "</text>\n";
            }
        }

        f << "  </g>\n";
        f << "</svg>\n";
        std::cout << "[Simulator] Visualisasi topologi diekspor ke '" << filename << "' (format SVG).\n";
        return true;
    }

    if (!ext.empty() && ext != "dot") {
        std::cout << "Error: Format visualisasi .'" << ext
                  << "' belum didukung. Gunakan .svg untuk gambar langsung atau .dot untuk Graphviz.\n";
        return false;
    }

    std::ofstream f(filename);
    if (!f) {
        std::cout << "Error: Tidak dapat menulis visualisasi ke '" << filename << "'\n";
        return false;
    }

    f << "graph MagiTopology {\n";
    f << "  graph [label=\"Magi System Topology\", labelloc=t, fontsize=20];\n";
    f << "  node [shape=box, style=rounded];\n";
    f << "  edge [fontsize=10];\n\n";

    for (const auto& [name, node] : nodes) {
        std::string shape = "box";
        std::string fill  = "white";
        if (node->type == NodeType::HOST) { shape = "ellipse"; fill = "lightblue"; }
        else if (node->type == NodeType::SWITCH) { shape = "box"; fill = "lightyellow"; }
        else if (node->type == NodeType::ROUTER) { shape = "diamond"; fill = "lightgreen"; }

        f << "  \"" << escapeDot(name) << "\" [shape=" << shape
          << ", style=\"rounded,filled\", fillcolor=\"" << fill
          << "\", label=\"" << escapeDot(nodeLabel(node)) << "\"];\n";
    }

    f << "\n";

    for (const auto& lk : links) {
        if (!lk->isActive()) continue;
        Interface* a = lk->interfaceA;
        Interface* b = lk->interfaceB;
        auto an = a && a->getNode() ? a->getNode()->name : "?";
        auto bn = b && b->getNode() ? b->getNode()->name : "?";
        std::string label = "P" + std::to_string(a ? a->portNumber : 0)
                          + " <-> P" + std::to_string(b ? b->portNumber : 0)
                          + "\n" + std::to_string(lk->delayMs) + "ms"
                          + "\nMTU " + std::to_string(lk->mtu);
        f << "  \"" << escapeDot(an) << "\" -- \"" << escapeDot(bn)
          << "\" [label=\"" << escapeDot(label) << "\"];\n";
    }

    f << "}\n";
    std::cout << "[Simulator] Visualisasi topologi diekspor ke '" << filename << "' (format DOT).\n";
    std::cout << "[Simulator] Untuk gambar langsung, jalankan: visualize topology.svg\n";
    return true;
}
namespace {
std::string cidrNetwork(const std::string& cidr) {
    int prefix = prefixFromCidr(cidr);
    auto ipB = ipToBytes(ipFromCidr(cidr));
    uint32_t addr = (uint32_t(ipB[0]) << 24) | (uint32_t(ipB[1]) << 16)
                  | (uint32_t(ipB[2]) << 8) | ipB[3];
    uint32_t mask = prefix == 0 ? 0 : (~uint32_t(0) << (32 - prefix));
    uint32_t net = addr & mask;
    uint8_t nb[4] = { uint8_t(net >> 24), uint8_t(net >> 16), uint8_t(net >> 8), uint8_t(net) };
    return bytesToIp(nb) + "/" + std::to_string(prefix);
}

struct RipNeighbor {
    std::string name;
    int localPort = -1;
    int localVlan = -1;
    std::string nextHopIp;
};

struct RipLearnedRoute {
    int metric = 16;
    std::string nextHopRouter;
};

std::vector<uint8_t> encodeRipAdvertisement(
    const std::string& routerName,
    const std::map<std::string, RipLearnedRoute>& table) {

    std::ostringstream out;
    out << "RIP2\n" << routerName << "\n";
    for (const auto& [network, route] : table) {
        int metric = std::max(0, std::min(16, route.metric));
        out << network << " " << metric << "\n";
    }
    const std::string text = out.str();
    return std::vector<uint8_t>(text.begin(), text.end());
}

bool decodeRipAdvertisement(const std::vector<uint8_t>& payload,
                            std::string& routerName,
                            std::vector<std::pair<std::string, int>>& entries) {
    std::string text(payload.begin(), payload.end());
    std::istringstream in(text);
    std::string magic;
    if (!std::getline(in, magic) || magic != "RIP2") return false;
    if (!std::getline(in, routerName) || routerName.empty()) return false;

    std::string line;
    while (std::getline(in, line)) {
        if (line.empty()) continue;
        std::istringstream row(line);
        std::string network;
        int metric = 16;
        if (!(row >> network >> metric)) continue;
        try {
            (void)prefixFromCidr(network);
            (void)ipFromCidr(network);
        } catch (...) {
            continue;
        }
        entries.push_back({network, std::max(0, std::min(16, metric))});
    }
    return true;
}
}

bool Simulator::hasRipEnabled() const {
    for (const auto& [name, node] : nodes) {
        (void)name;
        if (node->type != NodeType::ROUTER) continue;
        auto router = std::dynamic_pointer_cast<Router>(node);
        if (router && router->ripConfig.enabled) return true;
    }
    return false;
}

void Simulator::tickRip(bool force) {
    if (!hasRipEnabled()) return;
    int interval = 3;
    for (const auto& [name, node] : nodes) {
        (void)name;
        auto router = std::dynamic_pointer_cast<Router>(node);
        if (router && router->ripConfig.enabled && router->ripConfig.intervalCommands > 0)
            interval = std::min(interval, router->ripConfig.intervalCommands);
    }
    if (force) {
        runRipRound(true);
        ripCommandCounter_ = 0;
        return;
    }
    ripCommandCounter_++;
    if (ripCommandCounter_ >= interval) {
        runRipRound(true);
        ripCommandCounter_ = 0;
    }
}

void Simulator::runRipRound(bool verbose) {
    std::map<std::string, std::shared_ptr<Router>> routers;
    for (const auto& [name, node] : nodes) {
        if (node->type != NodeType::ROUTER) continue;
        auto router = std::dynamic_pointer_cast<Router>(node);
        if (router && router->ripConfig.enabled) routers[name] = router;
    }
    if (routers.empty()) return;

    std::map<std::string, std::vector<RipNeighbor>> graph;
    auto l3ForPort = [](const std::shared_ptr<Router>& router, int port) -> Router::L3Interface {
        for (const auto& l3 : router->getL3Interfaces()) {
            if (l3.port == port && l3.vlanId < 0) return l3;
        }
        for (const auto& l3 : router->getL3Interfaces()) {
            if (l3.port == port) return l3;
        }
        return Router::L3Interface{};
    };

    for (const auto& link : links) {
        if (!link || !link->isActive()) continue;
        Interface* a = link->interfaceA;
        Interface* b = link->interfaceB;
        if (!a || !b) continue;
        auto an = a->getNode();
        auto bn = b->getNode();
        if (!an || !bn || an->type != NodeType::ROUTER || bn->type != NodeType::ROUTER) continue;
        auto ar = std::dynamic_pointer_cast<Router>(an);
        auto br = std::dynamic_pointer_cast<Router>(bn);
        if (!ar || !br || !ar->ripConfig.enabled || !br->ripConfig.enabled) continue;

        auto al3 = l3ForPort(ar, a->portNumber);
        auto bl3 = l3ForPort(br, b->portNumber);
        if (al3.ipAddress.empty() || bl3.ipAddress.empty()) continue;

        graph[ar->name].push_back({br->name, a->portNumber, al3.vlanId, ipFromCidr(bl3.ipAddress)});
        graph[br->name].push_back({ar->name, b->portNumber, bl3.vlanId, ipFromCidr(al3.ipAddress)});
    }

    std::map<std::string, std::set<std::string>> directNetworks;
    for (const auto& [name, router] : routers) {
        for (const auto& l3 : router->getL3Interfaces()) {
            if (l3.ipAddress.empty()) continue;
            auto it = router->interfaces.find(l3.port);
            if (it == router->interfaces.end() || !it->second || !it->second->isConnected()) continue;
            try {
                directNetworks[name].insert(cidrNetwork(l3.ipAddress));
            } catch (...) {
            }
        }
    }

    for (auto& [name, router] : routers) {
        (void)name;
        router->clearRipRoutes();
        router->udpSockets[520];
        router->udpSockets[520].clear();
    }

    std::map<std::string, std::map<std::string, RipLearnedRoute>> tables;
    for (const auto& [name, networks] : directNetworks) {
        for (const auto& network : networks) {
            tables[name][network] = {0, ""};
        }
    }

    std::map<std::string, std::unique_ptr<MagiSocket>> sockets;
    for (auto& [name, router] : routers) {
        auto sock = std::make_unique<MagiSocket>(*router, AF_INET, SOCK_DGRAM);
        sock->bind("0.0.0.0", 520);
        sockets[name] = std::move(sock);
    }

    int datagramsSent = 0;
    int datagramsReceived = 0;
    int changedCount = 0;
    const int maxRounds = std::max<int>(1, static_cast<int>(routers.size()) - 1);

    for (int round = 0; round < maxRounds; ++round) {
        for (auto& [name, router] : routers) {
            auto sit = sockets.find(name);
            if (sit == sockets.end()) continue;
            auto payload = encodeRipAdvertisement(name, tables[name]);
            for (const auto& neighbor : graph[name]) {
                try {
                    sit->second->connect(neighbor.nextHopIp, 520);
                    sit->second->send(payload);
                    datagramsSent++;
                } catch (std::exception& e) {
                    std::cout << "[" << name << "] RIP UDP send gagal ke "
                              << neighbor.name << " (" << neighbor.nextHopIp
                              << "): " << e.what() << "\n";
                }
            }
        }

        bool changedThisRound = false;
        for (auto& [name, router] : routers) {
            auto sit = sockets.find(name);
            if (sit == sockets.end()) continue;
            while (true) {
                const auto& raw = sit->second->recv(4096);
                if (raw.empty()) break;
                datagramsReceived++;

                std::string fromRouter;
                std::vector<std::pair<std::string, int>> entries;
                if (!decodeRipAdvertisement(raw, fromRouter, entries)) continue;

                auto neighborIt = std::find_if(graph[name].begin(), graph[name].end(),
                    [&](const RipNeighbor& n) { return n.name == fromRouter; });
                if (neighborIt == graph[name].end()) continue;

                for (const auto& [network, advertisedMetric] : entries) {
                    if (directNetworks[name].count(network)) continue;
                    int candidateMetric = std::min(16, advertisedMetric + 1);
                    if (candidateMetric >= 16) continue;

                    auto cur = tables[name].find(network);
                    if (cur == tables[name].end()
                        || candidateMetric < cur->second.metric
                        || cur->second.nextHopRouter == fromRouter) {
                        if (cur == tables[name].end()
                            || cur->second.metric != candidateMetric
                            || cur->second.nextHopRouter != fromRouter) {
                            changedThisRound = true;
                            changedCount++;
                        }
                        tables[name][network] = {candidateMetric, fromRouter};
                    }
                }
            }
        }

        if (!changedThisRound) break;
    }

    int installed = 0;
    for (auto& [name, router] : routers) {
        for (const auto& [network, learned] : tables[name]) {
            if (learned.metric <= 0 || learned.metric >= 16) continue;
            if (directNetworks[name].count(network)) continue;

            auto neighborIt = std::find_if(graph[name].begin(), graph[name].end(),
                [&](const RipNeighbor& n) { return n.name == learned.nextHopRouter; });
            if (neighborIt == graph[name].end()) continue;

            router->addRipRoute(network, neighborIt->nextHopIp,
                                neighborIt->localPort, neighborIt->localVlan,
                                learned.metric);
            installed++;
        }
    }

    for (auto& [name, sock] : sockets) {
        (void)name;
        sock->close();
    }

    if (verbose) {
        std::cout << "[RIPv2] UDP broadcast 224.0.0.9:520 via MagiSocket UDP/520 — "
                  << routers.size() << " router aktif, "
                  << datagramsSent << " advertisement sent, "
                  << datagramsReceived << " received, "
                  << installed << " route dinamis terpasang";
        if (changedCount > 0) std::cout << " (" << changedCount << " update table)";
        std::cout << ".\n";
    }
}

bool Simulator::load(const std::string& filename) {
    Json root;
    try {
        std::ifstream f(filename);
        if (!f) { std::cout << "Error: File '" << filename << "' tidak ditemukan.\n"; return false; }
        std::string content((std::istreambuf_iterator<char>(f)),
                             std::istreambuf_iterator<char>());
        root = Json::parse(content);
    } catch (std::exception& e) {
        std::cout << "Error parsing JSON: " << e.what() << "\n";
        return false;
    }

    clear();


    if (root.contains("hosts")) {
        for (size_t i = 0; i < root["hosts"].size(); ++i) {
            const Json& h = root["hosts"][i];
            auto node = createNode("host", h["name"].get_string());
            if (node) {
                node->ipAddress      = h.contains("ip_address")      ? h["ip_address"].get_string()      : "";
                node->defaultGateway = h.contains("default_gateway")  ? h["default_gateway"].get_string() : "";
            }
        }
    }


    if (root.contains("switches")) {
        for (size_t i = 0; i < root["switches"].size(); ++i) {
            const Json& s = root["switches"][i];
            auto node = createNode("switch", s["name"].get_string());
            if (node) {
                node->numPorts = s.contains("num_ports") ? s["num_ports"].get_int() : 0;

                if (s.contains("vlans")) {
                    for (size_t j = 0; j < s["vlans"].size(); ++j) {
                        const Json& v = s["vlans"][j];
                        int port = v["port"].get_int();
                        auto iface = node->getOrCreateInterface(port);
                        iface->vlanMode = v.contains("mode") ? v["mode"].get_string() : "";
                        iface->vlanId   = v.contains("vlan_id") ? v["vlan_id"].get_int() : 0;
                    }
                }
            }
        }
    }


    if (root.contains("routers")) {
        for (size_t i = 0; i < root["routers"].size(); ++i) {
            const Json& r = root["routers"][i];
            auto node = createNode("router", r["name"].get_string());
            if (!node) continue;


            auto router = std::dynamic_pointer_cast<Router>(node);
            if (r.contains("interfaces")) {
                for (size_t j = 0; j < r["interfaces"].size(); ++j) {
                    const Json& iv = r["interfaces"][j];
                    int port = iv["port"].get_int();
                    std::string ip = iv.contains("ip_address")
                                     ? iv["ip_address"].get_string() : "";
                    int vlanId = iv.contains("vlan_id") ? iv["vlan_id"].get_int() : -1;
                    if (router && !ip.empty()) {
                        router->addL3Interface(port, ip, vlanId);
                    } else {
                        auto iface = node->getOrCreateInterface(port);
                        iface->ipAddress = ip;
                    }
                }
            }

            if (r.contains("routing_table")) {
                for (size_t j = 0; j < r["routing_table"].size(); ++j) {
                    const Json& re = r["routing_table"][j];
                    RoutingEntry entry;
                    entry.destination = re.contains("destination")
                                        ? re["destination"].get_string() : "";
                    entry.nextHop     = re.contains("next_hop")
                                        ? re["next_hop"].get_string()    : "";
                    entry.interface   = re.contains("interface")
                                        ? re["interface"].get_int()      : -1;
                    entry.vlanId      = re.contains("vlan_id")
                                        ? re["vlan_id"].get_int()        : -1;
                    node->routingTable.push_back(entry);
                }
            }

            if (router && r.contains("acl_rules")) {
                for (size_t j = 0; j < r["acl_rules"].size(); ++j) {
                    const Json& ar = r["acl_rules"][j];
                    std::string action = ar.contains("action") ? ar["action"].get_string() : "permit";
                    std::string proto  = ar.contains("protocol") ? ar["protocol"].get_string() : "any";
                    std::string src    = ar.contains("src") ? ar["src"].get_string() : "any";
                    std::string dst    = ar.contains("dst") ? ar["dst"].get_string() : "any";
                    std::string sport  = ar.contains("src_port") ? std::to_string(ar["src_port"].get_int()) : "any";
                    std::string dport  = ar.contains("dst_port") ? std::to_string(ar["dst_port"].get_int()) : "any";
                    router->addAclRule(action, proto, src, dst, sport, dport);
                }
            }

            if (router && r.contains("nat")) {
                const Json& nat = r["nat"];
                bool enabled = nat.contains("enabled") ? nat["enabled"].get_bool() : true;
                if (enabled) {
                    int insidePort = nat.contains("inside_port") ? nat["inside_port"].get_int() : -1;
                    int outsidePort = nat.contains("outside_port") ? nat["outside_port"].get_int() : -1;
                    std::string publicIp = nat.contains("public_ip") ? nat["public_ip"].get_string() : "";
                    router->configureNat(insidePort, outsidePort, publicIp);
                }
            }

            if (router && r.contains("rip")) {
                const Json& rip = r["rip"];
                bool enabled = rip.contains("enabled") ? rip["enabled"].get_bool() : true;
                int interval = rip.contains("interval") ? rip["interval"].get_int() : 3;
                if (enabled) router->enableRip(interval);
            }
        }
    }


    if (root.contains("links")) {
        for (size_t i = 0; i < root["links"].size(); ++i) {
            const Json& lj = root["links"][i];
            if (!lj.contains("endpoints") || lj["endpoints"].size() < 2) continue;

            std::string ep1 = lj["endpoints"][0].get_string();
            std::string ep2 = lj["endpoints"][1].get_string();
            int delay = lj.contains("delay") ? lj["delay"].get_int() : 0;
            int mtu = lj.contains("mtu") ? lj["mtu"].get_int() : DEFAULT_LINK_MTU;

            linkDevices(ep1, ep2, delay, mtu);
        }
    }

    std::cout << "[Simulator] Topologi dimuat dari '" << filename << "' ("
              << nodes.size() << " node, " << links.size() << " link)\n";
    return true;
}

void Simulator::clear() {

    for (auto& lk : links) lk->disconnect();
    links.clear();
    nodes.clear();



    Interface::resetCounter();
}

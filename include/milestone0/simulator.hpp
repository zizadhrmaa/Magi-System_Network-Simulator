#pragma once
#include <map>
#include <vector>
#include <string>
#include <memory>
#include <utility>
#include <optional>

#include "milestone0/node.hpp"
#include "milestone0/link.hpp"

class Simulator {
public:
    std::map<std::string, std::shared_ptr<Node>> nodes;

    std::vector<std::shared_ptr<Link>> links;

    static Simulator& getInstance();

    std::shared_ptr<Node> createNode(const std::string& typeStr,
                                     const std::string& name);

    std::shared_ptr<Node> getNode(const std::string& name) const;

    bool linkDevices(const std::string& endpoint1,
                     const std::string& endpoint2,
                     int delayMs = 0,
                     int mtu = DEFAULT_LINK_MTU);

    bool unlinkDevices(const std::string& endpoint1,
                       const std::string& endpoint2);

    void printTopology() const;
    bool visualize(const std::string& filename = "topology.dot") const;

    bool save(const std::string& filename = "topology.json") const;

    bool load(const std::string& filename = "topology.json");

    void clear();
    void tickRip(bool force = false);
    void runRipRound(bool verbose = true);
    bool hasRipEnabled() const;

private:
    Simulator() = default;
    Simulator(const Simulator&) = delete;
    Simulator& operator=(const Simulator&) = delete;

    struct Endpoint {
        std::string nodeName;
        int port = -1;
        bool hasExplicitPort = false;
    };

    std::optional<Endpoint> parseEndpoint(const std::string& endpoint) const;
    bool resolveLinkPort(const std::shared_ptr<Node>& node, const Endpoint& endpoint, int& port) const;
    bool resolveUnlinkPort(const std::shared_ptr<Node>& node, const Endpoint& endpoint, int& port) const;
    bool validatePortForNode(const std::shared_ptr<Node>& node, int port) const;

    int ripCommandCounter_ = 0;
};

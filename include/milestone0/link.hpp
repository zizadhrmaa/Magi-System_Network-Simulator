#pragma once
#include <vector>
#include <cstdint>

constexpr int DEFAULT_LINK_MTU = 1500;

class Interface;
class Link {
public:
    Interface* interfaceA;
    Interface* interfaceB;
    int delayMs;
    int mtu;

    Link(Interface* a, Interface* b, int delayMs = 0, int mtu = DEFAULT_LINK_MTU);
    ~Link();

    void transmit(Interface* sender, const std::vector<uint8_t>& raw) const;

    Interface* otherEnd(const Interface* sender) const;
    void disconnect();

    bool isActive() const { return interfaceA != nullptr && interfaceB != nullptr; }
};

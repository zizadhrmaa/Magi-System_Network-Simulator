#pragma once
#include <vector>
#include <cstdint>

class Interface;
class Link {
public:
    Interface* interfaceA;
    Interface* interfaceB;
    int delayMs;  

    Link(Interface* a, Interface* b, int delayMs = 0);
    ~Link();

    void transmit(Interface* sender, const std::vector<uint8_t>& raw) const;

    Interface* otherEnd(const Interface* sender) const;
    void disconnect();

    bool isActive() const { return interfaceA != nullptr && interfaceB != nullptr; }
};

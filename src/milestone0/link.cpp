#include "milestone0/link.hpp"
#include "milestone0/interface.hpp"
#include "milestone0/node.hpp"
#include <iostream>
#include <thread>
#include <chrono>

Link::Link(Interface* a, Interface* b, int delayMs, int mtu)
    : interfaceA(a), interfaceB(b), delayMs(delayMs), mtu(mtu) {
    if (a) a->link = this;
    if (b) b->link = this;
}

Link::~Link() {
    if (interfaceA && interfaceA->link == this) interfaceA->link = nullptr;
    if (interfaceB && interfaceB->link == this) interfaceB->link = nullptr;
}

void Link::transmit(Interface* sender, const std::vector<uint8_t>& raw) const {
    Interface* receiver = otherEnd(sender);
    if (!receiver) {
        std::cout << "[Link] Error: sender bukan bagian dari link ini.\n";
        return;
    }
    if (delayMs > 0) {
        std::this_thread::sleep_for(std::chrono::milliseconds(delayMs));
    }

    receiver->receive(raw);
}

Interface* Link::otherEnd(const Interface* sender) const {
    if (sender == interfaceA) return interfaceB;
    if (sender == interfaceB) return interfaceA;
    return nullptr;
}

void Link::disconnect() {
    if (interfaceA && interfaceA->link == this) interfaceA->link = nullptr;
    if (interfaceB && interfaceB->link == this) interfaceB->link = nullptr;
    interfaceA = nullptr;
    interfaceB = nullptr;
}

#pragma once
#include <vector>
#include <cstdint>
#include <string>
#include <memory>

class Packet {
public:
    virtual ~Packet() = default;

    virtual std::vector<uint8_t> toBytes() const = 0;

    virtual std::shared_ptr<Packet> fromBytes(const std::vector<uint8_t>& raw) const = 0;

    virtual std::string getType() const = 0;

    virtual size_t size() const { return toBytes().size(); }
};

class RawPacket : public Packet {
public:
    std::vector<uint8_t> data;

    RawPacket() = default;
    explicit RawPacket(const std::vector<uint8_t>& d) : data(d) {}
    explicit RawPacket(const std::string& s) : data(s.begin(), s.end()) {}

    std::vector<uint8_t> toBytes() const override {
        return data;
    }

    std::shared_ptr<Packet> fromBytes(const std::vector<uint8_t>& raw) const override {
        return std::make_shared<RawPacket>(raw);
    }

    std::string getType() const override { return "RAW"; }

    static std::shared_ptr<RawPacket> fromBytesStatic(const std::vector<uint8_t>& raw) {
        return std::make_shared<RawPacket>(raw);
    }

    std::string toString() const {
        return std::string(data.begin(), data.end());
    }
};

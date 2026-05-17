#pragma once
#include <cstdint>
#include <map>
#include <string>
#include <vector>

#include "milestone1/host.hpp"

class MagiSocket;

//  DHCP Constants (RFC 2131)
constexpr uint16_t DHCP_SERVER_PORT = 67;
constexpr uint16_t DHCP_CLIENT_PORT = 68;

// DHCP op codes
constexpr uint8_t DHCP_BOOTREQUEST = 1;
constexpr uint8_t DHCP_BOOTREPLY   = 2;

// DHCP message types (option 53)
constexpr uint8_t DHCP_DISCOVER  = 1;
constexpr uint8_t DHCP_OFFER     = 2;
constexpr uint8_t DHCP_REQUEST   = 3;
constexpr uint8_t DHCP_ACK       = 5;
constexpr uint8_t DHCP_NAK       = 6;

// Magic cookie (RFC 2131)
constexpr uint32_t DHCP_MAGIC_COOKIE = 0x63825363;

struct DHCPMessage {
    uint8_t  op     = 0;          // 1=REQUEST, 2=REPLY
    uint8_t  htype  = 1;          // hardware type: 1=Ethernet
    uint8_t  hlen   = 6;          // hardware addr length
    uint8_t  hops   = 0;
    uint32_t xid    = 0;          // transaction ID
    uint16_t secs   = 0;
    uint16_t flags  = 0;
    uint32_t ciaddr = 0;          // client IP (0 jika belum punya)
    uint32_t yiaddr = 0;          // IP yang ditawarkan server (your IP)
    uint32_t siaddr = 0;          // server IP
    uint32_t giaddr = 0;          // relay agent IP
    uint8_t  chaddr[16] = {};     // client hardware address (MAC)

    // Options yang relevan (disederhanakan dari TLV)
    uint8_t  msgType  = 0;        // option 53: DHCP message type
    uint32_t subnetMask = 0;      // option 1
    uint32_t router   = 0;        // option 3: default gateway
    uint32_t dns      = 0;        // option 6: DNS server
    uint32_t leaseTime = 86400;   // option 51: lease time (detik)

    std::vector<uint8_t> toBytes() const;
    static DHCPMessage fromBytes(const std::vector<uint8_t>& raw);

    // Helper: konversi IP string <-> uint32_t big-endian
    static uint32_t ipToU32(const std::string& ip);
    static std::string u32ToIp(uint32_t v);

    // Helper: ambil MAC string dari chaddr
    std::string clientMac() const;
};

//  DHCPServer — server DORA berjalan di Host di port 67 UDP
class DHCPServer {
public:
    explicit DHCPServer(Host& host);

    // Konfigurasi pool sebelum start
    void configure(const std::string& poolStart,
                   const std::string& poolEnd,
                   const std::string& subnetMask,
                   const std::string& gateway,
                   const std::string& dnsServer = "");

    // Proses satu siklus DORA (4 langkah sekuensial):
    // dipanggil sekali setelah dhcp_discover CLI
    void serveOnce();

    // Tampilkan lease table
    void showLeases() const;

private:
    Host& host_;

    // Pool config
    uint32_t poolStart_  = 0;
    uint32_t poolEnd_    = 0;
    uint32_t subnetMask_ = 0xFFFFFF00; // /24 default
    uint32_t gateway_    = 0;
    uint32_t dns_        = 0;
    uint32_t leaseTime_  = 86400;

    // Lease table: MAC -> IP yang dialokasikan
    std::map<std::string, uint32_t> leases_;
    uint32_t nextIp_ = 0; // pointer pool berikutnya

    uint32_t allocateIp(const std::string& mac);
    void sendReply(MagiSocket& sock, const DHCPMessage& msg);
    void sendOffer(MagiSocket& sock, const DHCPMessage& discover, uint32_t offeredIp);
    void sendAck  (MagiSocket& sock, const DHCPMessage& request,  uint32_t offeredIp);
    void sendNak  (MagiSocket& sock, const DHCPMessage& request);
};

//  DHCPClient — sisi client: kirim DISCOVER, terima & proses DORA
class DHCPClient {
public:
    // Jalankan full DORA dari hostClient menuju serverIp.
    // Setelah ACK, update ipAddress dan defaultGateway host secara otomatis.
    // Kembalikan IP yang diperoleh, atau "" jika gagal.
    // server: pointer ke DHCPServer yang sudah dikonfigurasi di serverHost
    // Jika server nullptr, DORA tidak bisa dijalankan
    static std::string discover(Host& hostClient,
                                const std::string& serverIp,
                                DHCPServer* server);
};

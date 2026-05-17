#pragma once
#include <cstdint>
#include <map>
#include <string>
#include <vector>

class Host;
//  DNS Message (RFC 1035 — disederhanakan untuk simulator)

// Flags bit masks
constexpr uint16_t DNS_FLAG_QR     = 0x8000; // 0=Query, 1=Response
constexpr uint16_t DNS_FLAG_AA     = 0x0400; // Authoritative Answer
constexpr uint16_t DNS_FLAG_RD     = 0x0100; // Recursion Desired
constexpr uint16_t DNS_FLAG_RA     = 0x0080; // Recursion Available

// RCODE values
constexpr uint16_t DNS_RCODE_OK      = 0; // No error
constexpr uint16_t DNS_RCODE_NXDOMAIN = 3; // Domain tidak ditemukan

// QTYPE / TYPE
constexpr uint16_t DNS_TYPE_A    = 1;  // Host address (IPv4)
constexpr uint16_t DNS_CLASS_IN  = 1;  // Internet

// Port standar DNS
constexpr uint16_t DNS_SERVER_PORT = 53;

//  DNSMessage — struktur paket DNS (query & response)
struct DNSMessage {
    uint16_t id      = 0;
    uint16_t flags   = 0;

    // Question section
    std::string qname;   // domain yang ditanyakan, e.g. "www.magi.com"
    uint16_t    qtype  = DNS_TYPE_A;
    uint16_t    qclass = DNS_CLASS_IN;

    // Answer section (satu A-record, cukup untuk simulator)
    std::string rdata;   // IP hasil resolusi, kosong jika NXDOMAIN

    // Helper: apakah ini response?
    bool isResponse()  const { return (flags & DNS_FLAG_QR) != 0; }
    bool isNXDomain()  const { return (flags & 0x000F) == DNS_RCODE_NXDOMAIN; }

    // Serialisasi ke byte (format RFC 1035 yang disederhanakan)
    std::vector<uint8_t> toBytes() const;

    // Deserialisasi dari byte
    static DNSMessage fromBytes(const std::vector<uint8_t>& raw);

private:
    // Encode nama domain ke wire format: "www.magi.com" → \x03www\x04magi\x03com\x00
    static std::vector<uint8_t> encodeName(const std::string& name);

    // Decode wire format kembali ke string
    static std::string decodeName(const std::vector<uint8_t>& raw, size_t& offset);
};

//  DNSServer — server berjalan di sebuah Host di port 53 UDP
class DNSServer {
public:
    explicit DNSServer(Host& host);

    // Tambahkan A-record secara manual
    // Contoh: addRecord("www.magi.com", "10.0.0.5")
    void addRecord(const std::string& domain, const std::string& ip);

    // Muat records dari string multiline "domain ip\n..."
    void loadRecords(const std::string& text);

    // Tampilkan seluruh records yang tersimpan ke stdout
    void showRecords() const;

    // Mulai menunggu query UDP di port 53.
    // Dalam simulator sekuensial ini dipanggil sekali dan
    // memproses SATU query yang sudah ada di buffer UDP host.
    void serveOnce();

    // Utility: resolusi nama dari sudut pandang client.
    // Mengirim DNS query UDP dari hostClient ke serverIp:53,
    // lalu membaca response dari buffer UDP client.
    // Mengembalikan IP hasil resolusi, atau "" jika gagal/NXDOMAIN.
    static std::string resolve(Host& hostClient, const std::string& serverIp, const std::string& domain);

private:
    Host& host_;
    std::map<std::string, std::string> records_; // domain -> ip

    // Buat DNS response dari query yang diterima
    DNSMessage buildResponse(const DNSMessage& query) const;
    static DNSServer* findServerByIp(const std::string& serverIp);
};

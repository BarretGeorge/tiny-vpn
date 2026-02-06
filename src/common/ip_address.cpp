#include "tiny_vpn/common/ip_address.h"
#include <cstring>

namespace tiny_vpn {

Result<IPAddress, Error> IPAddress::fromString(const std::string& str) {
    IPAddress addr;

    // 尝试解析IPv4
    struct in_addr addr4;
    if (inet_pton(AF_INET, str.c_str(), &addr4) == 1) {
        addr.family_ = AddressFamily::IPv4;
        std::memcpy(addr.addr_.data(), &addr4, 4);
        return addr;
    }

    // 尝试解析IPv6
    struct in6_addr addr6;
    if (inet_pton(AF_INET6, str.c_str(), &addr6) == 1) {
        addr.family_ = AddressFamily::IPv6;
        std::memcpy(addr.addr_.data(), &addr6, 16);
        return addr;
    }

    return makeError<IPAddress>(
        ErrorCode::CONFIG_INVALID,
        string_format("Invalid IP address: %s", str.c_str())
    );
}

IPAddress IPAddress::fromBytes(AddressFamily family, bytes_view_t bytes) {
    IPAddress addr;
    addr.family_ = family;

    size_t size = family == AddressFamily::IPv4 ? 4 : 16;
    if (bytes.size() != size) {
        throw std::invalid_argument("Invalid byte size for IP address");
    }

    std::copy(bytes.begin(), bytes.end(), addr.addr_.begin());
    return addr;
}

std::string IPAddress::toString() const {
    char buf[INET6_ADDRSTRLEN];

    if (family_ == AddressFamily::IPv4) {
        struct in_addr addr4;
        std::memcpy(&addr4, addr_.data(), 4);
        if (inet_ntop(AF_INET, &addr4, buf, sizeof(buf)) == nullptr) {
            return "<invalid>";
        }
    } else {
        struct in6_addr addr6;
        std::memcpy(&addr6, addr_.data(), 16);
        if (inet_ntop(AF_INET6, &addr6, buf, sizeof(buf)) == nullptr) {
            return "<invalid>";
        }
    }

    return std::string(buf);
}

} // namespace tiny_vpn

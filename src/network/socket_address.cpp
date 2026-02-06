#include "tiny_vpn/network/socket_address.h"
#include <cstring>
#include <arpa/inet.h>

namespace tiny_vpn::network {

SocketAddress::SocketAddress() : port_(0) {
    std::memset(&storage_, 0, sizeof(storage_));
}

SocketAddress::SocketAddress(const IPAddress& ip, uint16_t port)
    : ip_(ip), port_(port) {
    updateStorage();
}

Result<SocketAddress, Error> SocketAddress::fromString(const std::string& str) {
    // 查找最后一个冒号
    auto colon_pos = str.rfind(':');
    if (colon_pos == std::string::npos) {
        return makeError<SocketAddress>(
            ErrorCode::CONFIG_INVALID,
            string_format("Invalid socket address: %s", str.c_str())
        );
    }

    std::string ip_str;
    std::string port_str = str.substr(colon_pos + 1);

    // 处理IPv6地址 (格式: [::1]:port)
    if (str[0] == '[') {
        auto bracket_end = str.find(']');
        if (bracket_end == std::string::npos || bracket_end + 1 != colon_pos) {
            return makeError<SocketAddress>(
                ErrorCode::CONFIG_INVALID,
                string_format("Invalid IPv6 socket address: %s", str.c_str())
            );
        }
        ip_str = str.substr(1, bracket_end - 1);
    } else {
        ip_str = str.substr(0, colon_pos);
    }

    // 解析IP地址
    auto ip_result = IPAddress::fromString(ip_str);
    if (!ip_result) {
        return Result<SocketAddress, Error>(ip_result.error());
    }

    // 解析端口
    try {
        int port = std::stoi(port_str);
        if (port < 0 || port > 65535) {
            return makeError<SocketAddress>(
                ErrorCode::CONFIG_INVALID,
                string_format("Invalid port: %d", port)
            );
        }
        return SocketAddress(*ip_result, static_cast<uint16_t>(port));
    } catch (const std::exception& e) {
        return makeError<SocketAddress>(
            ErrorCode::CONFIG_INVALID,
            string_format("Invalid port: %s", port_str.c_str())
        );
    }
}

SocketAddress SocketAddress::fromSockaddr(const struct sockaddr* addr, socklen_t len) {
    SocketAddress result;

    if (addr->sa_family == AF_INET && len >= sizeof(struct sockaddr_in)) {
        auto* addr4 = reinterpret_cast<const struct sockaddr_in*>(addr);
        bytes_t bytes(4);
        std::memcpy(bytes.data(), &addr4->sin_addr, 4);
        result.ip_ = IPAddress::fromBytes(AddressFamily::IPv4, bytes);
        result.port_ = ntohs(addr4->sin_port);
    } else if (addr->sa_family == AF_INET6 && len >= sizeof(struct sockaddr_in6)) {
        auto* addr6 = reinterpret_cast<const struct sockaddr_in6*>(addr);
        bytes_t bytes(16);
        std::memcpy(bytes.data(), &addr6->sin6_addr, 16);
        result.ip_ = IPAddress::fromBytes(AddressFamily::IPv6, bytes);
        result.port_ = ntohs(addr6->sin6_port);
    }

    result.updateStorage();
    return result;
}

std::string SocketAddress::toString() const {
    if (ip_.isIPv6()) {
        return string_format("[%s]:%d", ip_.toString().c_str(), port_);
    }
    return string_format("%s:%d", ip_.toString().c_str(), port_);
}

socklen_t SocketAddress::sockaddrLen() const {
    if (ip_.isIPv4()) {
        return sizeof(struct sockaddr_in);
    }
    return sizeof(struct sockaddr_in6);
}

int SocketAddress::family() const {
    return ip_.isIPv4() ? AF_INET : AF_INET6;
}

void SocketAddress::updateStorage() {
    std::memset(&storage_, 0, sizeof(storage_));

    if (ip_.isIPv4()) {
        auto* addr4 = reinterpret_cast<struct sockaddr_in*>(&storage_);
        addr4->sin_family = AF_INET;
        addr4->sin_port = htons(port_);
        std::memcpy(&addr4->sin_addr, ip_.data().data(), 4);
    } else {
        auto* addr6 = reinterpret_cast<struct sockaddr_in6*>(&storage_);
        addr6->sin6_family = AF_INET6;
        addr6->sin6_port = htons(port_);
        std::memcpy(&addr6->sin6_addr, ip_.data().data(), 16);
    }
}

} // namespace tiny_vpn::network

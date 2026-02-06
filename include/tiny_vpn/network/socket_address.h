#pragma once

#include "tiny_vpn/common/types.h"
#include "tiny_vpn/common/error.h"
#include "tiny_vpn/common/ip_address.h"
#include <sys/socket.h>
#include <netinet/in.h>
#include <string>

namespace tiny_vpn::network {

class SocketAddress {
public:
    // 构造函数
    SocketAddress();
    SocketAddress(const IPAddress& ip, uint16_t port);

    // 从字符串解析 (格式: "192.168.1.1:8080" 或 "[::1]:8080")
    static Result<SocketAddress, Error> fromString(const std::string& str);

    // 从sockaddr结构创建
    static SocketAddress fromSockaddr(const struct sockaddr* addr, socklen_t len);

    // 获取IP地址
    const IPAddress& ip() const { return ip_; }

    // 获取端口
    uint16_t port() const { return port_; }

    // 转换为字符串
    std::string toString() const;

    // 获取sockaddr结构
    const struct sockaddr* sockaddr() const {
        return reinterpret_cast<const struct sockaddr*>(&storage_);
    }

    struct sockaddr* sockaddr() {
        return reinterpret_cast<struct sockaddr*>(&storage_);
    }

    // 获取sockaddr长度
    socklen_t sockaddrLen() const;

    // 获取地址族
    int family() const;

    // 比较操作符
    bool operator==(const SocketAddress& other) const {
        return ip_ == other.ip_ && port_ == other.port_;
    }

    bool operator!=(const SocketAddress& other) const {
        return !(*this == other);
    }

    bool operator<(const SocketAddress& other) const {
        if (ip_ != other.ip_) {
            return ip_ < other.ip_;
        }
        return port_ < other.port_;
    }

private:
    IPAddress ip_;
    uint16_t port_;
    struct sockaddr_storage storage_;

    void updateStorage();
};

} // namespace tiny_vpn::network

// Hash支持
namespace std {
    template<>
    struct hash<tiny_vpn::network::SocketAddress> {
        size_t operator()(const tiny_vpn::network::SocketAddress& addr) const noexcept {
            size_t h1 = std::hash<tiny_vpn::IPAddress>{}(addr.ip());
            size_t h2 = std::hash<uint16_t>{}(addr.port());
            return h1 ^ (h2 << 1);
        }
    };
}

#pragma once

#include "types.h"
#include "error.h"
#include <string>
#include <array>
#include <arpa/inet.h>

namespace tiny_vpn {

class IPAddress {
public:
    // 构造函数
    IPAddress() : family_(AddressFamily::IPv4) {
        std::fill(addr_.begin(), addr_.end(), 0);
    }

    // 从字符串解析
    static Result<IPAddress, Error> fromString(const std::string& str);

    // 从二进制数据创建
    static IPAddress fromBytes(AddressFamily family, bytes_view_t bytes);

    // 获取地址族
    AddressFamily family() const { return family_; }

    // 转换为字符串
    std::string toString() const;

    // 获取原始数据
    bytes_view_t data() const {
        return bytes_view_t(addr_.data(), size());
    }

    // 获取数据大小
    size_t size() const {
        return family_ == AddressFamily::IPv4 ? 4 : 16;
    }

    // 检查是否为IPv4
    bool isIPv4() const { return family_ == AddressFamily::IPv4; }

    // 检查是否为IPv6
    bool isIPv6() const { return family_ == AddressFamily::IPv6; }

    // 比较操作符
    bool operator==(const IPAddress& other) const {
        return family_ == other.family_ &&
               std::equal(addr_.begin(), addr_.begin() + size(),
                         other.addr_.begin());
    }

    bool operator!=(const IPAddress& other) const {
        return !(*this == other);
    }

    bool operator<(const IPAddress& other) const {
        if (family_ != other.family_) {
            return family_ < other.family_;
        }
        return std::lexicographical_compare(
            addr_.begin(), addr_.begin() + size(),
            other.addr_.begin(), other.addr_.begin() + other.size()
        );
    }

private:
    AddressFamily family_;
    std::array<byte_t, 16> addr_;  // 最大支持IPv6 (16字节)
};

} // namespace tiny_vpn

// Hash支持（用于unordered_map）
namespace std {
    template<>
    struct hash<tiny_vpn::IPAddress> {
        size_t operator()(const tiny_vpn::IPAddress& addr) const noexcept {
            size_t h = 0;
            auto data = addr.data();
            for (auto byte : data) {
                h = h * 31 + byte;
            }
            return h;
        }
    };
}

#pragma once

#include <array>
#include <cstdint>
#include <cstddef>
#include <string>
#include <span>
#include <vector>
#include <optional>
#include <expected>
#include <chrono>
#include <memory>

namespace tiny_vpn {

// 地址族
enum class AddressFamily {
    IPv4,
    IPv6
};

// 基础类型别名
using byte_t = uint8_t;
using bytes_t = std::vector<byte_t>;
using bytes_view_t = std::span<const byte_t>;
using bytes_span_t = std::span<byte_t>;

// 时间类型
using time_point_t = std::chrono::steady_clock::time_point;
using duration_t = std::chrono::steady_clock::duration;
using system_time_point_t = std::chrono::system_clock::time_point;

// 密钥类型
constexpr size_t KEY_SIZE = 32;
constexpr size_t NONCE_SIZE = 12;
constexpr size_t MAC_SIZE = 16;
constexpr size_t HASH_SIZE = 32;

using key_t = std::array<byte_t, KEY_SIZE>;
using nonce_t = std::array<byte_t, NONCE_SIZE>;
using mac_t = std::array<byte_t, MAC_SIZE>;
using hash_t = std::array<byte_t, HASH_SIZE>;

// 密钥对
struct KeyPair {
    key_t public_key;
    key_t private_key;
};

// 会话密钥
struct SessionKeys {
    key_t transport_send_key;
    key_t transport_recv_key;
    uint64_t send_counter;
    uint64_t recv_counter;
    time_point_t created;
};

// 网络常量
constexpr uint16_t DEFAULT_PORT = 51820;
constexpr uint16_t DEFAULT_MTU = 1420;
constexpr size_t MAX_PACKET_SIZE = 65535;

// 协议常量
constexpr size_t HANDSHAKE_INITIATION_SIZE = 148;
constexpr size_t HANDSHAKE_RESPONSE_SIZE = 92;
constexpr size_t COOKIE_REPLY_SIZE = 64;
constexpr size_t TRANSPORT_HEADER_SIZE = 16;

// 超时和间隔
constexpr auto HANDSHAKE_TIMEOUT = std::chrono::seconds(5);
constexpr auto KEEPALIVE_INTERVAL = std::chrono::seconds(25);
constexpr auto SESSION_TIMEOUT = std::chrono::seconds(180);
constexpr auto COOKIE_LIFETIME = std::chrono::seconds(120);

// 防重放窗口大小
constexpr size_t REPLAY_WINDOW_SIZE = 2048;

// 消息类型
enum class MessageType : uint8_t {
    HANDSHAKE_INITIATION = 1,
    HANDSHAKE_RESPONSE = 2,
    COOKIE_REPLY = 3,
    TRANSPORT_DATA = 4
};

// 握手角色
enum class HandshakeRole {
    INITIATOR,   // 发起者（客户端）
    RESPONDER    // 响应者（服务器）
};

// 握手状态
enum class HandshakeState {
    INIT,
    SEND_INITIATION,
    RECEIVE_INITIATION,
    SEND_RESPONSE,
    RECEIVE_RESPONSE,
    COMPLETE
};

// C++20 Concepts
template<typename T>
concept IntegralType = std::is_integral_v<T>;

template<typename T>
concept ByteContainer = requires(T container) {
    { container.data() } -> std::convertible_to<const byte_t*>;
    { container.size() } -> std::convertible_to<size_t>;
};

} // namespace tiny_vpn

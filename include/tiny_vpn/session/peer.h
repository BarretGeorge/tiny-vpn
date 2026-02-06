#pragma once

#include "tiny_vpn/common/types.h"
#include "tiny_vpn/common/error.h"
#include "tiny_vpn/crypto/noise_protocol.h"
#include "tiny_vpn/crypto/replay_filter.h"
#include "tiny_vpn/network/socket_address.h"
#include <optional>
#include <chrono>
#include <memory>

namespace tiny_vpn::session {

// Peer状态
enum class PeerState {
    DISCONNECTED,      // 未连接
    HANDSHAKING,       // 握手中
    ESTABLISHED,       // 已建立
    KEEPALIVE,         // 保活中（空闲但保持连接）
};

// Peer统计信息
struct PeerStats {
    uint64_t tx_bytes = 0;           // 发送字节数
    uint64_t rx_bytes = 0;           // 接收字节数
    uint64_t tx_packets = 0;         // 发送数据包数
    uint64_t rx_packets = 0;         // 接收数据包数
    uint64_t handshakes = 0;         // 握手次数
    std::chrono::steady_clock::time_point last_tx;  // 最后发送时间
    std::chrono::steady_clock::time_point last_rx;  // 最后接收时间
};

// Peer对象 - 代表一个VPN对等端
class Peer {
public:
    // 构造函数
    Peer(const key_t& public_key,
         const network::SocketAddress& endpoint,
         HandshakeRole role);

    ~Peer() = default;

    // 禁止复制，允许移动
    Peer(const Peer&) = delete;
    Peer& operator=(const Peer&) = delete;
    Peer(Peer&&) = default;
    Peer& operator=(Peer&&) = default;

    // === 基本属性 ===

    const key_t& publicKey() const { return public_key_; }
    const network::SocketAddress& endpoint() const { return endpoint_; }
    void setEndpoint(const network::SocketAddress& endpoint) { endpoint_ = endpoint; }

    PeerState state() const { return state_; }
    void setState(PeerState state) { state_ = state; }

    // === 握手管理 ===

    // 获取Noise协议实例（用于握手）
    crypto::NoiseProtocol& noiseProtocol() { return noise_protocol_; }
    const crypto::NoiseProtocol& noiseProtocol() const { return noise_protocol_; }

    // 开始新的握手
    Result<bool, Error> startHandshake();

    // 完成握手并提取会话密钥
    Result<bool, Error> completeHandshake();

    // === 会话密钥管理 ===

    bool hasSessionKeys() const { return session_keys_.has_value(); }
    const SessionKeys& sessionKeys() const { return *session_keys_; }

    // 更新会话密钥（握手完成后调用）
    void setSessionKeys(const SessionKeys& keys);

    // 检查会话密钥是否过期（2分钟）
    bool isSessionExpired() const;

    // === 索引管理 ===

    uint32_t localIndex() const { return local_index_; }
    uint32_t remoteIndex() const { return remote_index_; }

    void setLocalIndex(uint32_t index) { local_index_ = index; }
    void setRemoteIndex(uint32_t index) { remote_index_ = index; }

    // === 防重放过滤 ===

    // 验证数据包计数器（防重放）
    bool validateCounter(uint64_t counter) {
        return replay_filter_.validateAndUpdate(counter);
    }

    // === 统计信息 ===

    const PeerStats& stats() const { return stats_; }

    void recordTx(size_t bytes) {
        stats_.tx_bytes += bytes;
        stats_.tx_packets++;
        stats_.last_tx = std::chrono::steady_clock::now();
    }

    void recordRx(size_t bytes) {
        stats_.rx_bytes += bytes;
        stats_.rx_packets++;
        stats_.last_rx = std::chrono::steady_clock::now();
    }

    void recordHandshake() {
        stats_.handshakes++;
    }

    // === 超时检查 ===

    // 检查是否空闲超时（180秒无活动）
    bool isIdleTimeout() const;

    // 检查是否需要发送keepalive（25秒无发送）
    bool needsKeepalive() const;

    // 获取最后活动时间
    std::chrono::steady_clock::time_point lastActivity() const {
        return std::max(stats_.last_tx, stats_.last_rx);
    }

private:
    // 基本信息
    key_t public_key_;                       // 对方的静态公钥
    network::SocketAddress endpoint_;        // 对方的网络地址
    PeerState state_;                        // 当前状态

    // 握手和加密
    crypto::NoiseProtocol noise_protocol_;   // Noise协议实例
    std::optional<SessionKeys> session_keys_; // 会话密钥

    // 索引
    uint32_t local_index_;                   // 本地索引
    uint32_t remote_index_;                  // 远程索引

    // 防重放
    crypto::ReplayFilter replay_filter_;     // 防重放过滤器

    // 统计
    PeerStats stats_;                        // 统计信息

    // 常量
    static constexpr auto SESSION_TIMEOUT = std::chrono::minutes(2);
    static constexpr auto IDLE_TIMEOUT = std::chrono::seconds(180);
    static constexpr auto KEEPALIVE_INTERVAL = std::chrono::seconds(25);
};

} // namespace tiny_vpn::session

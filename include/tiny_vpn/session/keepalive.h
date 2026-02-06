#pragma once

#include "tiny_vpn/session/peer.h"
#include "tiny_vpn/common/types.h"
#include <functional>
#include <chrono>

namespace tiny_vpn::session {

// Keepalive数据包类型
// 使用空的传输数据包作为keepalive
struct KeepalivePacket {
    static constexpr size_t SIZE = 0; // 空载荷
};

// Keepalive管理器
class KeepaliveManager {
public:
    // 回调函数类型：发送keepalive数据包
    using SendCallback = std::function<void(Peer*)>;

    KeepaliveManager() = default;
    ~KeepaliveManager() = default;

    // 设置发送回调
    void setSendCallback(SendCallback callback) {
        send_callback_ = callback;
    }

    // 检查所有peer是否需要发送keepalive
    void checkPeers(const std::vector<Peer*>& peers);

    // 检查单个peer是否需要发送keepalive
    void checkPeer(Peer* peer);

private:
    SendCallback send_callback_;
};

} // namespace tiny_vpn::session

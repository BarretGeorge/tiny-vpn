#pragma once

#include "tiny_vpn/session/peer.h"
#include "tiny_vpn/protocol/codec.h"
#include "tiny_vpn/crypto/crypto_ops.h"
#include "tiny_vpn/common/types.h"
#include "tiny_vpn/common/error.h"

namespace tiny_vpn::session {

// 数据平面 - 处理TUN和UDP之间的数据转发
class DataPlane {
public:
    DataPlane() = default;
    ~DataPlane() = default;

    // === TUN → UDP 转发 ===

    // 处理来自TUN的IP数据包
    // 输入：IP数据包原文
    // 输出：加密后的传输数据消息（用于UDP发送）
    Result<bytes_t, Error> processTunPacket(
        const bytes_t& ip_packet,
        Peer* peer
    );

    // === UDP → TUN 转发 ===

    // 处理来自UDP的传输数据消息
    // 输入：加密的传输数据消息
    // 输出：解密后的IP数据包（用于写入TUN）
    Result<bytes_t, Error> processTransportPacket(
        bytes_view_t transport_message,
        Peer* peer
    );

    // === 工具方法 ===

    // 创建keepalive数据包（空载荷）
    static Result<bytes_t, Error> createKeepalive(Peer* peer);

private:
    // 辅助方法：生成nonce（从计数器）
    static nonce_t makeNonce(uint64_t counter);
};

} // namespace tiny_vpn::session

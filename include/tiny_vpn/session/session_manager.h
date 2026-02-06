#pragma once

#include "tiny_vpn/session/peer.h"
#include "tiny_vpn/common/types.h"
#include "tiny_vpn/common/error.h"
#include <unordered_map>
#include <memory>
#include <vector>

namespace tiny_vpn::session {

// 会话管理器 - 管理所有Peer对象
class SessionManager {
public:
    SessionManager() = default;
    ~SessionManager() = default;

    // 禁止复制和移动
    SessionManager(const SessionManager&) = delete;
    SessionManager& operator=(const SessionManager&) = delete;

    // === Peer管理 ===

    // 添加Peer
    Result<Peer*, Error> addPeer(
        const key_t& public_key,
        const network::SocketAddress& endpoint,
        HandshakeRole role
    );

    // 通过公钥查找Peer
    Peer* findPeerByPublicKey(const key_t& public_key);

    // 通过本地索引查找Peer
    Peer* findPeerByLocalIndex(uint32_t index);

    // 通过远程索引查找Peer
    Peer* findPeerByRemoteIndex(uint32_t index);

    // 通过endpoint查找Peer
    Peer* findPeerByEndpoint(const network::SocketAddress& endpoint);

    // 移除Peer
    bool removePeer(const key_t& public_key);

    // 获取所有Peer
    std::vector<Peer*> getAllPeers();

    // 获取Peer数量
    size_t peerCount() const { return peers_.size(); }

    // === 索引管理 ===

    // 生成唯一的本地索引
    uint32_t generateLocalIndex();

    // 注册索引映射
    void registerIndex(uint32_t local_index, const key_t& public_key);

    // 取消注册索引映射
    void unregisterIndex(uint32_t local_index);

    // === 清理管理 ===

    // 清理过期和超时的会话
    void cleanup();

    // 清理所有会话
    void clear();

private:
    // Peer存储（按公钥索引）
    std::unordered_map<std::string, std::unique_ptr<Peer>> peers_;

    // 索引映射（本地索引 -> 公钥）
    std::unordered_map<uint32_t, std::string> local_index_map_;

    // 索引映射（远程索引 -> 公钥）
    std::unordered_map<uint32_t, std::string> remote_index_map_;

    // 辅助方法：将key_t转换为字符串用于map索引
    static std::string keyToString(const key_t& key);

    // 下一个本地索引
    uint32_t next_local_index_ = 1;
};

} // namespace tiny_vpn::session

#include "tiny_vpn/session/session_manager.h"
#include "tiny_vpn/common/logger.h"
#include <algorithm>

namespace tiny_vpn::session {

std::string SessionManager::keyToString(const key_t& key) {
    return std::string(reinterpret_cast<const char*>(key.data()), key.size());
}

Result<Peer*, Error> SessionManager::addPeer(
    const key_t& public_key,
    const network::SocketAddress& endpoint,
    HandshakeRole role) {

    std::string key_str = keyToString(public_key);

    // 检查是否已存在
    auto it = peers_.find(key_str);
    if (it != peers_.end()) {
        LOG_DEBUG("Peer already exists, returning existing peer");
        return it->second.get();
    }

    // 创建新Peer
    auto peer = std::make_unique<Peer>(public_key, endpoint, role);
    auto peer_ptr = peer.get();

    // 添加到map
    peers_[key_str] = std::move(peer);

    LOG_INFO("Added new peer: %s (total: %zu)",
             endpoint.toString().c_str(), peers_.size());

    return peer_ptr;
}

Peer* SessionManager::findPeerByPublicKey(const key_t& public_key) {
    std::string key_str = keyToString(public_key);
    auto it = peers_.find(key_str);
    return (it != peers_.end()) ? it->second.get() : nullptr;
}

Peer* SessionManager::findPeerByLocalIndex(uint32_t index) {
    auto it = local_index_map_.find(index);
    if (it == local_index_map_.end()) {
        return nullptr;
    }

    auto peer_it = peers_.find(it->second);
    return (peer_it != peers_.end()) ? peer_it->second.get() : nullptr;
}

Peer* SessionManager::findPeerByRemoteIndex(uint32_t index) {
    auto it = remote_index_map_.find(index);
    if (it == remote_index_map_.end()) {
        return nullptr;
    }

    auto peer_it = peers_.find(it->second);
    return (peer_it != peers_.end()) ? peer_it->second.get() : nullptr;
}

Peer* SessionManager::findPeerByEndpoint(const network::SocketAddress& endpoint) {
    for (auto& [key, peer] : peers_) {
        if (peer->endpoint().toString() == endpoint.toString()) {
            return peer.get();
        }
    }
    return nullptr;
}

bool SessionManager::removePeer(const key_t& public_key) {
    std::string key_str = keyToString(public_key);
    auto it = peers_.find(key_str);

    if (it == peers_.end()) {
        return false;
    }

    // 移除索引映射
    uint32_t local_idx = it->second->localIndex();
    uint32_t remote_idx = it->second->remoteIndex();

    local_index_map_.erase(local_idx);
    remote_index_map_.erase(remote_idx);

    // 移除peer
    LOG_INFO("Removed peer: %s (remaining: %zu)",
             it->second->endpoint().toString().c_str(),
             peers_.size() - 1);

    peers_.erase(it);
    return true;
}

std::vector<Peer*> SessionManager::getAllPeers() {
    std::vector<Peer*> result;
    result.reserve(peers_.size());

    for (auto& [key, peer] : peers_) {
        result.push_back(peer.get());
    }

    return result;
}

uint32_t SessionManager::generateLocalIndex() {
    // 简单递增索引，跳过0（保留值）
    uint32_t index = next_local_index_++;
    if (next_local_index_ == 0) {
        next_local_index_ = 1; // 跳过0
    }
    return index;
}

void SessionManager::registerIndex(uint32_t local_index, const key_t& public_key) {
    std::string key_str = keyToString(public_key);
    local_index_map_[local_index] = key_str;

    auto it = peers_.find(key_str);
    if (it != peers_.end()) {
        uint32_t remote_idx = it->second->remoteIndex();
        if (remote_idx != 0) {
            remote_index_map_[remote_idx] = key_str;
        }
    }

    LOG_DEBUG("Registered index mapping: local=%u -> peer", local_index);
}

void SessionManager::unregisterIndex(uint32_t local_index) {
    auto it = local_index_map_.find(local_index);
    if (it != local_index_map_.end()) {
        auto peer_it = peers_.find(it->second);
        if (peer_it != peers_.end()) {
            remote_index_map_.erase(peer_it->second->remoteIndex());
        }
        local_index_map_.erase(it);
    }
}

void SessionManager::cleanup() {
    std::vector<key_t> peers_to_remove;

    for (auto& [key_str, peer] : peers_) {
        // 检查空闲超时
        if (peer->isIdleTimeout()) {
            LOG_INFO("Peer %s idle timeout, removing",
                     peer->endpoint().toString().c_str());
            peers_to_remove.push_back(peer->publicKey());
            continue;
        }

        // 检查会话过期
        if (peer->hasSessionKeys() && peer->isSessionExpired()) {
            LOG_WARN("Peer %s session expired, need rekey",
                     peer->endpoint().toString().c_str());
            // TODO: 触发重新握手
        }
    }

    // 移除超时的peer
    for (const auto& key : peers_to_remove) {
        removePeer(key);
    }

    if (!peers_to_remove.empty()) {
        LOG_INFO("Cleaned up %zu peers", peers_to_remove.size());
    }
}

void SessionManager::clear() {
    size_t count = peers_.size();
    peers_.clear();
    local_index_map_.clear();
    remote_index_map_.clear();

    LOG_INFO("Cleared all %zu peers", count);
}

} // namespace tiny_vpn::session

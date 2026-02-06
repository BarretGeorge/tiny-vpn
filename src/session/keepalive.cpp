#include "tiny_vpn/session/keepalive.h"
#include "tiny_vpn/common/logger.h"

namespace tiny_vpn::session {

void KeepaliveManager::checkPeers(const std::vector<Peer*>& peers) {
    if (!send_callback_) {
        return;
    }

    for (auto* peer : peers) {
        checkPeer(peer);
    }
}

void KeepaliveManager::checkPeer(Peer* peer) {
    if (!peer || !send_callback_) {
        return;
    }

    // 检查是否需要发送keepalive
    if (peer->needsKeepalive()) {
        LOG_DEBUG("Sending keepalive to peer %s",
                  peer->endpoint().toString().c_str());

        // 调用回调发送keepalive
        send_callback_(peer);

        // 更新peer状态为KEEPALIVE
        if (peer->state() == PeerState::ESTABLISHED) {
            peer->setState(PeerState::KEEPALIVE);
        }
    }
}

} // namespace tiny_vpn::session

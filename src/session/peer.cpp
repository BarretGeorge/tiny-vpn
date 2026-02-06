#include "tiny_vpn/session/peer.h"
#include "tiny_vpn/common/logger.h"

namespace tiny_vpn::session {

Peer::Peer(const key_t& public_key,
           const network::SocketAddress& endpoint,
           HandshakeRole role)
    : public_key_(public_key)
    , endpoint_(endpoint)
    , state_(PeerState::DISCONNECTED)
    , noise_protocol_(role)
    , local_index_(0)
    , remote_index_(0)
{
    // 初始化统计时间
    auto now = std::chrono::steady_clock::now();
    stats_.last_tx = now;
    stats_.last_rx = now;
}

Result<bool, Error> Peer::startHandshake() {
    if (state_ == PeerState::HANDSHAKING) {
        return makeError<bool>(
            ErrorCode::INVALID_STATE,
            "Handshake already in progress"
        );
    }

    setState(PeerState::HANDSHAKING);
    stats_.handshakes++;

    LOG_INFO("Starting handshake with peer %s",
             endpoint_.toString().c_str());

    return true;
}

Result<bool, Error> Peer::completeHandshake() {
    if (state_ != PeerState::HANDSHAKING) {
        return makeError<bool>(
            ErrorCode::INVALID_STATE,
            "Not in handshaking state"
        );
    }

    if (!noise_protocol_.isComplete()) {
        return makeError<bool>(
            ErrorCode::HANDSHAKE_FAILED,
            "Noise handshake not complete"
        );
    }

    // 提取会话密钥
    auto keys_result = noise_protocol_.getSessionKeys();
    if (!keys_result) {
        return makeError<bool>(
            ErrorCode::HANDSHAKE_FAILED,
            "Failed to extract session keys"
        );
    }

    session_keys_ = *keys_result;
    local_index_ = noise_protocol_.localIndex();
    remote_index_ = noise_protocol_.remoteIndex();

    setState(PeerState::ESTABLISHED);

    LOG_INFO("Handshake complete with peer %s (local_idx=%u, remote_idx=%u)",
             endpoint_.toString().c_str(),
             local_index_, remote_index_);

    return true;
}

void Peer::setSessionKeys(const SessionKeys& keys) {
    session_keys_ = keys;
    setState(PeerState::ESTABLISHED);

    LOG_DEBUG("Session keys updated for peer %s",
              endpoint_.toString().c_str());
}

bool Peer::isSessionExpired() const {
    if (!session_keys_) {
        return true;
    }

    auto now = std::chrono::steady_clock::now();
    auto elapsed = std::chrono::duration_cast<std::chrono::seconds>(
        now - session_keys_->created
    );

    return elapsed > SESSION_TIMEOUT;
}

bool Peer::isIdleTimeout() const {
    auto now = std::chrono::steady_clock::now();
    auto last_activity = std::max(stats_.last_tx, stats_.last_rx);
    auto elapsed = std::chrono::duration_cast<std::chrono::seconds>(
        now - last_activity
    );

    return elapsed > IDLE_TIMEOUT;
}

bool Peer::needsKeepalive() const {
    if (state_ != PeerState::ESTABLISHED && state_ != PeerState::KEEPALIVE) {
        return false;
    }

    auto now = std::chrono::steady_clock::now();
    auto elapsed = std::chrono::duration_cast<std::chrono::seconds>(
        now - stats_.last_tx
    );

    return elapsed > KEEPALIVE_INTERVAL;
}

} // namespace tiny_vpn::session

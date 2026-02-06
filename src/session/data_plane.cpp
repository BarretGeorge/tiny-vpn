#include "tiny_vpn/session/data_plane.h"
#include "tiny_vpn/common/logger.h"
#include <cstring>

namespace tiny_vpn::session {

Result<bytes_t, Error> DataPlane::processTunPacket(
    const bytes_t& ip_packet,
    Peer* peer) {

    if (!peer) {
        return makeError<bytes_t>(
            ErrorCode::INVALID_ARGUMENT,
            "Peer is null"
        );
    }

    if (!peer->hasSessionKeys()) {
        return makeError<bytes_t>(
            ErrorCode::NO_SESSION_KEYS,
            "No session keys available"
        );
    }

    auto& keys = peer->sessionKeys();

    // 1. 生成nonce（从发送计数器）
    nonce_t nonce = makeNonce(keys.send_counter);

    // 2. 加密IP数据包
    // 使用ChaCha20-Poly1305 AEAD加密
    // Additional data: receiver_index
    bytes_t ad(4);
    uint32_t receiver_index_net = htonl(peer->remoteIndex());
    std::memcpy(ad.data(), &receiver_index_net, 4);

    auto encrypted_result = crypto::CryptoOps::encrypt(
        ip_packet,
        bytes_view_t(keys.transport_send_key.data(), keys.transport_send_key.size()),
        bytes_view_t(nonce.data(), nonce.size()),
        ad
    );

    if (!encrypted_result) {
        LOG_ERROR("Failed to encrypt packet: %s", encrypted_result.error().message().c_str());
        return Result<bytes_t, Error>(encrypted_result.error());
    }

    // 3. 编码为TransportData消息
    bytes_t transport_msg = protocol::Codec::encodeTransportData(
        peer->remoteIndex(),
        keys.send_counter,
        *encrypted_result
    );

    // 4. 递增发送计数器（这里直接修改，实际应该原子操作）
    const_cast<SessionKeys&>(keys).send_counter++;

    // 5. 更新统计
    peer->recordTx(transport_msg.size());

    LOG_DEBUG("Encrypted packet: %zu bytes → %zu bytes (counter=%llu)",
              ip_packet.size(), transport_msg.size(),
              static_cast<unsigned long long>(keys.send_counter - 1));

    return transport_msg;
}

Result<bytes_t, Error> DataPlane::processTransportPacket(
    bytes_view_t transport_message,
    Peer* peer) {

    if (!peer) {
        return makeError<bytes_t>(
            ErrorCode::INVALID_ARGUMENT,
            "Peer is null"
        );
    }

    if (!peer->hasSessionKeys()) {
        return makeError<bytes_t>(
            ErrorCode::NO_SESSION_KEYS,
            "No session keys available"
        );
    }

    // 1. 解析消息类型
    auto type_result = protocol::Codec::parseMessageType(transport_message);
    if (!type_result) {
        return Result<bytes_t, Error>(type_result.error());
    }

    if (*type_result != protocol::MessageType::TRANSPORT_DATA) {
        return makeError<bytes_t>(
            ErrorCode::INVALID_PACKET,
            "Not a transport data packet"
        );
    }

    // 2. 解析传输数据头部
    auto header_result = protocol::Codec::decodeTransportDataHeader(transport_message);
    if (!header_result) {
        return Result<bytes_t, Error>(header_result.error());
    }

    auto& header = *header_result;

    // 3. 验证接收方索引
    if (header.receiver_index != peer->localIndex()) {
        return makeError<bytes_t>(
            ErrorCode::INVALID_PACKET,
            string_format("Invalid receiver index: %u (expected %u)",
                         header.receiver_index, peer->localIndex())
        );
    }

    // 4. 防重放检查
    if (!peer->validateCounter(header.counter)) {
        return makeError<bytes_t>(
            ErrorCode::REPLAY_ATTACK,
            string_format("Replay attack detected: counter=%llu",
                         static_cast<unsigned long long>(header.counter))
        );
    }

    // 5. 提取加密载荷
    auto payload_result = protocol::Codec::extractTransportPayload(transport_message);
    if (!payload_result) {
        return Result<bytes_t, Error>(payload_result.error());
    }

    // 6. 生成nonce
    nonce_t nonce = makeNonce(header.counter);

    // 7. 准备additional data
    bytes_t ad(4);
    uint32_t receiver_index_net = htonl(header.receiver_index);
    std::memcpy(ad.data(), &receiver_index_net, 4);

    // 8. 解密数据包
    auto& keys = peer->sessionKeys();
    auto decrypted_result = crypto::CryptoOps::decrypt(
        *payload_result,
        bytes_view_t(keys.transport_recv_key.data(), keys.transport_recv_key.size()),
        bytes_view_t(nonce.data(), nonce.size()),
        ad
    );

    if (!decrypted_result) {
        LOG_ERROR("Failed to decrypt packet: %s",
                  decrypted_result.error().message().c_str());
        return Result<bytes_t, Error>(decrypted_result.error());
    }

    // 9. 更新统计
    peer->recordRx(transport_message.size());

    // 10. 检查是否是keepalive（空载荷）
    if (decrypted_result->empty()) {
        LOG_DEBUG("Received keepalive from peer %s",
                  peer->endpoint().toString().c_str());
        // Keepalive不需要转发到TUN
        return bytes_t(); // 返回空数据
    }

    LOG_DEBUG("Decrypted packet: %zu bytes → %zu bytes (counter=%llu)",
              transport_message.size(), decrypted_result->size(),
              static_cast<unsigned long long>(header.counter));

    return *decrypted_result;
}

Result<bytes_t, Error> DataPlane::createKeepalive(Peer* peer) {
    if (!peer) {
        return makeError<bytes_t>(
            ErrorCode::INVALID_ARGUMENT,
            "Peer is null"
        );
    }

    if (!peer->hasSessionKeys()) {
        return makeError<bytes_t>(
            ErrorCode::NO_SESSION_KEYS,
            "No session keys available"
        );
    }

    // Keepalive是一个空载荷的传输数据包
    bytes_t empty_payload;

    auto& keys = peer->sessionKeys();
    nonce_t nonce = makeNonce(keys.send_counter);

    // 加密空载荷
    bytes_t ad(4);
    uint32_t receiver_index_net = htonl(peer->remoteIndex());
    std::memcpy(ad.data(), &receiver_index_net, 4);

    auto encrypted_result = crypto::CryptoOps::encrypt(
        empty_payload,
        bytes_view_t(keys.transport_send_key.data(), keys.transport_send_key.size()),
        bytes_view_t(nonce.data(), nonce.size()),
        ad
    );

    if (!encrypted_result) {
        return Result<bytes_t, Error>(encrypted_result.error());
    }

    // 编码为TransportData消息
    bytes_t transport_msg = protocol::Codec::encodeTransportData(
        peer->remoteIndex(),
        keys.send_counter,
        *encrypted_result
    );

    // 递增发送计数器
    const_cast<SessionKeys&>(keys).send_counter++;

    // 更新统计
    peer->recordTx(transport_msg.size());

    LOG_DEBUG("Created keepalive packet: %zu bytes", transport_msg.size());

    return transport_msg;
}

nonce_t DataPlane::makeNonce(uint64_t counter) {
    nonce_t nonce;
    nonce.fill(0);

    // 将64位计数器放入nonce的后8字节（小端序）
    for (size_t i = 0; i < 8; ++i) {
        nonce[4 + i] = static_cast<byte_t>((counter >> (i * 8)) & 0xFF);
    }

    return nonce;
}

} // namespace tiny_vpn::session

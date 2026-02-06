#include "tiny_vpn/protocol/codec.h"
#include "tiny_vpn/common/logger.h"
#include <cstring>
#include <arpa/inet.h>

namespace tiny_vpn::protocol {

// === 编码方法 ===

bytes_t Codec::encodeHandshakeInitiation(
    uint32_t sender_index,
    const key_t& ephemeral,
    const bytes_t& encrypted_static,
    const bytes_t& encrypted_timestamp) {

    bytes_t message(HandshakeInitiationMessage::SIZE);
    size_t offset = 0;

    // 消息头
    message[offset++] = static_cast<byte_t>(MessageType::HANDSHAKE_INITIATION);
    message[offset++] = 0; // reserved
    message[offset++] = 0;
    message[offset++] = 0;

    // 发送方索引
    writeU32(message.data() + offset, sender_index);
    offset += 4;

    // 临时公钥
    std::memcpy(message.data() + offset, ephemeral.data(), ephemeral.size());
    offset += ephemeral.size();

    // 加密的静态公钥 (48字节)
    std::memcpy(message.data() + offset, encrypted_static.data(), encrypted_static.size());
    offset += encrypted_static.size();

    // 加密的时间戳 (28字节)
    std::memcpy(message.data() + offset, encrypted_timestamp.data(), encrypted_timestamp.size());
    offset += encrypted_timestamp.size();

    // MAC1 和 MAC2 (暂时填充0，实际应该计算)
    std::memset(message.data() + offset, 0, 32);

    return message;
}

bytes_t Codec::encodeHandshakeResponse(
    uint32_t sender_index,
    uint32_t receiver_index,
    const key_t& ephemeral,
    const bytes_t& encrypted_nothing) {

    bytes_t message(HandshakeResponseMessage::SIZE);
    size_t offset = 0;

    // 消息头
    message[offset++] = static_cast<byte_t>(MessageType::HANDSHAKE_RESPONSE);
    message[offset++] = 0; // reserved
    message[offset++] = 0;
    message[offset++] = 0;

    // 发送方索引
    writeU32(message.data() + offset, sender_index);
    offset += 4;

    // 接收方索引
    writeU32(message.data() + offset, receiver_index);
    offset += 4;

    // 临时公钥
    std::memcpy(message.data() + offset, ephemeral.data(), ephemeral.size());
    offset += ephemeral.size();

    // 加密的空载荷 (16字节)
    std::memcpy(message.data() + offset, encrypted_nothing.data(), encrypted_nothing.size());
    offset += encrypted_nothing.size();

    // MAC1 和 MAC2 (暂时填充0)
    std::memset(message.data() + offset, 0, 32);

    return message;
}

bytes_t Codec::encodeTransportData(
    uint32_t receiver_index,
    uint64_t counter,
    const bytes_t& encrypted_payload) {

    bytes_t message(TransportDataHeader::SIZE + encrypted_payload.size());
    size_t offset = 0;

    // 消息头
    message[offset++] = static_cast<byte_t>(MessageType::TRANSPORT_DATA);
    message[offset++] = 0; // reserved
    message[offset++] = 0;
    message[offset++] = 0;

    // 接收方索引
    writeU32(message.data() + offset, receiver_index);
    offset += 4;

    // 计数器
    writeU64(message.data() + offset, counter);
    offset += 8;

    // 加密的载荷（包含MAC）
    std::memcpy(message.data() + offset, encrypted_payload.data(), encrypted_payload.size());

    return message;
}

// === 解码方法 ===

Result<MessageType, Error> Codec::parseMessageType(bytes_view_t data) {
    if (data.size() < sizeof(MessageHeader)) {
        return makeError<MessageType>(
            ErrorCode::INVALID_PACKET,
            string_format("Packet too small: %zu bytes", data.size())
        );
    }

    MessageType type = static_cast<MessageType>(data[0]);

    // 验证消息类型
    if (type != MessageType::HANDSHAKE_INITIATION &&
        type != MessageType::HANDSHAKE_RESPONSE &&
        type != MessageType::COOKIE_REPLY &&
        type != MessageType::TRANSPORT_DATA) {
        return makeError<MessageType>(
            ErrorCode::INVALID_PACKET,
            string_format("Invalid message type: %d", static_cast<int>(type))
        );
    }

    return type;
}

Result<HandshakeInitiationMessage, Error> Codec::decodeHandshakeInitiation(
    bytes_view_t data) {

    if (data.size() != HandshakeInitiationMessage::SIZE) {
        return makeError<HandshakeInitiationMessage>(
            ErrorCode::INVALID_PACKET,
            string_format("Invalid handshake initiation size: %zu (expected %zu)",
                         data.size(), HandshakeInitiationMessage::SIZE)
        );
    }

    HandshakeInitiationMessage msg;
    size_t offset = 0;

    // 消息头
    msg.header.type = data[offset++];
    msg.header.reserved[0] = data[offset++];
    msg.header.reserved[1] = data[offset++];
    msg.header.reserved[2] = data[offset++];

    // 验证消息类型
    if (msg.header.getType() != MessageType::HANDSHAKE_INITIATION) {
        return makeError<HandshakeInitiationMessage>(
            ErrorCode::INVALID_PACKET,
            "Message type mismatch"
        );
    }

    // 发送方索引
    msg.sender_index = readU32(data.data() + offset);
    offset += 4;

    // 临时公钥
    std::memcpy(msg.ephemeral, data.data() + offset, 32);
    offset += 32;

    // 加密的静态公钥
    std::memcpy(msg.encrypted_static, data.data() + offset, 48);
    offset += 48;

    // 加密的时间戳
    std::memcpy(msg.encrypted_timestamp, data.data() + offset, 28);
    offset += 28;

    // MAC1 和 MAC2
    std::memcpy(msg.mac1, data.data() + offset, 16);
    offset += 16;
    std::memcpy(msg.mac2, data.data() + offset, 16);

    return msg;
}

Result<HandshakeResponseMessage, Error> Codec::decodeHandshakeResponse(
    bytes_view_t data) {

    if (data.size() != HandshakeResponseMessage::SIZE) {
        return makeError<HandshakeResponseMessage>(
            ErrorCode::INVALID_PACKET,
            string_format("Invalid handshake response size: %zu (expected %zu)",
                         data.size(), HandshakeResponseMessage::SIZE)
        );
    }

    HandshakeResponseMessage msg;
    size_t offset = 0;

    // 消息头
    msg.header.type = data[offset++];
    msg.header.reserved[0] = data[offset++];
    msg.header.reserved[1] = data[offset++];
    msg.header.reserved[2] = data[offset++];

    // 验证消息类型
    if (msg.header.getType() != MessageType::HANDSHAKE_RESPONSE) {
        return makeError<HandshakeResponseMessage>(
            ErrorCode::INVALID_PACKET,
            "Message type mismatch"
        );
    }

    // 发送方索引
    msg.sender_index = readU32(data.data() + offset);
    offset += 4;

    // 接收方索引
    msg.receiver_index = readU32(data.data() + offset);
    offset += 4;

    // 临时公钥
    std::memcpy(msg.ephemeral, data.data() + offset, 32);
    offset += 32;

    // 加密的空载荷
    std::memcpy(msg.encrypted_nothing, data.data() + offset, 16);
    offset += 16;

    // MAC1 和 MAC2
    std::memcpy(msg.mac1, data.data() + offset, 16);
    offset += 16;
    std::memcpy(msg.mac2, data.data() + offset, 16);

    return msg;
}

Result<TransportDataHeader, Error> Codec::decodeTransportDataHeader(
    bytes_view_t data) {

    if (data.size() < TransportDataHeader::SIZE) {
        return makeError<TransportDataHeader>(
            ErrorCode::INVALID_PACKET,
            string_format("Packet too small for transport header: %zu bytes", data.size())
        );
    }

    TransportDataHeader header;
    size_t offset = 0;

    // 消息头
    header.header.type = data[offset++];
    header.header.reserved[0] = data[offset++];
    header.header.reserved[1] = data[offset++];
    header.header.reserved[2] = data[offset++];

    // 验证消息类型
    if (header.header.getType() != MessageType::TRANSPORT_DATA) {
        return makeError<TransportDataHeader>(
            ErrorCode::INVALID_PACKET,
            "Message type mismatch"
        );
    }

    // 接收方索引
    header.receiver_index = readU32(data.data() + offset);
    offset += 4;

    // 计数器
    header.counter = readU64(data.data() + offset);

    return header;
}

Result<bytes_t, Error> Codec::extractTransportPayload(bytes_view_t data) {
    if (data.size() <= TransportDataHeader::SIZE) {
        return makeError<bytes_t>(
            ErrorCode::INVALID_PACKET,
            "No payload in transport data packet"
        );
    }

    // 跳过头部，提取加密载荷（包含MAC）
    bytes_t payload(
        data.begin() + TransportDataHeader::SIZE,
        data.end()
    );

    return payload;
}

// === 辅助方法：字节序转换 ===

void Codec::writeU32(byte_t* buffer, uint32_t value) {
    uint32_t network_order = htonl(value);
    std::memcpy(buffer, &network_order, sizeof(uint32_t));
}

void Codec::writeU64(byte_t* buffer, uint64_t value) {
    // 网络字节序：大端
    buffer[0] = (value >> 56) & 0xFF;
    buffer[1] = (value >> 48) & 0xFF;
    buffer[2] = (value >> 40) & 0xFF;
    buffer[3] = (value >> 32) & 0xFF;
    buffer[4] = (value >> 24) & 0xFF;
    buffer[5] = (value >> 16) & 0xFF;
    buffer[6] = (value >> 8) & 0xFF;
    buffer[7] = value & 0xFF;
}

uint32_t Codec::readU32(const byte_t* buffer) {
    uint32_t network_order;
    std::memcpy(&network_order, buffer, sizeof(uint32_t));
    return ntohl(network_order);
}

uint64_t Codec::readU64(const byte_t* buffer) {
    // 网络字节序：大端
    return (static_cast<uint64_t>(buffer[0]) << 56) |
           (static_cast<uint64_t>(buffer[1]) << 48) |
           (static_cast<uint64_t>(buffer[2]) << 40) |
           (static_cast<uint64_t>(buffer[3]) << 32) |
           (static_cast<uint64_t>(buffer[4]) << 24) |
           (static_cast<uint64_t>(buffer[5]) << 16) |
           (static_cast<uint64_t>(buffer[6]) << 8) |
           static_cast<uint64_t>(buffer[7]);
}

} // namespace tiny_vpn::protocol

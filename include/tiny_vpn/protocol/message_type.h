#pragma once

#include "tiny_vpn/common/types.h"

namespace tiny_vpn::protocol {

// 消息类型（WireGuard风格）
enum class MessageType : uint8_t {
    RESERVED = 0,
    HANDSHAKE_INITIATION = 1,  // 握手初始化
    HANDSHAKE_RESPONSE = 2,    // 握手响应
    COOKIE_REPLY = 3,          // Cookie响应（防DDoS）
    TRANSPORT_DATA = 4         // 数据传输
};

// 消息头部（所有消息的前4字节）
struct MessageHeader {
    uint8_t type;              // 消息类型
    uint8_t reserved[3];       // 保留字段（未来使用）

    void setType(MessageType t) {
        type = static_cast<uint8_t>(t);
    }

    MessageType getType() const {
        return static_cast<MessageType>(type);
    }
} __attribute__((packed));

// 握手初始化消息 (148字节)
struct HandshakeInitiationMessage {
    MessageHeader header;              // 4字节
    uint32_t sender_index;            // 发送方索引
    uint8_t ephemeral[32];            // 临时公钥 (Curve25519)
    uint8_t encrypted_static[48];     // 加密的静态公钥 + MAC (32 + 16)
    uint8_t encrypted_timestamp[28];  // 加密的时间戳 + MAC (12 + 16)
    uint8_t mac1[16];                 // MAC1 (用于防DDoS)
    uint8_t mac2[16];                 // MAC2 (可选Cookie)

    static constexpr size_t SIZE = 148;
} __attribute__((packed));

// 握手响应消息 (92字节)
struct HandshakeResponseMessage {
    MessageHeader header;          // 4字节
    uint32_t sender_index;        // 发送方索引
    uint32_t receiver_index;      // 接收方索引
    uint8_t ephemeral[32];        // 临时公钥
    uint8_t encrypted_nothing[16]; // 空载荷 + MAC（用于确认）
    uint8_t mac1[16];             // MAC1
    uint8_t mac2[16];             // MAC2

    static constexpr size_t SIZE = 92;
} __attribute__((packed));

// Cookie响应消息 (64字节)
struct CookieReplyMessage {
    MessageHeader header;          // 4字节
    uint32_t receiver_index;      // 接收方索引
    uint8_t nonce[24];            // Nonce
    uint8_t encrypted_cookie[32]; // 加密的Cookie + MAC

    static constexpr size_t SIZE = 64;
} __attribute__((packed));

// 传输数据消息头部 (16字节 + 载荷 + 16字节MAC)
struct TransportDataHeader {
    MessageHeader header;      // 4字节
    uint32_t receiver_index;  // 接收方索引
    uint64_t counter;         // 数据包计数器（用于防重放）

    static constexpr size_t SIZE = 16;
} __attribute__((packed));

// 静态断言确保结构体大小正确
static_assert(sizeof(MessageHeader) == 4, "MessageHeader must be 4 bytes");
static_assert(sizeof(HandshakeInitiationMessage) == HandshakeInitiationMessage::SIZE,
             "HandshakeInitiationMessage size mismatch");
static_assert(sizeof(HandshakeResponseMessage) == HandshakeResponseMessage::SIZE,
             "HandshakeResponseMessage size mismatch");
static_assert(sizeof(CookieReplyMessage) == CookieReplyMessage::SIZE,
             "CookieReplyMessage size mismatch");
static_assert(sizeof(TransportDataHeader) == TransportDataHeader::SIZE,
             "TransportDataHeader size mismatch");

} // namespace tiny_vpn::protocol

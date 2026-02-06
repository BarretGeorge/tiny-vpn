#pragma once

#include "tiny_vpn/common/types.h"
#include "tiny_vpn/common/error.h"
#include "tiny_vpn/protocol/message_type.h"
#include <optional>

namespace tiny_vpn::protocol {

// 协议编解码器
class Codec {
public:
    // === 握手消息编码 ===

    // 编码握手初始化消息
    static bytes_t encodeHandshakeInitiation(
        uint32_t sender_index,
        const key_t& ephemeral,
        const bytes_t& encrypted_static,
        const bytes_t& encrypted_timestamp
    );

    // 编码握手响应消息
    static bytes_t encodeHandshakeResponse(
        uint32_t sender_index,
        uint32_t receiver_index,
        const key_t& ephemeral,
        const bytes_t& encrypted_nothing
    );

    // === 传输消息编码 ===

    // 编码传输数据消息
    static bytes_t encodeTransportData(
        uint32_t receiver_index,
        uint64_t counter,
        const bytes_t& encrypted_payload
    );

    // === 消息解码 ===

    // 解析消息类型（从前4字节）
    static Result<MessageType, Error> parseMessageType(bytes_view_t data);

    // 解码握手初始化消息
    static Result<HandshakeInitiationMessage, Error> decodeHandshakeInitiation(
        bytes_view_t data
    );

    // 解码握手响应消息
    static Result<HandshakeResponseMessage, Error> decodeHandshakeResponse(
        bytes_view_t data
    );

    // 解码传输数据消息头部
    static Result<TransportDataHeader, Error> decodeTransportDataHeader(
        bytes_view_t data
    );

    // 提取传输数据载荷（去除头部和MAC）
    static Result<bytes_t, Error> extractTransportPayload(bytes_view_t data);

private:
    // 辅助方法：字节序转换
    static void writeU32(byte_t* buffer, uint32_t value);
    static void writeU64(byte_t* buffer, uint64_t value);
    static uint32_t readU32(const byte_t* buffer);
    static uint64_t readU64(const byte_t* buffer);
};

} // namespace tiny_vpn::protocol

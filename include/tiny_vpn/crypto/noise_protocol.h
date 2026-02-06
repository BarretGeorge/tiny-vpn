#pragma once

#include "tiny_vpn/common/types.h"
#include "tiny_vpn/common/error.h"
#include <optional>
#include <array>

namespace tiny_vpn::crypto {

// Noise协议实现（Noise_IKpsk2模式）
// IK: Initiator knows responder's static key
// psk2: Pre-shared key mixed in after second message
class NoiseProtocol {
public:
    explicit NoiseProtocol(HandshakeRole role);
    ~NoiseProtocol();

    // 设置本地静态密钥对
    void setLocalStaticKey(const KeyPair& keypair);

    // 设置远程静态公钥（仅Initiator需要）
    void setRemoteStaticKey(const key_t& public_key);

    // 设置预共享密钥（可选，增强安全性）
    void setPresharedKey(const key_t& psk);

    // 获取当前握手状态
    HandshakeState state() const { return state_; }

    // 检查握手是否完成
    bool isComplete() const { return state_ == HandshakeState::COMPLETE; }

    // === Initiator方法 ===

    // 创建握手初始化消息
    Result<bytes_t, Error> createInitiation();

    // 处理握手响应消息
    Result<bool, Error> processResponse(bytes_view_t message);

    // === Responder方法 ===

    // 处理握手初始化消息
    Result<bool, Error> processInitiation(bytes_view_t message);

    // 创建握手响应消息
    Result<bytes_t, Error> createResponse();

    // === 会话密钥访问 ===

    // 获取派生的会话密钥
    Result<SessionKeys, Error> getSessionKeys() const;

    // 获取本地索引
    uint32_t localIndex() const { return local_index_; }

    // 获取远程索引
    uint32_t remoteIndex() const { return remote_index_; }

private:
    HandshakeRole role_;
    HandshakeState state_;

    // 密钥材料
    std::optional<KeyPair> local_static_keypair_;
    std::optional<key_t> remote_static_key_;
    std::optional<key_t> preshared_key_;

    // 临时密钥对（握手期间）
    std::optional<KeyPair> local_ephemeral_keypair_;
    std::optional<key_t> remote_ephemeral_key_;

    // Noise协议状态
    hash_t chaining_key_;  // 链式密钥（用于密钥派生）
    hash_t hash_;          // 握手哈希（用于认证）

    // 会话索引
    uint32_t local_index_;
    uint32_t remote_index_;

    // 派生的会话密钥
    std::optional<SessionKeys> session_keys_;

    // 内部辅助方法
    void initializeHash();
    void mixHash(bytes_view_t data);
    void mixKey(bytes_view_t input_key_material);
    Result<bytes_t, Error> encryptAndHash(bytes_view_t plaintext);
    Result<bytes_t, Error> decryptAndHash(bytes_view_t ciphertext);
    Result<bool, Error> deriveSessionKeys();
};

} // namespace tiny_vpn::crypto

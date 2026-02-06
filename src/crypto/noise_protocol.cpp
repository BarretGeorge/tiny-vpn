#include "tiny_vpn/crypto/noise_protocol.h"
#include "tiny_vpn/crypto/crypto_ops.h"
#include "tiny_vpn/common/logger.h"
#include <cstring>
#include <random>
#include <algorithm>

namespace tiny_vpn::crypto {

// Noise协议标识符
static const char* NOISE_PROTOCOL_NAME = "Noise_IKpsk2_25519_ChaChaPoly_BLAKE2s";

NoiseProtocol::NoiseProtocol(HandshakeRole role)
    : role_(role),
      state_(HandshakeState::INIT),
      local_index_(0),
      remote_index_(0) {

    // 生成随机的本地索引
    std::random_device rd;
    std::mt19937 gen(rd());
    std::uniform_int_distribution<uint32_t> dis;
    local_index_ = dis(gen);

    // 初始化hash和chaining_key为零
    std::fill(chaining_key_.begin(), chaining_key_.end(), 0);
    std::fill(hash_.begin(), hash_.end(), 0);
}

NoiseProtocol::~NoiseProtocol() {
    // 安全清零敏感数据
    CryptoOps::secureZero(bytes_span_t(chaining_key_.data(), chaining_key_.size()));
    CryptoOps::secureZero(bytes_span_t(hash_.data(), hash_.size()));
}

void NoiseProtocol::setLocalStaticKey(const KeyPair& keypair) {
    local_static_keypair_ = keypair;
}

void NoiseProtocol::setRemoteStaticKey(const key_t& public_key) {
    remote_static_key_ = public_key;
}

void NoiseProtocol::setPresharedKey(const key_t& psk) {
    preshared_key_ = psk;
}

void NoiseProtocol::initializeHash() {
    // hash = HASH(NOISE_PROTOCOL_NAME)
    auto result = CryptoOps::hash(bytes_view_t(
        reinterpret_cast<const byte_t*>(NOISE_PROTOCOL_NAME),
        std::strlen(NOISE_PROTOCOL_NAME)
    ));

    if (result) {
        hash_ = *result;
        chaining_key_ = hash_;
    }
}

void NoiseProtocol::mixHash(bytes_view_t data) {
    // hash = HASH(hash || data)
    bytes_t input;
    input.insert(input.end(), hash_.begin(), hash_.end());
    input.insert(input.end(), data.begin(), data.end());

    auto result = CryptoOps::hash(input);
    if (result) {
        hash_ = *result;
    }
}

void NoiseProtocol::mixKey(bytes_view_t input_key_material) {
    // (chaining_key, temp_key) = HKDF(chaining_key, input_key_material, 2)
    bytes_t salt(chaining_key_.begin(), chaining_key_.end());
    bytes_t info; // 空info

    auto result = CryptoOps::hkdf(input_key_material, salt, info, 64);
    if (result) {
        std::copy_n(result->begin(), 32, chaining_key_.begin());
    }
}

Result<bytes_t, Error> NoiseProtocol::encryptAndHash(bytes_view_t plaintext) {
    // 使用chaining_key作为密钥加密
    key_t key;
    std::copy_n(chaining_key_.begin(), key.size(), key.begin());

    // 使用hash的前12字节作为nonce
    nonce_t nonce;
    std::fill(nonce.begin(), nonce.end(), 0);
    std::copy_n(hash_.begin(), std::min(nonce.size(), hash_.size()), nonce.begin());

    auto ciphertext_result = CryptoOps::encrypt(
        plaintext,
        bytes_view_t(key.data(), key.size()),
        bytes_view_t(nonce.data(), nonce.size()),
        bytes_view_t(hash_.data(), hash_.size())  // 使用hash作为AD
    );

    if (!ciphertext_result) {
        return Result<bytes_t, Error>(ciphertext_result.error());
    }

    mixHash(*ciphertext_result);
    return *ciphertext_result;
}

Result<bytes_t, Error> NoiseProtocol::decryptAndHash(bytes_view_t ciphertext) {
    // 使用chaining_key作为密钥解密
    key_t key;
    std::copy_n(chaining_key_.begin(), key.size(), key.begin());

    // 使用hash的前12字节作为nonce
    nonce_t nonce;
    std::fill(nonce.begin(), nonce.end(), 0);
    std::copy_n(hash_.begin(), std::min(nonce.size(), hash_.size()), nonce.begin());

    auto plaintext_result = CryptoOps::decrypt(
        ciphertext,
        bytes_view_t(key.data(), key.size()),
        bytes_view_t(nonce.data(), nonce.size()),
        bytes_view_t(hash_.data(), hash_.size())  // 使用hash作为AD
    );

    if (!plaintext_result) {
        return Result<bytes_t, Error>(plaintext_result.error());
    }

    mixHash(ciphertext);
    return *plaintext_result;
}

Result<bytes_t, Error> NoiseProtocol::createInitiation() {
    if (role_ != HandshakeRole::INITIATOR) {
        return makeError<bytes_t>(
            ErrorCode::HANDSHAKE_FAILED,
            "Only initiator can create initiation message"
        );
    }

    if (!local_static_keypair_ || !remote_static_key_) {
        return makeError<bytes_t>(
            ErrorCode::HANDSHAKE_FAILED,
            "Missing keys for initiation"
        );
    }

    initializeHash();

    // 1. e = GENERATE_KEYPAIR()
    local_ephemeral_keypair_ = CryptoOps::generateKeyPair();

    // 2. MixHash(e.public_key)
    mixHash(bytes_view_t(local_ephemeral_keypair_->public_key.data(),
                        local_ephemeral_keypair_->public_key.size()));

    // 3. es = DH(e.private_key, rs)
    auto es_result = CryptoOps::dhExchange(
        local_ephemeral_keypair_->private_key,
        *remote_static_key_
    );
    if (!es_result) {
        return Result<bytes_t, Error>(es_result.error());
    }
    mixKey(bytes_view_t(es_result->data(), es_result->size()));

    // 4. 加密静态公钥: encrypted_static = ENCRYPT(s.public_key)
    auto encrypted_static = encryptAndHash(
        bytes_view_t(local_static_keypair_->public_key.data(),
                    local_static_keypair_->public_key.size())
    );
    if (!encrypted_static) {
        return Result<bytes_t, Error>(encrypted_static.error());
    }

    // 5. ss = DH(s.private_key, rs)
    auto ss_result = CryptoOps::dhExchange(
        local_static_keypair_->private_key,
        *remote_static_key_
    );
    if (!ss_result) {
        return Result<bytes_t, Error>(ss_result.error());
    }
    mixKey(bytes_view_t(ss_result->data(), ss_result->size()));

    // 6. 加密时间戳
    uint64_t timestamp = std::chrono::system_clock::now().time_since_epoch().count();
    bytes_t timestamp_bytes(sizeof(timestamp));
    std::memcpy(timestamp_bytes.data(), &timestamp, sizeof(timestamp));

    auto encrypted_timestamp = encryptAndHash(timestamp_bytes);
    if (!encrypted_timestamp) {
        return Result<bytes_t, Error>(encrypted_timestamp.error());
    }

    // 构造消息
    bytes_t message;
    message.push_back(1); // 消息类型
    message.push_back(0); // 保留
    message.push_back(0);
    message.push_back(0);

    // sender_index (4字节)
    message.push_back((local_index_ >> 0) & 0xFF);
    message.push_back((local_index_ >> 8) & 0xFF);
    message.push_back((local_index_ >> 16) & 0xFF);
    message.push_back((local_index_ >> 24) & 0xFF);

    // ephemeral public key (32字节)
    message.insert(message.end(),
                  local_ephemeral_keypair_->public_key.begin(),
                  local_ephemeral_keypair_->public_key.end());

    // encrypted_static (48字节)
    message.insert(message.end(), encrypted_static->begin(), encrypted_static->end());

    // encrypted_timestamp (28字节)
    message.insert(message.end(), encrypted_timestamp->begin(), encrypted_timestamp->end());

    // MAC1 和 MAC2 (暂时填零)
    message.insert(message.end(), 32, 0);

    state_ = HandshakeState::SEND_INITIATION;
    LOG_INFO("Created handshake initiation message (%zu bytes)", message.size());

    return message;
}

Result<bool, Error> NoiseProtocol::processResponse(bytes_view_t message) {
    if (role_ != HandshakeRole::INITIATOR) {
        return makeError<bool>(
            ErrorCode::HANDSHAKE_FAILED,
            "Only initiator can process response message"
        );
    }

    if (message.size() < 92) {
        return makeError<bool>(
            ErrorCode::INVALID_PACKET,
            string_format("Response message too short: %zu bytes", message.size())
        );
    }

    // 解析消息
    size_t offset = 4; // 跳过header

    // sender_index
    std::memcpy(&remote_index_, message.data() + offset, 4);
    offset += 4;

    // receiver_index (应该匹配我们的local_index)
    uint32_t receiver_idx;
    std::memcpy(&receiver_idx, message.data() + offset, 4);
    offset += 4;

    if (receiver_idx != local_index_) {
        return makeError<bool>(
            ErrorCode::HANDSHAKE_FAILED,
            "Receiver index mismatch"
        );
    }

    // ephemeral public key (32字节)
    remote_ephemeral_key_ = key_t();
    std::copy_n(message.begin() + offset, 32, remote_ephemeral_key_->begin());
    offset += 32;

    // MixHash(remote_ephemeral)
    mixHash(bytes_view_t(remote_ephemeral_key_->data(), remote_ephemeral_key_->size()));

    // ee = DH(e.private_key, re)
    auto ee_result = CryptoOps::dhExchange(
        local_ephemeral_keypair_->private_key,
        *remote_ephemeral_key_
    );
    if (!ee_result) {
        return Result<bool, Error>(ee_result.error());
    }
    mixKey(bytes_view_t(ee_result->data(), ee_result->size()));

    // se = DH(s.private_key, re)
    auto se_result = CryptoOps::dhExchange(
        local_static_keypair_->private_key,
        *remote_ephemeral_key_
    );
    if (!se_result) {
        return Result<bool, Error>(se_result.error());
    }
    mixKey(bytes_view_t(se_result->data(), se_result->size()));

    // 混入预共享密钥
    if (preshared_key_) {
        mixKey(bytes_view_t(preshared_key_->data(), preshared_key_->size()));
    }

    // 解密并验证empty payload (16字节)
    bytes_view_t encrypted_nothing(message.data() + offset, 16);
    auto nothing_result = decryptAndHash(encrypted_nothing);
    if (!nothing_result) {
        return Result<bool, Error>(nothing_result.error());
    }

    state_ = HandshakeState::COMPLETE;
    LOG_INFO("Processed handshake response message");

    // 派生会话密钥
    return deriveSessionKeys();
}

Result<bool, Error> NoiseProtocol::processInitiation(bytes_view_t message) {
    if (role_ != HandshakeRole::RESPONDER) {
        return makeError<bool>(
            ErrorCode::HANDSHAKE_FAILED,
            "Only responder can process initiation message"
        );
    }

    if (message.size() < 148) {
        return makeError<bool>(
            ErrorCode::INVALID_PACKET,
            string_format("Initiation message too short: %zu bytes", message.size())
        );
    }

    if (!local_static_keypair_) {
        return makeError<bool>(
            ErrorCode::HANDSHAKE_FAILED,
            "Missing local static key"
        );
    }

    initializeHash();

    size_t offset = 4; // 跳过header

    // sender_index
    std::memcpy(&remote_index_, message.data() + offset, 4);
    offset += 4;

    // ephemeral public key (32字节)
    remote_ephemeral_key_ = key_t();
    std::copy_n(message.begin() + offset, 32, remote_ephemeral_key_->begin());
    offset += 32;

    // MixHash(remote_ephemeral)
    mixHash(bytes_view_t(remote_ephemeral_key_->data(), remote_ephemeral_key_->size()));

    // es = DH(s.private_key, re)
    auto es_result = CryptoOps::dhExchange(
        local_static_keypair_->private_key,
        *remote_ephemeral_key_
    );
    if (!es_result) {
        return Result<bool, Error>(es_result.error());
    }
    mixKey(bytes_view_t(es_result->data(), es_result->size()));

    // 解密静态公钥 (48字节)
    bytes_view_t encrypted_static(message.data() + offset, 48);
    auto static_key_result = decryptAndHash(encrypted_static);
    if (!static_key_result) {
        return Result<bool, Error>(static_key_result.error());
    }
    offset += 48;

    remote_static_key_ = key_t();
    std::copy_n(static_key_result->begin(), 32, remote_static_key_->begin());

    // ss = DH(s.private_key, rs)
    auto ss_result = CryptoOps::dhExchange(
        local_static_keypair_->private_key,
        *remote_static_key_
    );
    if (!ss_result) {
        return Result<bool, Error>(ss_result.error());
    }
    mixKey(bytes_view_t(ss_result->data(), ss_result->size()));

    // 解密时间戳 (28字节)
    bytes_view_t encrypted_timestamp(message.data() + offset, 28);
    auto timestamp_result = decryptAndHash(encrypted_timestamp);
    if (!timestamp_result) {
        return Result<bool, Error>(timestamp_result.error());
    }

    // TODO: 验证时间戳是否在合理范围内

    state_ = HandshakeState::RECEIVE_INITIATION;
    LOG_INFO("Processed handshake initiation message");

    return true;
}

Result<bytes_t, Error> NoiseProtocol::createResponse() {
    if (role_ != HandshakeRole::RESPONDER) {
        return makeError<bytes_t>(
            ErrorCode::HANDSHAKE_FAILED,
            "Only responder can create response message"
        );
    }

    if (state_ != HandshakeState::RECEIVE_INITIATION) {
        return makeError<bytes_t>(
            ErrorCode::HANDSHAKE_FAILED,
            "Must process initiation before creating response"
        );
    }

    // 1. e = GENERATE_KEYPAIR()
    local_ephemeral_keypair_ = CryptoOps::generateKeyPair();

    // 2. MixHash(e.public_key)
    mixHash(bytes_view_t(local_ephemeral_keypair_->public_key.data(),
                        local_ephemeral_keypair_->public_key.size()));

    // 3. ee = DH(e.private_key, re)
    auto ee_result = CryptoOps::dhExchange(
        local_ephemeral_keypair_->private_key,
        *remote_ephemeral_key_
    );
    if (!ee_result) {
        return Result<bytes_t, Error>(ee_result.error());
    }
    mixKey(bytes_view_t(ee_result->data(), ee_result->size()));

    // 4. se = DH(e.private_key, rs)
    auto se_result = CryptoOps::dhExchange(
        local_ephemeral_keypair_->private_key,
        *remote_static_key_
    );
    if (!se_result) {
        return Result<bytes_t, Error>(se_result.error());
    }
    mixKey(bytes_view_t(se_result->data(), se_result->size()));

    // 5. 混入预共享密钥
    if (preshared_key_) {
        mixKey(bytes_view_t(preshared_key_->data(), preshared_key_->size()));
    }

    // 6. 加密空载荷
    bytes_t empty;
    auto encrypted_nothing = encryptAndHash(empty);
    if (!encrypted_nothing) {
        return Result<bytes_t, Error>(encrypted_nothing.error());
    }

    // 构造消息
    bytes_t message;
    message.push_back(2); // 消息类型
    message.push_back(0); // 保留
    message.push_back(0);
    message.push_back(0);

    // sender_index (4字节)
    message.push_back((local_index_ >> 0) & 0xFF);
    message.push_back((local_index_ >> 8) & 0xFF);
    message.push_back((local_index_ >> 16) & 0xFF);
    message.push_back((local_index_ >> 24) & 0xFF);

    // receiver_index (4字节)
    message.push_back((remote_index_ >> 0) & 0xFF);
    message.push_back((remote_index_ >> 8) & 0xFF);
    message.push_back((remote_index_ >> 16) & 0xFF);
    message.push_back((remote_index_ >> 24) & 0xFF);

    // ephemeral public key (32字节)
    message.insert(message.end(),
                  local_ephemeral_keypair_->public_key.begin(),
                  local_ephemeral_keypair_->public_key.end());

    // encrypted_nothing (16字节)
    message.insert(message.end(), encrypted_nothing->begin(), encrypted_nothing->end());

    // MAC1 和 MAC2 (暂时填零)
    message.insert(message.end(), 32, 0);

    state_ = HandshakeState::COMPLETE;
    LOG_INFO("Created handshake response message (%zu bytes)", message.size());

    // 派生会话密钥
    auto derive_result = deriveSessionKeys();
    if (!derive_result) {
        return Result<bytes_t, Error>(derive_result.error());
    }

    return message;
}

Result<bool, Error> NoiseProtocol::deriveSessionKeys() {
    // 从chaining_key派生两个32字节的密钥
    bytes_t salt(chaining_key_.begin(), chaining_key_.end());
    bytes_t info; // 空info

    auto result = CryptoOps::hkdf(bytes_view_t(), salt, info, 64);
    if (!result) {
        return Result<bool, Error>(result.error());
    }

    SessionKeys keys;

    // 根据角色分配发送和接收密钥
    if (role_ == HandshakeRole::INITIATOR) {
        std::copy_n(result->begin(), 32, keys.transport_send_key.begin());
        std::copy_n(result->begin() + 32, 32, keys.transport_recv_key.begin());
    } else {
        std::copy_n(result->begin() + 32, 32, keys.transport_send_key.begin());
        std::copy_n(result->begin(), 32, keys.transport_recv_key.begin());
    }

    keys.send_counter = 0;
    keys.recv_counter = 0;
    keys.created = std::chrono::steady_clock::now();

    session_keys_ = keys;
    LOG_INFO("Derived session keys successfully");

    return true;
}

Result<SessionKeys, Error> NoiseProtocol::getSessionKeys() const {
    if (!session_keys_) {
        return makeError<SessionKeys>(
            ErrorCode::SESSION_NOT_ESTABLISHED,
            "Session keys not yet derived"
        );
    }
    return *session_keys_;
}

} // namespace tiny_vpn::crypto

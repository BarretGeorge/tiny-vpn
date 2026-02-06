#pragma once

#include "tiny_vpn/common/types.h"
#include "tiny_vpn/common/error.h"
#include <sodium.h>

namespace tiny_vpn::crypto {

// 加密操作封装类
class CryptoOps {
public:
    // 初始化libsodium
    static Result<bool, Error> init();

    // 生成Curve25519密钥对
    static KeyPair generateKeyPair();

    // 从种子生成确定性密钥对（用于测试）
    static KeyPair generateKeyPairFromSeed(const key_t& seed);

    // ChaCha20-Poly1305 AEAD加密
    static Result<bytes_t, Error> encrypt(
        bytes_view_t plaintext,
        bytes_view_t key,
        bytes_view_t nonce,
        bytes_view_t additional_data = bytes_view_t()
    );

    // ChaCha20-Poly1305 AEAD解密
    static Result<bytes_t, Error> decrypt(
        bytes_view_t ciphertext,
        bytes_view_t key,
        bytes_view_t nonce,
        bytes_view_t additional_data = bytes_view_t()
    );

    // BLAKE2s哈希
    static Result<hash_t, Error> hash(bytes_view_t data);

    // BLAKE2s带密钥的MAC
    static Result<hash_t, Error> mac(bytes_view_t data, bytes_view_t key);

    // Curve25519 Diffie-Hellman密钥交换
    static Result<key_t, Error> dhExchange(
        const key_t& private_key,
        const key_t& public_key
    );

    // HKDF-BLAKE2s密钥派生
    static Result<bytes_t, Error> hkdf(
        bytes_view_t input_key_material,
        bytes_view_t salt,
        bytes_view_t info,
        size_t output_length
    );

    // 生成随机字节
    static void randomBytes(bytes_span_t buffer);

    // 常量时间比较
    static bool constantTimeEqual(bytes_view_t a, bytes_view_t b);

    // 安全清零内存
    static void secureZero(bytes_span_t buffer);
};

} // namespace tiny_vpn::crypto

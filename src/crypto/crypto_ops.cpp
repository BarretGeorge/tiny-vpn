#include "tiny_vpn/crypto/crypto_ops.h"
#include "tiny_vpn/common/logger.h"
#include <cstring>

namespace tiny_vpn::crypto {

Result<bool, Error> CryptoOps::init() {
    if (sodium_init() < 0) {
        return makeError<bool>(
            ErrorCode::CRYPTO_ERROR,
            "Failed to initialize libsodium"
        );
    }
    LOG_INFO("Libsodium initialized successfully");
    return true;
}

KeyPair CryptoOps::generateKeyPair() {
    KeyPair kp;
    crypto_box_keypair(kp.public_key.data(), kp.private_key.data());
    return kp;
}

KeyPair CryptoOps::generateKeyPairFromSeed(const key_t& seed) {
    KeyPair kp;
    crypto_box_seed_keypair(kp.public_key.data(), kp.private_key.data(), seed.data());
    return kp;
}

Result<bytes_t, Error> CryptoOps::encrypt(
    bytes_view_t plaintext,
    bytes_view_t key,
    bytes_view_t nonce,
    bytes_view_t additional_data) {

    if (key.size() != crypto_aead_chacha20poly1305_ietf_KEYBYTES) {
        return makeError<bytes_t>(
            ErrorCode::INVALID_KEY,
            string_format("Invalid key size: %zu", key.size())
        );
    }

    if (nonce.size() != crypto_aead_chacha20poly1305_ietf_NPUBBYTES) {
        return makeError<bytes_t>(
            ErrorCode::CRYPTO_ERROR,
            string_format("Invalid nonce size: %zu", nonce.size())
        );
    }

    bytes_t ciphertext(plaintext.size() + crypto_aead_chacha20poly1305_ietf_ABYTES);
    unsigned long long ciphertext_len;

    int ret = crypto_aead_chacha20poly1305_ietf_encrypt(
        ciphertext.data(), &ciphertext_len,
        plaintext.data(), plaintext.size(),
        additional_data.data(), additional_data.size(),
        nullptr, // nsec (unused)
        nonce.data(),
        key.data()
    );

    if (ret != 0) {
        return makeError<bytes_t>(
            ErrorCode::ENCRYPTION_FAILED,
            "ChaCha20-Poly1305 encryption failed"
        );
    }

    ciphertext.resize(ciphertext_len);
    return ciphertext;
}

Result<bytes_t, Error> CryptoOps::decrypt(
    bytes_view_t ciphertext,
    bytes_view_t key,
    bytes_view_t nonce,
    bytes_view_t additional_data) {

    if (key.size() != crypto_aead_chacha20poly1305_ietf_KEYBYTES) {
        return makeError<bytes_t>(
            ErrorCode::INVALID_KEY,
            string_format("Invalid key size: %zu", key.size())
        );
    }

    if (nonce.size() != crypto_aead_chacha20poly1305_ietf_NPUBBYTES) {
        return makeError<bytes_t>(
            ErrorCode::CRYPTO_ERROR,
            string_format("Invalid nonce size: %zu", nonce.size())
        );
    }

    if (ciphertext.size() < crypto_aead_chacha20poly1305_ietf_ABYTES) {
        return makeError<bytes_t>(
            ErrorCode::DECRYPTION_FAILED,
            "Ciphertext too short"
        );
    }

    bytes_t plaintext(ciphertext.size() - crypto_aead_chacha20poly1305_ietf_ABYTES);
    unsigned long long plaintext_len;

    int ret = crypto_aead_chacha20poly1305_ietf_decrypt(
        plaintext.data(), &plaintext_len,
        nullptr, // nsec (unused)
        ciphertext.data(), ciphertext.size(),
        additional_data.data(), additional_data.size(),
        nonce.data(),
        key.data()
    );

    if (ret != 0) {
        return makeError<bytes_t>(
            ErrorCode::DECRYPTION_FAILED,
            "ChaCha20-Poly1305 decryption failed (authentication error)"
        );
    }

    plaintext.resize(plaintext_len);
    return plaintext;
}

Result<hash_t, Error> CryptoOps::hash(bytes_view_t data) {
    hash_t result;

    int ret = crypto_generichash(
        result.data(), result.size(),
        data.data(), data.size(),
        nullptr, 0 // no key
    );

    if (ret != 0) {
        return makeError<hash_t>(
            ErrorCode::CRYPTO_ERROR,
            "BLAKE2s hash failed"
        );
    }

    return result;
}

Result<hash_t, Error> CryptoOps::mac(bytes_view_t data, bytes_view_t key) {
    if (key.empty() || key.size() > crypto_generichash_KEYBYTES_MAX) {
        return makeError<hash_t>(
            ErrorCode::INVALID_KEY,
            string_format("Invalid key size: %zu", key.size())
        );
    }

    hash_t result;

    int ret = crypto_generichash(
        result.data(), result.size(),
        data.data(), data.size(),
        key.data(), key.size()
    );

    if (ret != 0) {
        return makeError<hash_t>(
            ErrorCode::CRYPTO_ERROR,
            "BLAKE2s MAC failed"
        );
    }

    return result;
}

Result<key_t, Error> CryptoOps::dhExchange(
    const key_t& private_key,
    const key_t& public_key) {

    key_t shared_secret;

    int ret = crypto_scalarmult(
        shared_secret.data(),
        private_key.data(),
        public_key.data()
    );

    if (ret != 0) {
        return makeError<key_t>(
            ErrorCode::CRYPTO_ERROR,
            "Curve25519 DH exchange failed"
        );
    }

    return shared_secret;
}

Result<bytes_t, Error> CryptoOps::hkdf(
    bytes_view_t input_key_material,
    bytes_view_t salt,
    bytes_view_t info,
    size_t output_length) {

    // 简化的HKDF实现，使用BLAKE2s
    // HKDF-Extract: PRK = HMAC-Hash(salt, IKM)
    bytes_t prk_data;
    prk_data.reserve(salt.size() + input_key_material.size());
    prk_data.insert(prk_data.end(), salt.begin(), salt.end());
    prk_data.insert(prk_data.end(), input_key_material.begin(), input_key_material.end());

    auto prk_result = hash(prk_data);
    if (!prk_result) {
        return Result<bytes_t, Error>(prk_result.error());
    }
    auto prk = *prk_result;

    // HKDF-Expand: 使用PRK作为密钥派生输出
    bytes_t okm_input;
    okm_input.insert(okm_input.end(), info.begin(), info.end());
    okm_input.push_back(0x01); // Counter

    auto okm_result = mac(okm_input, bytes_view_t(prk.data(), prk.size()));
    if (!okm_result) {
        return Result<bytes_t, Error>(okm_result.error());
    }

    bytes_t output(okm_result->begin(), okm_result->end());

    // 如果需要更多输出，继续扩展
    size_t current_len = output.size();
    uint8_t counter = 2;

    while (current_len < output_length) {
        bytes_t next_input = output;
        next_input.insert(next_input.end(), info.begin(), info.end());
        next_input.push_back(counter);

        auto next_result = mac(next_input, bytes_view_t(prk.data(), prk.size()));
        if (!next_result) {
            return Result<bytes_t, Error>(next_result.error());
        }

        output.insert(output.end(), next_result->begin(), next_result->end());
        current_len = output.size();
        counter++;
    }

    // 截断到所需长度
    output.resize(output_length);
    return output;
}

void CryptoOps::randomBytes(bytes_span_t buffer) {
    randombytes_buf(buffer.data(), buffer.size());
}

bool CryptoOps::constantTimeEqual(bytes_view_t a, bytes_view_t b) {
    if (a.size() != b.size()) {
        return false;
    }
    return sodium_memcmp(a.data(), b.data(), a.size()) == 0;
}

void CryptoOps::secureZero(bytes_span_t buffer) {
    sodium_memzero(buffer.data(), buffer.size());
}

} // namespace tiny_vpn::crypto

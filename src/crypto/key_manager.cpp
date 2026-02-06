#include "tiny_vpn/crypto/key_manager.h"
#include "tiny_vpn/crypto/crypto_ops.h"
#include "tiny_vpn/common/logger.h"
#include <fstream>
#include <sstream>
#include <iomanip>
#include <sodium.h>
#include <sys/stat.h>

namespace tiny_vpn::crypto {

KeyPair KeyManager::generate() {
    auto kp = CryptoOps::generateKeyPair();
    local_keypair_ = kp;
    return kp;
}

Result<key_t, Error> KeyManager::loadPrivateKey(const std::string& filepath) {
    std::ifstream file(filepath, std::ios::binary);
    if (!file) {
        return makeError<key_t>(
            ErrorCode::CONFIG_FILE_NOT_FOUND,
            string_format("Cannot open file: %s", filepath.c_str())
        );
    }

    key_t key;
    file.read(reinterpret_cast<char*>(key.data()), key.size());

    if (!file || file.gcount() != static_cast<std::streamsize>(key.size())) {
        return makeError<key_t>(
            ErrorCode::INVALID_KEY,
            string_format("Invalid key file size: %s", filepath.c_str())
        );
    }

    return key;
}

Result<key_t, Error> KeyManager::loadPublicKey(const std::string& filepath) {
    return loadPrivateKey(filepath); // 格式相同
}

Result<key_t, Error> KeyManager::loadPrivateKeyFromHex(const std::string& hex) {
    return keyFromHex(hex);
}

Result<key_t, Error> KeyManager::loadPublicKeyFromHex(const std::string& hex) {
    return keyFromHex(hex);
}

Result<bool, Error> KeyManager::savePrivateKey(const key_t& key, const std::string& filepath) {
    std::ofstream file(filepath, std::ios::binary);
    if (!file) {
        return makeError<bool>(
            ErrorCode::PERMISSION_DENIED,
            string_format("Cannot create file: %s", filepath.c_str())
        );
    }

    file.write(reinterpret_cast<const char*>(key.data()), key.size());

    if (!file) {
        return makeError<bool>(
            ErrorCode::UNKNOWN,
            string_format("Failed to write key to file: %s", filepath.c_str())
        );
    }

    // 设置文件权限为只有所有者可读写 (0600)
    #ifndef _WIN32
    chmod(filepath.c_str(), 0600);
    #endif

    LOG_INFO("Saved private key to %s", filepath.c_str());
    return true;
}

Result<bool, Error> KeyManager::savePublicKey(const key_t& key, const std::string& filepath) {
    std::ofstream file(filepath, std::ios::binary);
    if (!file) {
        return makeError<bool>(
            ErrorCode::PERMISSION_DENIED,
            string_format("Cannot create file: %s", filepath.c_str())
        );
    }

    file.write(reinterpret_cast<const char*>(key.data()), key.size());

    if (!file) {
        return makeError<bool>(
            ErrorCode::UNKNOWN,
            string_format("Failed to write key to file: %s", filepath.c_str())
        );
    }

    LOG_INFO("Saved public key to %s", filepath.c_str());
    return true;
}

std::string KeyManager::keyToHex(const key_t& key) {
    std::ostringstream oss;
    for (auto byte : key) {
        oss << std::hex << std::setw(2) << std::setfill('0') << static_cast<int>(byte);
    }
    return oss.str();
}

Result<key_t, Error> KeyManager::keyFromHex(const std::string& hex) {
    if (hex.length() != KEY_SIZE * 2) {
        return makeError<key_t>(
            ErrorCode::INVALID_KEY,
            string_format("Invalid hex key length: %zu (expected %zu)",
                         hex.length(), KEY_SIZE * 2)
        );
    }

    key_t key;
    for (size_t i = 0; i < KEY_SIZE; ++i) {
        std::string byte_str = hex.substr(i * 2, 2);
        try {
            key[i] = static_cast<byte_t>(std::stoi(byte_str, nullptr, 16));
        } catch (const std::exception& e) {
            return makeError<key_t>(
                ErrorCode::INVALID_KEY,
                string_format("Invalid hex character at position %zu", i * 2)
            );
        }
    }

    return key;
}

std::string KeyManager::keyToBase64(const key_t& key) {
    size_t b64_len = sodium_base64_encoded_len(key.size(), sodium_base64_VARIANT_ORIGINAL);
    std::string b64(b64_len, '\0');

    sodium_bin2base64(
        b64.data(), b64.size(),
        key.data(), key.size(),
        sodium_base64_VARIANT_ORIGINAL
    );

    // 移除尾部的null字符
    b64.resize(std::strlen(b64.c_str()));
    return b64;
}

Result<key_t, Error> KeyManager::keyFromBase64(const std::string& b64) {
    key_t key;
    size_t bin_len;

    int ret = sodium_base642bin(
        key.data(), key.size(),
        b64.c_str(), b64.length(),
        nullptr, &bin_len, nullptr,
        sodium_base64_VARIANT_ORIGINAL
    );

    if (ret != 0 || bin_len != key.size()) {
        return makeError<key_t>(
            ErrorCode::INVALID_KEY,
            "Invalid base64 key format"
        );
    }

    return key;
}

} // namespace tiny_vpn::crypto

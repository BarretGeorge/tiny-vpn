#pragma once

#include "tiny_vpn/common/types.h"
#include "tiny_vpn/common/error.h"
#include <string>
#include <optional>

namespace tiny_vpn::crypto {

// 密钥管理器
class KeyManager {
public:
    KeyManager() = default;

    // 生成新的密钥对
    KeyPair generate();

    // 从文件加载私钥
    Result<key_t, Error> loadPrivateKey(const std::string& filepath);

    // 从文件加载公钥
    Result<key_t, Error> loadPublicKey(const std::string& filepath);

    // 从十六进制字符串加载私钥
    Result<key_t, Error> loadPrivateKeyFromHex(const std::string& hex);

    // 从十六进制字符串加载公钥
    Result<key_t, Error> loadPublicKeyFromHex(const std::string& hex);

    // 保存私钥到文件
    Result<bool, Error> savePrivateKey(const key_t& key, const std::string& filepath);

    // 保存公钥到文件
    Result<bool, Error> savePublicKey(const key_t& key, const std::string& filepath);

    // 将密钥转换为十六进制字符串
    static std::string keyToHex(const key_t& key);

    // 从十六进制字符串解析密钥
    static Result<key_t, Error> keyFromHex(const std::string& hex);

    // 将密钥转换为base64
    static std::string keyToBase64(const key_t& key);

    // 从base64解析密钥
    static Result<key_t, Error> keyFromBase64(const std::string& b64);

    // 获取/设置本地密钥对
    void setLocalKeyPair(const KeyPair& kp) { local_keypair_ = kp; }
    const std::optional<KeyPair>& localKeyPair() const { return local_keypair_; }

    // 设置预共享密钥
    void setPresharedKey(const key_t& psk) { preshared_key_ = psk; }
    const std::optional<key_t>& presharedKey() const { return preshared_key_; }

private:
    std::optional<KeyPair> local_keypair_;
    std::optional<key_t> preshared_key_;
};

} // namespace tiny_vpn::crypto

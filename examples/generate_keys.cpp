#include "tiny_vpn/crypto/key_manager.h"
#include "tiny_vpn/common/logger.h"
#include <sodium.h>
#include <iostream>
#include <string>

int main(int argc, char* argv[]) {
    if (sodium_init() < 0) {
        std::cerr << "Failed to initialize libsodium\n";
        return 1;
    }

    tiny_vpn::Logger::instance().setLevel(tiny_vpn::LogLevel::INFO);

    std::string output_dir = ".";
    if (argc >= 2) {
        output_dir = argv[1];
    }

    tiny_vpn::crypto::KeyManager km;

    // 生成服务端密钥对
    auto server_kp = km.generate();

    std::string server_key_path = output_dir + "/server.key";
    std::string server_pub_path = output_dir + "/server.pub";

    auto save_result = km.savePrivateKey(server_kp.private_key, server_key_path);
    if (!save_result) {
        std::cerr << "Failed to save server private key: "
                  << save_result.error().message() << "\n";
        return 1;
    }

    save_result = km.savePublicKey(server_kp.public_key, server_pub_path);
    if (!save_result) {
        std::cerr << "Failed to save server public key: "
                  << save_result.error().message() << "\n";
        return 1;
    }

    // 生成客户端密钥对
    auto client_kp = km.generate();

    std::string client_key_path = output_dir + "/client.key";
    std::string client_pub_path = output_dir + "/client.pub";

    save_result = km.savePrivateKey(client_kp.private_key, client_key_path);
    if (!save_result) {
        std::cerr << "Failed to save client private key: "
                  << save_result.error().message() << "\n";
        return 1;
    }

    save_result = km.savePublicKey(client_kp.public_key, client_pub_path);
    if (!save_result) {
        std::cerr << "Failed to save client public key: "
                  << save_result.error().message() << "\n";
        return 1;
    }

    // 输出摘要
    std::cout << "Generated key pairs in: " << output_dir << "\n\n";
    std::cout << "Server:\n";
    std::cout << "  Private key: " << server_key_path << "\n";
    std::cout << "  Public key:  " << server_pub_path << "\n";
    std::cout << "  Public key (hex): "
              << tiny_vpn::crypto::KeyManager::keyToHex(server_kp.public_key) << "\n\n";
    std::cout << "Client:\n";
    std::cout << "  Private key: " << client_key_path << "\n";
    std::cout << "  Public key:  " << client_pub_path << "\n";
    std::cout << "  Public key (hex): "
              << tiny_vpn::crypto::KeyManager::keyToHex(client_kp.public_key) << "\n\n";
    std::cout << "Private key files have 0600 permissions.\n";

    return 0;
}

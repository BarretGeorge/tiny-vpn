#include "tiny_vpn/app/config.h"
#include "tiny_vpn/common/logger.h"
#include <nlohmann/json.hpp>
#include <fstream>

namespace tiny_vpn::app {

Result<Config, Error> loadConfig(const std::string& filepath) {
    // 1. 打开并解析JSON文件
    std::ifstream file(filepath);
    if (!file.is_open()) {
        return makeError<Config>(
            ErrorCode::CONFIG_FILE_NOT_FOUND,
            string_format("Cannot open config file: %s", filepath.c_str())
        );
    }

    nlohmann::json j;
    try {
        j = nlohmann::json::parse(file);
    } catch (const nlohmann::json::parse_error& e) {
        return makeError<Config>(
            ErrorCode::CONFIG_PARSE_FAILED,
            string_format("JSON parse error: %s", e.what())
        );
    }

    Config config;

    try {
        // 2. 解析 interface 段
        if (j.contains("interface")) {
            auto& iface = j["interface"];
            config.interface.name = iface.value("name", "tun0");

            std::string addr_str = iface.value("address", "10.0.0.1");
            auto addr_result = IPAddress::fromString(addr_str);
            if (!addr_result) {
                return makeError<Config>(ErrorCode::CONFIG_INVALID,
                    string_format("Invalid interface address: %s", addr_str.c_str()));
            }
            config.interface.address = *addr_result;

            std::string mask_str = iface.value("netmask", "255.255.255.0");
            auto mask_result = IPAddress::fromString(mask_str);
            if (!mask_result) {
                return makeError<Config>(ErrorCode::CONFIG_INVALID,
                    string_format("Invalid netmask: %s", mask_str.c_str()));
            }
            config.interface.netmask = *mask_result;

            config.interface.mtu = iface.value("mtu", static_cast<int>(DEFAULT_MTU));
        }

        // 3. 解析 local 段
        if (j.contains("local")) {
            auto& local = j["local"];
            config.local.private_key_file = local.value("private_key_file", "");
            config.local.public_key_file = local.value("public_key_file", "");
            config.local.preshared_key_file = local.value("preshared_key_file", "");

            std::string listen_str = local.value("listen_address", "0.0.0.0");
            auto listen_result = IPAddress::fromString(listen_str);
            if (!listen_result) {
                return makeError<Config>(ErrorCode::CONFIG_INVALID,
                    string_format("Invalid listen address: %s", listen_str.c_str()));
            }
            config.local.listen_address = *listen_result;

            config.local.listen_port = local.value("listen_port", static_cast<int>(DEFAULT_PORT));
        }

        // 4. 解析 peers 段
        if (j.contains("peers") && j["peers"].is_array()) {
            for (auto& peer_json : j["peers"]) {
                PeerConfig pc;
                pc.public_key_file = peer_json.value("public_key_file", "");

                std::string endpoint_str = peer_json.value("endpoint", "0.0.0.0:0");
                auto ep_result = network::SocketAddress::fromString(endpoint_str);
                if (!ep_result) {
                    return makeError<Config>(ErrorCode::CONFIG_INVALID,
                        string_format("Invalid peer endpoint: %s", endpoint_str.c_str()));
                }
                pc.endpoint = *ep_result;

                if (peer_json.contains("allowed_ips") && peer_json["allowed_ips"].is_array()) {
                    for (auto& ip : peer_json["allowed_ips"]) {
                        pc.allowed_ips.push_back(ip.get<std::string>());
                    }
                }

                config.peers.push_back(std::move(pc));
            }
        }
    } catch (const nlohmann::json::exception& e) {
        return makeError<Config>(
            ErrorCode::CONFIG_PARSE_FAILED,
            string_format("Config parsing error: %s", e.what())
        );
    }

    LOG_INFO("Loaded config from %s (%zu peers)", filepath.c_str(), config.peers.size());
    return config;
}

} // namespace tiny_vpn::app

#pragma once

#include "tiny_vpn/common/types.h"
#include "tiny_vpn/common/ip_address.h"
#include "tiny_vpn/network/socket_address.h"
#include <string>
#include <vector>

namespace tiny_vpn::app {

// 接口配置
struct InterfaceConfig {
    std::string name = "tun0";                 // TUN设备名称
    IPAddress address;                          // TUN设备IP地址
    IPAddress netmask;                          // 子网掩码
    uint16_t mtu = DEFAULT_MTU;                // MTU
};

// Peer配置
struct PeerConfig {
    std::string public_key_file;               // 对方公钥文件路径
    network::SocketAddress endpoint;            // 对方的网络地址
    std::vector<std::string> allowed_ips;      // 允许的IP范围（未实现）
};

// 本地配置
struct LocalConfig {
    std::string private_key_file;              // 本地私钥文件路径
    std::string public_key_file;               // 本地公钥文件路径
    std::string preshared_key_file;            // 预共享密钥文件路径（可选）
    IPAddress listen_address;                   // 监听地址
    uint16_t listen_port = DEFAULT_PORT;       // 监听端口
};

// VPN配置（客户端和服务器通用）
struct Config {
    InterfaceConfig interface;                 // TUN接口配置
    LocalConfig local;                         // 本地配置
    std::vector<PeerConfig> peers;             // Peer列表（客户端通常只有1个）
};

// 从JSON文件加载配置
Result<Config, Error> loadConfig(const std::string& filepath);

} // namespace tiny_vpn::app

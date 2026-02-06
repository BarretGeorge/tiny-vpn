#pragma once

#include "tiny_vpn/app/config.h"
#include "tiny_vpn/device/tun_device.h"
#include "tiny_vpn/network/udp_socket.h"
#include "tiny_vpn/network/event_loop.h"
#include "tiny_vpn/session/session_manager.h"
#include "tiny_vpn/session/data_plane.h"
#include "tiny_vpn/session/keepalive.h"
#include "tiny_vpn/crypto/key_manager.h"
#include <memory>
#include <atomic>

namespace tiny_vpn::app {

// VPN客户端
class VpnClient {
public:
    explicit VpnClient(const Config& config);
    ~VpnClient();

    // 初始化客户端
    Result<bool, Error> initialize();

    // 启动客户端（主循环）
    Result<bool, Error> run();

    // 停止客户端
    void stop();

private:
    // === 事件处理 ===

    // 处理TUN设备可读事件
    void handleTunRead();

    // 处理UDP socket可读事件
    void handleUdpRead();

    // 处理握手消息
    Result<bool, Error> handleHandshakeMessage(
        bytes_view_t message,
        const network::SocketAddress& from
    );

    // 处理传输数据消息
    Result<bool, Error> handleTransportMessage(
        bytes_view_t message,
        const network::SocketAddress& from
    );

    // === 握手管理 ===

    // 发起握手
    Result<bool, Error> initiateHandshake();

    // === Keepalive ===

    // 发送keepalive
    void sendKeepalive(session::Peer* peer);

    // 定时器回调：检查keepalive和清理
    void onTimer();

    // === 配置和状态 ===
    Config config_;
    std::atomic<bool> running_;

    // === 组件 ===
    std::unique_ptr<device::TunDevice> tun_device_;
    std::unique_ptr<network::UdpSocket> udp_socket_;
    std::unique_ptr<network::EventLoop> event_loop_;
    std::unique_ptr<session::SessionManager> session_manager_;
    std::unique_ptr<session::DataPlane> data_plane_;
    std::unique_ptr<session::KeepaliveManager> keepalive_manager_;
    crypto::KeyManager key_manager_;

    // === Peer指针（单客户端场景）===
    session::Peer* server_peer_ = nullptr;

    // === 缓冲区 ===
    static constexpr size_t BUFFER_SIZE = 65536;
    bytes_t read_buffer_;
};

} // namespace tiny_vpn::app

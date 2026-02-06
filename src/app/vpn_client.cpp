#include "tiny_vpn/app/vpn_client.h"
#include "tiny_vpn/device/linux_tun.h"
#include "tiny_vpn/network/epoll_loop.h"
#include "tiny_vpn/protocol/codec.h"
#include "tiny_vpn/common/logger.h"
#include <chrono>
#include <thread>

namespace tiny_vpn::app {

VpnClient::VpnClient(const Config& config)
    : config_(config)
    , running_(false)
    , read_buffer_(BUFFER_SIZE)
{
}

VpnClient::~VpnClient() {
    stop();
}

Result<bool, Error> VpnClient::initialize() {
    LOG_INFO("Initializing VPN client...");

    // 1. 创建TUN设备
    tun_device_ = std::make_unique<device::LinuxTunDevice>();
    auto create_result = tun_device_->create(config_.interface.name);
    if (!create_result) {
        return create_result;
    }

    // 2. 配置TUN设备
    // 简化：假设255.255.255.0对应24位前缀
    uint8_t prefix_len = 24;
    auto addr_result = tun_device_->setAddress(
        config_.interface.address,
        prefix_len
    );
    if (!addr_result) {
        return addr_result;
    }

    auto up_result = tun_device_->up();
    if (!up_result) {
        return up_result;
    }

    LOG_INFO("TUN device %s created: %s/%s",
             config_.interface.name.c_str(),
             config_.interface.address.toString().c_str(),
             config_.interface.netmask.toString().c_str());

    // 3. 创建UDP socket
    udp_socket_ = std::make_unique<network::UdpSocket>();
    auto socket_create = udp_socket_->create(AddressFamily::IPv4);
    if (!socket_create) {
        return socket_create;
    }

    // 绑定到本地地址
    network::SocketAddress bind_addr(
        config_.local.listen_address,
        config_.local.listen_port
    );
    auto bind_result = udp_socket_->bind(bind_addr);
    if (!bind_result) {
        return bind_result;
    }

    LOG_INFO("UDP socket bound to %s", bind_addr.toString().c_str());

    // 4. 创建事件循环
    event_loop_ = std::make_unique<network::EpollEventLoop>();
    auto loop_init = event_loop_->init();
    if (!loop_init) {
        return loop_init;
    }

    // 5. 注册TUN设备到事件循环
    auto tun_fd = tun_device_->fd();
    auto tun_reg = event_loop_->addFd(
        tun_fd,
        network::EventType::READ,
        [this](int, network::EventType) {
            this->handleTunRead();
        }
    );
    if (!tun_reg) {
        return tun_reg;
    }

    // 6. 注册UDP socket到事件循环
    auto udp_fd = udp_socket_->fd();
    auto udp_reg = event_loop_->addFd(
        udp_fd,
        network::EventType::READ,
        [this](int, network::EventType) {
            this->handleUdpRead();
        }
    );
    if (!udp_reg) {
        return udp_reg;
    }

    // 7. 创建session manager
    session_manager_ = std::make_unique<session::SessionManager>();

    // 8. 创建data plane
    data_plane_ = std::make_unique<session::DataPlane>();

    // 9. 创建keepalive manager
    keepalive_manager_ = std::make_unique<session::KeepaliveManager>();
    keepalive_manager_->setSendCallback(
        [this](session::Peer* peer) {
            this->sendKeepalive(peer);
        }
    );

    // 10. 加载密钥
    auto private_key_result = key_manager_.loadPrivateKey(config_.local.private_key_file);
    if (!private_key_result) {
        LOG_ERROR("Failed to load private key: %s",
                  private_key_result.error().message().c_str());
        return makeError<bool>(
            ErrorCode::INVALID_KEY,
            "Failed to load private key"
        );
    }

    auto public_key_result = key_manager_.loadPublicKey(config_.local.public_key_file);
    if (!public_key_result) {
        LOG_ERROR("Failed to load public key: %s",
                  public_key_result.error().message().c_str());
        return makeError<bool>(
            ErrorCode::INVALID_KEY,
            "Failed to load public key"
        );
    }

    KeyPair local_keypair;
    local_keypair.private_key = *private_key_result;
    local_keypair.public_key = *public_key_result;
    key_manager_.setLocalKeyPair(local_keypair);

    // 11. 添加服务器peer
    if (config_.peers.empty()) {
        return makeError<bool>(
            ErrorCode::CONFIG_ERROR,
            "No server peer configured"
        );
    }

    const auto& server_config = config_.peers[0];
    auto server_public_key = key_manager_.loadPublicKey(server_config.public_key_file);
    if (!server_public_key) {
        return makeError<bool>(
            ErrorCode::INVALID_KEY,
            "Failed to load server public key"
        );
    }

    auto peer_result = session_manager_->addPeer(
        *server_public_key,
        server_config.endpoint,
        HandshakeRole::INITIATOR
    );

    if (!peer_result) {
        return Result<bool, Error>(peer_result.error());
    }

    server_peer_ = *peer_result;

    // 配置peer的Noise协议
    server_peer_->noiseProtocol().setLocalStaticKey(local_keypair);
    server_peer_->noiseProtocol().setRemoteStaticKey(*server_public_key);

    // 如果有预共享密钥，加载它
    if (!config_.local.preshared_key_file.empty()) {
        auto psk_result = key_manager_.loadPrivateKey(config_.local.preshared_key_file);
        if (psk_result) {
            server_peer_->noiseProtocol().setPresharedKey(*psk_result);
        }
    }

    LOG_INFO("VPN client initialized successfully");
    return true;
}

Result<bool, Error> VpnClient::run() {
    LOG_INFO("Starting VPN client...");

    // 发起握手
    auto handshake_result = initiateHandshake();
    if (!handshake_result) {
        LOG_ERROR("Failed to initiate handshake: %s",
                  handshake_result.error().message().c_str());
        return handshake_result;
    }

    running_ = true;

    // 主事件循环
    while (running_) {
        auto wait_result = event_loop_->wait(1000); // 1秒超时
        if (!wait_result) {
            if (wait_result.error().code() != ErrorCode::TIMEOUT) {
                LOG_ERROR("Event loop error: %s",
                          wait_result.error().message().c_str());
                break;
            }
        }

        // 定时器回调
        onTimer();
    }

    LOG_INFO("VPN client stopped");
    return true;
}

void VpnClient::stop() {
    running_ = false;
}

void VpnClient::handleTunRead() {
    // 从TUN设备读取IP数据包
    auto read_result = tun_device_->read(read_buffer_);
    if (!read_result) {
        LOG_ERROR("Failed to read from TUN: %s",
                  read_result.error().message().c_str());
        return;
    }

    size_t bytes_read = *read_result;
    if (bytes_read == 0) {
        return;
    }

    bytes_t ip_packet(read_buffer_.begin(), read_buffer_.begin() + bytes_read);

    LOG_DEBUG("Read %zu bytes from TUN", bytes_read);

    // 检查peer是否已建立会话
    if (!server_peer_ || !server_peer_->hasSessionKeys()) {
        LOG_WARN("No established session, dropping packet");
        return;
    }

    // 加密并封装数据包
    auto transport_result = data_plane_->processTunPacket(ip_packet, server_peer_);
    if (!transport_result) {
        LOG_ERROR("Failed to process TUN packet: %s",
                  transport_result.error().message().c_str());
        return;
    }

    // 发送到服务器
    auto send_result = udp_socket_->sendTo(
        *transport_result,
        server_peer_->endpoint()
    );

    if (!send_result) {
        LOG_ERROR("Failed to send to server: %s",
                  send_result.error().message().c_str());
        return;
    }

    LOG_DEBUG("Sent %zu bytes to server", transport_result->size());
}

void VpnClient::handleUdpRead() {
    // 从UDP socket接收数据
    auto recv_result = udp_socket_->receiveFrom(read_buffer_);
    if (!recv_result) {
        LOG_ERROR("Failed to receive from UDP: %s",
                  recv_result.error().message().c_str());
        return;
    }

    auto [bytes_received, from_addr] = *recv_result;
    if (bytes_received == 0) {
        return;
    }

    bytes_view_t message(read_buffer_.data(), bytes_received);

    LOG_DEBUG("Received %zu bytes from %s",
              bytes_received, from_addr.toString().c_str());

    // 解析消息类型
    auto type_result = protocol::Codec::parseMessageType(message);
    if (!type_result) {
        LOG_ERROR("Failed to parse message type: %s",
                  type_result.error().message().c_str());
        return;
    }

    // 根据消息类型分发
    switch (*type_result) {
        case protocol::MessageType::HANDSHAKE_RESPONSE:
            handleHandshakeMessage(message, from_addr);
            break;

        case protocol::MessageType::TRANSPORT_DATA:
            handleTransportMessage(message, from_addr);
            break;

        default:
            LOG_WARN("Unexpected message type: %d",
                     static_cast<int>(*type_result));
            break;
    }
}

Result<bool, Error> VpnClient::handleHandshakeMessage(
    bytes_view_t message,
    const network::SocketAddress& from) {

    LOG_INFO("Received handshake response from %s", from.toString().c_str());

    if (!server_peer_) {
        return makeError<bool>(
            ErrorCode::INVALID_STATE,
            "No server peer"
        );
    }

    // 处理握手响应
    auto process_result = server_peer_->noiseProtocol().processResponse(message);
    if (!process_result) {
        LOG_ERROR("Failed to process handshake response: %s",
                  process_result.error().message().c_str());
        return Result<bool, Error>(process_result.error());
    }

    // 完成握手
    auto complete_result = server_peer_->completeHandshake();
    if (!complete_result) {
        return complete_result;
    }

    // 注册索引映射
    session_manager_->registerIndex(
        server_peer_->localIndex(),
        server_peer_->publicKey()
    );

    LOG_INFO("Handshake complete! VPN connection established");
    return true;
}

Result<bool, Error> VpnClient::handleTransportMessage(
    bytes_view_t message,
    const network::SocketAddress& from) {

    if (!server_peer_) {
        return makeError<bool>(
            ErrorCode::INVALID_STATE,
            "No server peer"
        );
    }

    // 解密数据包
    auto ip_packet_result = data_plane_->processTransportPacket(message, server_peer_);
    if (!ip_packet_result) {
        LOG_ERROR("Failed to process transport packet: %s",
                  ip_packet_result.error().message().c_str());
        return Result<bool, Error>(ip_packet_result.error());
    }

    // 如果是keepalive（空载荷），不需要写入TUN
    if (ip_packet_result->empty()) {
        return true;
    }

    // 写入TUN设备
    auto write_result = tun_device_->write(*ip_packet_result);
    if (!write_result) {
        LOG_ERROR("Failed to write to TUN: %s",
                  write_result.error().message().c_str());
        return Result<bool, Error>(write_result.error());
    }

    LOG_DEBUG("Wrote %zu bytes to TUN", ip_packet_result->size());
    return true;
}

Result<bool, Error> VpnClient::initiateHandshake() {
    if (!server_peer_) {
        return makeError<bool>(
            ErrorCode::INVALID_STATE,
            "No server peer"
        );
    }

    LOG_INFO("Initiating handshake with server %s",
             server_peer_->endpoint().toString().c_str());

    // 开始握手
    auto start_result = server_peer_->startHandshake();
    if (!start_result) {
        return start_result;
    }

    // 生成本地索引
    uint32_t local_index = session_manager_->generateLocalIndex();
    server_peer_->setLocalIndex(local_index);

    // 创建握手初始化消息
    auto init_msg_result = server_peer_->noiseProtocol().createInitiation();
    if (!init_msg_result) {
        LOG_ERROR("Failed to create initiation message: %s",
                  init_msg_result.error().message().c_str());
        return Result<bool, Error>(init_msg_result.error());
    }

    // 发送握手消息
    auto send_result = udp_socket_->sendTo(
        *init_msg_result,
        server_peer_->endpoint()
    );

    if (!send_result) {
        LOG_ERROR("Failed to send handshake initiation: %s",
                  send_result.error().message().c_str());
        return Result<bool, Error>(send_result.error());
    }

    LOG_INFO("Handshake initiation sent (%zu bytes)", init_msg_result->size());
    server_peer_->recordHandshake();

    return true;
}

void VpnClient::sendKeepalive(session::Peer* peer) {
    auto keepalive_result = session::DataPlane::createKeepalive(peer);
    if (!keepalive_result) {
        LOG_ERROR("Failed to create keepalive: %s",
                  keepalive_result.error().message().c_str());
        return;
    }

    auto send_result = udp_socket_->sendTo(
        *keepalive_result,
        peer->endpoint()
    );

    if (!send_result) {
        LOG_ERROR("Failed to send keepalive: %s",
                  send_result.error().message().c_str());
    }
}

void VpnClient::onTimer() {
    // 检查keepalive
    if (server_peer_) {
        keepalive_manager_->checkPeer(server_peer_);
    }

    // 清理过期会话
    session_manager_->cleanup();
}

} // namespace tiny_vpn::app

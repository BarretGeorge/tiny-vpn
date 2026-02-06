#include "tiny_vpn/app/vpn_server.h"
#include "tiny_vpn/device/linux_tun.h"
#include "tiny_vpn/network/epoll_loop.h"
#include "tiny_vpn/protocol/codec.h"
#include "tiny_vpn/common/logger.h"
#include <cstring>
#include <arpa/inet.h>

namespace tiny_vpn::app {

VpnServer::VpnServer(const Config& config)
    : config_(config)
    , running_(false)
    , read_buffer_(BUFFER_SIZE)
{
}

VpnServer::~VpnServer() {
    stop();
}

Result<bool, Error> VpnServer::initialize() {
    LOG_INFO("Initializing VPN server...");

    // 1. 创建TUN设备
    tun_device_ = std::make_unique<device::LinuxTunDevice>();
    auto create_result = tun_device_->create(config_.interface.name);
    if (!create_result) {
        return create_result;
    }

    // 2. 配置TUN设备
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

    // 10. 加载本地密钥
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

    local_keypair_.private_key = *private_key_result;
    local_keypair_.public_key = *public_key_result;
    key_manager_.setLocalKeyPair(local_keypair_);

    // 11. 添加所有配置的peer（RESPONDER角色）
    for (const auto& peer_config : config_.peers) {
        auto peer_public_key = key_manager_.loadPublicKey(peer_config.public_key_file);
        if (!peer_public_key) {
            LOG_ERROR("Failed to load peer public key from %s",
                      peer_config.public_key_file.c_str());
            return makeError<bool>(ErrorCode::INVALID_KEY,
                "Failed to load peer public key");
        }

        auto peer_result = session_manager_->addPeer(
            *peer_public_key,
            peer_config.endpoint,
            HandshakeRole::RESPONDER
        );

        if (!peer_result) {
            return Result<bool, Error>(peer_result.error());
        }

        auto* peer = *peer_result;

        // 配置Noise协议（服务端设置本地静态密钥）
        peer->noiseProtocol().setLocalStaticKey(local_keypair_);

        // 如果有预共享密钥，加载它
        if (!config_.local.preshared_key_file.empty()) {
            auto psk_result = key_manager_.loadPrivateKey(
                config_.local.preshared_key_file);
            if (psk_result) {
                peer->noiseProtocol().setPresharedKey(*psk_result);
            }
        }

        // 构建allowed_ips路由表
        for (const auto& allowed_ip : peer_config.allowed_ips) {
            std::string ip_str = allowed_ip;
            auto slash_pos = ip_str.find('/');
            if (slash_pos != std::string::npos) {
                ip_str = ip_str.substr(0, slash_pos);
            }
            allowed_ip_to_peer_[ip_str] = *peer_public_key;
            LOG_INFO("Route: %s -> peer", ip_str.c_str());
        }

        LOG_INFO("Added peer from %s", peer_config.public_key_file.c_str());
    }

    LOG_INFO("VPN server initialized with %zu peers", session_manager_->peerCount());
    return true;
}

Result<bool, Error> VpnServer::run() {
    LOG_INFO("Starting VPN server, listening on port %d...",
             config_.local.listen_port);

    running_ = true;

    // 服务端被动等待，不主动发起握手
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

    LOG_INFO("VPN server stopped");
    return true;
}

void VpnServer::stop() {
    running_ = false;
}

void VpnServer::handleTunRead() {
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

    // 通过目的IP查找对应的peer
    session::Peer* peer = findPeerForPacket(ip_packet);
    if (!peer) {
        LOG_WARN("No peer found for destination, dropping packet");
        return;
    }

    if (!peer->hasSessionKeys()) {
        LOG_WARN("Peer has no session keys, dropping packet");
        return;
    }

    // 加密并封装数据包
    auto transport_result = data_plane_->processTunPacket(ip_packet, peer);
    if (!transport_result) {
        LOG_ERROR("Failed to process TUN packet: %s",
                  transport_result.error().message().c_str());
        return;
    }

    // 发送到对应的peer
    auto send_result = udp_socket_->sendTo(
        *transport_result,
        peer->endpoint()
    );

    if (!send_result) {
        LOG_ERROR("Failed to send to peer: %s",
                  send_result.error().message().c_str());
        return;
    }

    LOG_DEBUG("Sent %zu bytes to peer %s",
              transport_result->size(), peer->endpoint().toString().c_str());
}

void VpnServer::handleUdpRead() {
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
        case protocol::MessageType::HANDSHAKE_INITIATION:
            handleHandshakeInitiation(message, from_addr);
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

Result<bool, Error> VpnServer::handleHandshakeInitiation(
    bytes_view_t message,
    const network::SocketAddress& from) {

    LOG_INFO("Received handshake initiation from %s", from.toString().c_str());

    // 查找匹配的peer
    // 先通过endpoint查找（用于重连场景）
    session::Peer* peer = session_manager_->findPeerByEndpoint(from);

    if (!peer) {
        // 遍历所有peer，找到未连接的peer
        auto all_peers = session_manager_->getAllPeers();
        for (auto* p : all_peers) {
            if (p->state() == session::PeerState::DISCONNECTED ||
                p->state() == session::PeerState::HANDSHAKING) {
                peer = p;
                break;
            }
        }
    }

    if (!peer) {
        // 所有peer都已连接，可能是重新握手
        // 尝试通过endpoint更新后重试
        auto all_peers = session_manager_->getAllPeers();
        if (!all_peers.empty()) {
            peer = all_peers[0];
        }
    }

    if (!peer) {
        return makeError<bool>(ErrorCode::PEER_NOT_FOUND,
            "No matching peer for handshake initiation");
    }

    // 更新peer的endpoint（支持NAT穿越和漫游）
    peer->setEndpoint(from);
    peer->setState(session::PeerState::HANDSHAKING);

    // 处理握手初始化消息（responder侧）
    auto process_result = peer->noiseProtocol().processInitiation(message);
    if (!process_result) {
        LOG_ERROR("Failed to process initiation: %s",
                  process_result.error().message().c_str());
        return Result<bool, Error>(process_result.error());
    }

    // 生成本地索引
    uint32_t local_index = session_manager_->generateLocalIndex();
    peer->setLocalIndex(local_index);

    // 创建握手响应消息
    auto response_result = peer->noiseProtocol().createResponse();
    if (!response_result) {
        LOG_ERROR("Failed to create response: %s",
                  response_result.error().message().c_str());
        return Result<bool, Error>(response_result.error());
    }

    // 完成握手（提取会话密钥）
    auto complete_result = peer->completeHandshake();
    if (!complete_result) {
        return complete_result;
    }

    // 注册索引映射
    session_manager_->registerIndex(
        peer->localIndex(), peer->publicKey());

    // 发送响应给客户端
    auto send_result = udp_socket_->sendTo(*response_result, from);
    if (!send_result) {
        LOG_ERROR("Failed to send handshake response: %s",
                  send_result.error().message().c_str());
        return Result<bool, Error>(send_result.error());
    }

    peer->recordHandshake();
    LOG_INFO("Handshake complete with peer %s! VPN connection established",
             from.toString().c_str());
    return true;
}

Result<bool, Error> VpnServer::handleTransportMessage(
    bytes_view_t message,
    const network::SocketAddress& from) {

    // 解析头部获取receiver_index
    auto header_result = protocol::Codec::decodeTransportDataHeader(message);
    if (!header_result) {
        return Result<bool, Error>(header_result.error());
    }

    // 通过本地索引查找peer
    session::Peer* peer = session_manager_->findPeerByLocalIndex(
        header_result->receiver_index);

    if (!peer) {
        // 通过endpoint作为后备查找
        peer = session_manager_->findPeerByEndpoint(from);
    }

    if (!peer) {
        return makeError<bool>(ErrorCode::PEER_NOT_FOUND,
            "No peer found for transport message");
    }

    // 更新endpoint（支持漫游）
    if (!(peer->endpoint() == from)) {
        LOG_INFO("Peer endpoint changed: %s -> %s",
                 peer->endpoint().toString().c_str(),
                 from.toString().c_str());
        peer->setEndpoint(from);
    }

    // 解密数据包
    auto ip_packet_result = data_plane_->processTransportPacket(message, peer);
    if (!ip_packet_result) {
        LOG_ERROR("Failed to process transport packet: %s",
                  ip_packet_result.error().message().c_str());
        return Result<bool, Error>(ip_packet_result.error());
    }

    // 如果是keepalive（空载荷），不写入TUN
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

session::Peer* VpnServer::findPeerForPacket(bytes_view_t ip_packet) {
    if (ip_packet.size() < 20) {
        return nullptr;  // IPv4头最少20字节
    }

    // 检查IP版本
    uint8_t version = (ip_packet[0] >> 4) & 0x0F;
    if (version != 4) {
        LOG_WARN("Non-IPv4 packet (version=%u), dropping", version);
        return nullptr;
    }

    // 提取目的IP地址（IPv4头偏移16-19字节）
    struct in_addr dst_addr;
    std::memcpy(&dst_addr, ip_packet.data() + 16, 4);

    char dst_str[INET_ADDRSTRLEN];
    inet_ntop(AF_INET, &dst_addr, dst_str, sizeof(dst_str));

    auto it = allowed_ip_to_peer_.find(std::string(dst_str));
    if (it == allowed_ip_to_peer_.end()) {
        return nullptr;
    }

    return session_manager_->findPeerByPublicKey(it->second);
}

void VpnServer::sendKeepalive(session::Peer* peer) {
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

void VpnServer::onTimer() {
    // 检查所有peer的keepalive
    auto all_peers = session_manager_->getAllPeers();
    keepalive_manager_->checkPeers(all_peers);

    // 清理过期会话
    session_manager_->cleanup();
}

} // namespace tiny_vpn::app

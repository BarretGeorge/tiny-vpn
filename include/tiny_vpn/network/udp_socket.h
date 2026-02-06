#pragma once

#include "tiny_vpn/common/types.h"
#include "tiny_vpn/common/error.h"
#include "socket_address.h"
#include <optional>

namespace tiny_vpn::network {

class UdpSocket {
public:
    UdpSocket();
    ~UdpSocket();

    // 禁止拷贝
    UdpSocket(const UdpSocket&) = delete;
    UdpSocket& operator=(const UdpSocket&) = delete;

    // 允许移动
    UdpSocket(UdpSocket&& other) noexcept;
    UdpSocket& operator=(UdpSocket&& other) noexcept;

    // 创建socket
    Result<bool, Error> create(AddressFamily family = AddressFamily::IPv4);

    // 绑定到地址
    Result<bool, Error> bind(const SocketAddress& addr);
    Result<bool, Error> bind(uint16_t port);

    // 连接到远程地址 (用于默认目标)
    Result<bool, Error> connect(const SocketAddress& addr);

    // 发送数据
    Result<size_t, Error> sendTo(bytes_view_t data, const SocketAddress& addr);
    Result<size_t, Error> send(bytes_view_t data);  // 需要先connect

    // 接收数据
    Result<std::pair<size_t, SocketAddress>, Error> receiveFrom(bytes_span_t buffer);
    Result<size_t, Error> receive(bytes_span_t buffer);

    // 设置socket选项
    Result<bool, Error> setNonBlocking(bool non_blocking);
    Result<bool, Error> setReuseAddr(bool reuse);
    Result<bool, Error> setReusePort(bool reuse);
    Result<bool, Error> setReceiveBufferSize(size_t size);
    Result<bool, Error> setSendBufferSize(size_t size);

    // 获取本地地址
    Result<SocketAddress, Error> localAddress() const;

    // 获取文件描述符
    int fd() const { return fd_; }

    // 检查是否有效
    bool isValid() const { return fd_ >= 0; }

    // 关闭socket
    void close();

private:
    int fd_;

    Result<bool, Error> setSocketOption(int level, int optname, const void* optval, socklen_t optlen);
};

} // namespace tiny_vpn::network

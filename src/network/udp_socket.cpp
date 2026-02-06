#include "tiny_vpn/network/udp_socket.h"
#include "tiny_vpn/common/logger.h"
#include <unistd.h>
#include <fcntl.h>
#include <sys/socket.h>
#include <cstring>

namespace tiny_vpn::network {

UdpSocket::UdpSocket() : fd_(-1) {}

UdpSocket::~UdpSocket() {
    close();
}

UdpSocket::UdpSocket(UdpSocket&& other) noexcept : fd_(other.fd_) {
    other.fd_ = -1;
}

UdpSocket& UdpSocket::operator=(UdpSocket&& other) noexcept {
    if (this != &other) {
        close();
        fd_ = other.fd_;
        other.fd_ = -1;
    }
    return *this;
}

Result<bool, Error> UdpSocket::create(AddressFamily family) {
    if (isValid()) {
        close();
    }

    int af = family == AddressFamily::IPv4 ? AF_INET : AF_INET6;
    fd_ = socket(af, SOCK_DGRAM, IPPROTO_UDP);

    if (fd_ < 0) {
        return Result<bool, Error>(systemError("Failed to create socket"));
    }

    LOG_DEBUG("Created UDP socket fd={}", fd_);
    return true;
}

Result<bool, Error> UdpSocket::bind(const SocketAddress& addr) {
    if (!isValid()) {
        return makeError<bool>(
            ErrorCode::NETWORK_BIND_FAILED,
            "Socket not created"
        );
    }

    if (::bind(fd_, addr.sockaddr(), addr.sockaddrLen()) < 0) {
        return Result<bool, Error>(systemError(
            string_format("Failed to bind to %s", addr.toString().c_str())
        ));
    }

    LOG_INFO("Bound UDP socket to {}", addr.toString());
    return true;
}

Result<bool, Error> UdpSocket::bind(uint16_t port) {
    IPAddress any_addr;
    if (fd_ >= 0) {
        // 根据socket类型确定地址族
        struct sockaddr_storage storage;
        socklen_t len = sizeof(storage);
        if (getsockname(fd_, reinterpret_cast<struct sockaddr*>(&storage), &len) == 0) {
            if (storage.ss_family == AF_INET6) {
                bytes_t zero_addr(16, 0);
                any_addr = IPAddress::fromBytes(AddressFamily::IPv6, zero_addr);
            } else {
                bytes_t zero_addr(4, 0);
                any_addr = IPAddress::fromBytes(AddressFamily::IPv4, zero_addr);
            }
        }
    } else {
        bytes_t zero_addr(4, 0);
        any_addr = IPAddress::fromBytes(AddressFamily::IPv4, zero_addr);
    }

    return bind(SocketAddress(any_addr, port));
}

Result<bool, Error> UdpSocket::connect(const SocketAddress& addr) {
    if (!isValid()) {
        return makeError<bool>(
            ErrorCode::NETWORK_CONNECT_FAILED,
            "Socket not created"
        );
    }

    if (::connect(fd_, addr.sockaddr(), addr.sockaddrLen()) < 0) {
        return Result<bool, Error>(systemError(
            string_format("Failed to connect to %s", addr.toString().c_str())
        ));
    }

    LOG_DEBUG("Connected UDP socket to {}", addr.toString());
    return true;
}

Result<size_t, Error> UdpSocket::sendTo(bytes_view_t data, const SocketAddress& addr) {
    if (!isValid()) {
        return makeError<size_t>(
            ErrorCode::NETWORK_SEND_FAILED,
            "Socket not created"
        );
    }

    ssize_t sent = ::sendto(fd_, data.data(), data.size(), 0,
                           addr.sockaddr(), addr.sockaddrLen());

    if (sent < 0) {
        if (errno == EAGAIN || errno == EWOULDBLOCK) {
            return 0;  // 非阻塞模式下暂时无法发送
        }
        return Result<size_t, Error>(systemError("Failed to send data"));
    }

    return static_cast<size_t>(sent);
}

Result<size_t, Error> UdpSocket::send(bytes_view_t data) {
    if (!isValid()) {
        return makeError<size_t>(
            ErrorCode::NETWORK_SEND_FAILED,
            "Socket not created"
        );
    }

    ssize_t sent = ::send(fd_, data.data(), data.size(), 0);

    if (sent < 0) {
        if (errno == EAGAIN || errno == EWOULDBLOCK) {
            return 0;
        }
        return Result<size_t, Error>(systemError("Failed to send data"));
    }

    return static_cast<size_t>(sent);
}

Result<std::pair<size_t, SocketAddress>, Error> UdpSocket::receiveFrom(bytes_span_t buffer) {
    if (!isValid()) {
        return makeError<std::pair<size_t, SocketAddress>>(
            ErrorCode::NETWORK_RECEIVE_FAILED,
            "Socket not created"
        );
    }

    struct sockaddr_storage storage;
    socklen_t len = sizeof(storage);

    ssize_t received = ::recvfrom(fd_, buffer.data(), buffer.size(), 0,
                                 reinterpret_cast<struct sockaddr*>(&storage), &len);

    if (received < 0) {
        if (errno == EAGAIN || errno == EWOULDBLOCK) {
            return std::make_pair(size_t(0), SocketAddress());
        }
        return Result<std::pair<size_t, SocketAddress>, Error>(systemError("Failed to receive data"));
    }

    SocketAddress addr = SocketAddress::fromSockaddr(
        reinterpret_cast<struct sockaddr*>(&storage), len
    );

    return std::make_pair(static_cast<size_t>(received), addr);
}

Result<size_t, Error> UdpSocket::receive(bytes_span_t buffer) {
    if (!isValid()) {
        return makeError<size_t>(
            ErrorCode::NETWORK_RECEIVE_FAILED,
            "Socket not created"
        );
    }

    ssize_t received = ::recv(fd_, buffer.data(), buffer.size(), 0);

    if (received < 0) {
        if (errno == EAGAIN || errno == EWOULDBLOCK) {
            return 0;
        }
        return Result<size_t, Error>(systemError("Failed to receive data"));
    }

    return static_cast<size_t>(received);
}

Result<bool, Error> UdpSocket::setNonBlocking(bool non_blocking) {
    if (!isValid()) {
        return makeError<bool>(
            ErrorCode::NETWORK_BIND_FAILED,
            "Socket not created"
        );
    }

    int flags = fcntl(fd_, F_GETFL, 0);
    if (flags < 0) {
        return Result<bool, Error>(systemError("Failed to get socket flags"));
    }

    if (non_blocking) {
        flags |= O_NONBLOCK;
    } else {
        flags &= ~O_NONBLOCK;
    }

    if (fcntl(fd_, F_SETFL, flags) < 0) {
        return Result<bool, Error>(systemError("Failed to set socket flags"));
    }

    return true;
}

Result<bool, Error> UdpSocket::setReuseAddr(bool reuse) {
    int val = reuse ? 1 : 0;
    return setSocketOption(SOL_SOCKET, SO_REUSEADDR, &val, sizeof(val));
}

Result<bool, Error> UdpSocket::setReusePort(bool reuse) {
    int val = reuse ? 1 : 0;
    return setSocketOption(SOL_SOCKET, SO_REUSEPORT, &val, sizeof(val));
}

Result<bool, Error> UdpSocket::setReceiveBufferSize(size_t size) {
    int val = static_cast<int>(size);
    return setSocketOption(SOL_SOCKET, SO_RCVBUF, &val, sizeof(val));
}

Result<bool, Error> UdpSocket::setSendBufferSize(size_t size) {
    int val = static_cast<int>(size);
    return setSocketOption(SOL_SOCKET, SO_SNDBUF, &val, sizeof(val));
}

Result<SocketAddress, Error> UdpSocket::localAddress() const {
    if (!isValid()) {
        return makeError<SocketAddress>(
            ErrorCode::NETWORK_BIND_FAILED,
            "Socket not created"
        );
    }

    struct sockaddr_storage storage;
    socklen_t len = sizeof(storage);

    if (getsockname(fd_, reinterpret_cast<struct sockaddr*>(&storage), &len) < 0) {
        return Result<SocketAddress, Error>(systemError("Failed to get local address"));
    }

    return SocketAddress::fromSockaddr(
        reinterpret_cast<struct sockaddr*>(&storage), len
    );
}

void UdpSocket::close() {
    if (isValid()) {
        LOG_DEBUG("Closing UDP socket fd={}", fd_);
        ::close(fd_);
        fd_ = -1;
    }
}

Result<bool, Error> UdpSocket::setSocketOption(int level, int optname,
                                        const void* optval, socklen_t optlen) {
    if (!isValid()) {
        return makeError<bool>(
            ErrorCode::NETWORK_BIND_FAILED,
            "Socket not created"
        );
    }

    if (setsockopt(fd_, level, optname, optval, optlen) < 0) {
        return Result<bool, Error>(systemError("Failed to set socket option"));
    }

    return true;
}

} // namespace tiny_vpn::network

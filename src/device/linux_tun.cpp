#include "tiny_vpn/device/linux_tun.h"
#include "tiny_vpn/common/logger.h"
#include <fcntl.h>
#include <unistd.h>
#include <sys/ioctl.h>
#include <sys/socket.h>
#include <linux/if.h>
#include <linux/if_tun.h>
#include <cstring>
#include <sstream>

namespace tiny_vpn::device {

LinuxTunDevice::LinuxTunDevice() : fd_(-1), mtu_(DEFAULT_MTU) {}

LinuxTunDevice::~LinuxTunDevice() {
    close();
}

Result<bool, Error> LinuxTunDevice::create(const std::string& name) {
    if (isValid()) {
        close();
    }

    // 打开TUN设备
    fd_ = open("/dev/net/tun", O_RDWR);
    if (fd_ < 0) {
        return Result<bool, Error>(systemError("Failed to open /dev/net/tun"));
    }

    // 配置TUN设备
    struct ifreq ifr;
    std::memset(&ifr, 0, sizeof(ifr));
    ifr.ifr_flags = IFF_TUN | IFF_NO_PI;  // TUN模式，无协议信息

    if (!name.empty()) {
        strncpy(ifr.ifr_name, name.c_str(), IFNAMSIZ - 1);
    }

    // 创建设备
    if (ioctl(fd_, TUNSETIFF, &ifr) < 0) {
        ::close(fd_);
        fd_ = -1;
        return Result<bool, Error>(systemError("Failed to create TUN device"));
    }

    name_ = ifr.ifr_name;
    LOG_INFO("Created TUN device: {} (fd={})", name_, fd_);

    return true;
}

Result<bool, Error> LinuxTunDevice::setAddress(const IPAddress& addr, uint8_t prefix_len) {
    if (!isValid()) {
        return makeError<bool>(ErrorCode::DEVICE_CONFIG_FAILED, "Device not created");
    }

    // 使用ip命令设置地址
    // ip addr add <addr>/<prefix_len> dev <name>
    std::ostringstream cmd;
    cmd << "ip addr add " << addr.toString() << "/" << static_cast<int>(prefix_len)
        << " dev " << name_;

    auto result = executeCommand(cmd.str());
    if (result) {
        LOG_INFO("Set address {} on {}", addr.toString(), name_);
    }
    return result;
}

Result<bool, Error> LinuxTunDevice::up() {
    if (!isValid()) {
        return makeError<bool>(ErrorCode::DEVICE_UP_FAILED, "Device not created");
    }

    // 使用ip命令启用设备
    // ip link set <name> up
    std::ostringstream cmd;
    cmd << "ip link set " << name_ << " up";

    auto result = executeCommand(cmd.str());
    if (result) {
        LOG_INFO("Brought up device {}", name_);
    }
    return result;
}

Result<bool, Error> LinuxTunDevice::down() {
    if (!isValid()) {
        return makeError<bool>(ErrorCode::DEVICE_DOWN_FAILED, "Device not created");
    }

    // 使用ip命令禁用设备
    // ip link set <name> down
    std::ostringstream cmd;
    cmd << "ip link set " << name_ << " down";

    auto result = executeCommand(cmd.str());
    if (result) {
        LOG_INFO("Brought down device {}", name_);
    }
    return result;
}

Result<bool, Error> LinuxTunDevice::setMtu(uint16_t mtu) {
    if (!isValid()) {
        return makeError<bool>(ErrorCode::DEVICE_CONFIG_FAILED, "Device not created");
    }

    // 使用ip命令设置MTU
    // ip link set <name> mtu <mtu>
    std::ostringstream cmd;
    cmd << "ip link set " << name_ << " mtu " << mtu;

    auto result = executeCommand(cmd.str());
    if (result) {
        mtu_ = mtu;
        LOG_INFO("Set MTU {} on {}", mtu, name_);
    }
    return result;
}

Result<size_t, Error> LinuxTunDevice::read(bytes_span_t buffer) {
    if (!isValid()) {
        return makeError<size_t>(ErrorCode::DEVICE_READ_FAILED, "Device not created");
    }

    ssize_t n = ::read(fd_, buffer.data(), buffer.size());
    if (n < 0) {
        if (errno == EAGAIN || errno == EWOULDBLOCK) {
            return 0;  // 非阻塞模式下暂时无数据
        }
        return Result<size_t, Error>(systemError("Failed to read from TUN device"));
    }

    return static_cast<size_t>(n);
}

Result<size_t, Error> LinuxTunDevice::write(bytes_view_t packet) {
    if (!isValid()) {
        return makeError<size_t>(ErrorCode::DEVICE_WRITE_FAILED, "Device not created");
    }

    ssize_t n = ::write(fd_, packet.data(), packet.size());
    if (n < 0) {
        if (errno == EAGAIN || errno == EWOULDBLOCK) {
            return 0;  // 非阻塞模式下暂时无法写入
        }
        return Result<size_t, Error>(systemError("Failed to write to TUN device"));
    }

    return static_cast<size_t>(n);
}

void LinuxTunDevice::close() {
    if (isValid()) {
        LOG_INFO("Closing TUN device {} (fd={})", name_, fd_);
        ::close(fd_);
        fd_ = -1;
        name_.clear();
    }
}

Result<bool, Error> LinuxTunDevice::executeCommand(const std::string& cmd) {
    LOG_DEBUG("Executing command: {}", cmd);

    int ret = system(cmd.c_str());
    if (ret != 0) {
        return makeError<bool>(
            ErrorCode::DEVICE_CONFIG_FAILED,
            "Command failed: " + cmd + " (exit code: " + std::to_string(ret) + ")"
        );
    }

    return true;
}

} // namespace tiny_vpn::device

#pragma once

#include "tun_device.h"

namespace tiny_vpn::device {

class LinuxTunDevice : public TunDevice {
public:
    LinuxTunDevice();
    ~LinuxTunDevice() override;

    Result<bool, Error> create(const std::string& name) override;
    Result<bool, Error> setAddress(const IPAddress& addr, uint8_t prefix_len) override;
    Result<bool, Error> up() override;
    Result<bool, Error> down() override;
    uint16_t mtu() const override { return mtu_; }
    Result<bool, Error> setMtu(uint16_t mtu) override;
    int fd() const override { return fd_; }
    Result<size_t, Error> read(bytes_span_t buffer) override;
    Result<size_t, Error> write(bytes_view_t packet) override;
    const std::string& name() const override { return name_; }
    void close() override;
    bool isValid() const override { return fd_ >= 0; }

private:
    int fd_;
    std::string name_;
    uint16_t mtu_;

    // 执行系统命令的辅助函数
    Result<bool, Error> executeCommand(const std::string& cmd);
};

} // namespace tiny_vpn::device

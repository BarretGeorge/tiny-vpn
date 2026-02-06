#pragma once

#include "tiny_vpn/common/types.h"
#include "tiny_vpn/common/error.h"
#include "tiny_vpn/common/ip_address.h"
#include <string>
#include <memory>

namespace tiny_vpn::device {

class TunDevice {
public:
    virtual ~TunDevice() = default;

    // 创建TUN设备
    virtual Result<bool, Error> create(const std::string& name) = 0;

    // 设置IP地址和子网掩码
    virtual Result<bool, Error> setAddress(const IPAddress& addr, uint8_t prefix_len) = 0;

    // 启用设备
    virtual Result<bool, Error> up() = 0;

    // 禁用设备
    virtual Result<bool, Error> down() = 0;

    // 获取设备MTU
    virtual uint16_t mtu() const = 0;

    // 设置设备MTU
    virtual Result<bool, Error> setMtu(uint16_t mtu) = 0;

    // 获取文件描述符（用于事件循环）
    virtual int fd() const = 0;

    // 读取IP包
    virtual Result<size_t, Error> read(bytes_span_t buffer) = 0;

    // 写入IP包
    virtual Result<size_t, Error> write(bytes_view_t packet) = 0;

    // 获取设备名称
    virtual const std::string& name() const = 0;

    // 关闭设备
    virtual void close() = 0;

    // 检查设备是否有效
    virtual bool isValid() const = 0;

    // 工厂函数
    static std::unique_ptr<TunDevice> create();
};

} // namespace tiny_vpn::device

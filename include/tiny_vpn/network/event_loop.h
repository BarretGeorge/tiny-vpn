#pragma once

#include "tiny_vpn/common/types.h"
#include "tiny_vpn/common/error.h"
#include <functional>
#include <memory>

namespace tiny_vpn::network {

// 事件类型
enum class EventType : uint32_t {
    NONE = 0,
    READ = 1 << 0,
    WRITE = 1 << 1,
    ERROR = 1 << 2,
    HANGUP = 1 << 3
};

inline EventType operator|(EventType a, EventType b) {
    return static_cast<EventType>(
        static_cast<uint32_t>(a) | static_cast<uint32_t>(b)
    );
}

inline EventType operator&(EventType a, EventType b) {
    return static_cast<EventType>(
        static_cast<uint32_t>(a) & static_cast<uint32_t>(b)
    );
}

inline bool operator!(EventType a) {
    return static_cast<uint32_t>(a) == 0;
}

// 事件回调
using EventCallback = std::function<void(int fd, EventType events)>;

// 事件循环抽象接口
class EventLoop {
public:
    virtual ~EventLoop() = default;

    // 初始化事件循环
    virtual Result<bool, Error> init() = 0;

    // 添加文件描述符到事件循环
    virtual Result<bool, Error> addFd(int fd, EventType events, EventCallback callback) = 0;

    // 修改文件描述符的事件
    virtual Result<bool, Error> modifyFd(int fd, EventType events) = 0;

    // 移除文件描述符
    virtual Result<bool, Error> removeFd(int fd) = 0;

    // 等待事件（阻塞）
    // timeout_ms: 超时时间（毫秒），-1表示无限等待
    // 返回：发生事件的数量
    virtual Result<int, Error> wait(int timeout_ms) = 0;

    // 停止事件循环
    virtual void stop() = 0;

    // 检查是否正在运行
    virtual bool isRunning() const = 0;
};

// 工厂函数 - 创建平台特定的事件循环
std::unique_ptr<EventLoop> createEventLoop();

} // namespace tiny_vpn::network

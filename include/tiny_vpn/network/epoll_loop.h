#pragma once

#include "event_loop.h"
#include <unordered_map>
#include <sys/epoll.h>

namespace tiny_vpn::network {

class EpollEventLoop : public EventLoop {
public:
    EpollEventLoop();
    ~EpollEventLoop() override;

    Result<bool, Error> init() override;
    Result<bool, Error> addFd(int fd, EventType events, EventCallback callback) override;
    Result<bool, Error> modifyFd(int fd, EventType events) override;
    Result<bool, Error> removeFd(int fd) override;
    Result<int, Error> wait(int timeout_ms) override;
    void stop() override;
    bool isRunning() const override { return running_; }

private:
    int epoll_fd_;
    bool running_;

    struct FdInfo {
        EventCallback callback;
        EventType events;
    };

    std::unordered_map<int, FdInfo> fd_map_;

    static uint32_t eventTypeToEpoll(EventType events);
    static EventType epollToEventType(uint32_t events);
};

} // namespace tiny_vpn::network

#include "tiny_vpn/network/epoll_loop.h"
#include "tiny_vpn/common/logger.h"
#include <unistd.h>
#include <cstring>

namespace tiny_vpn::network {

constexpr int MAX_EVENTS = 64;

EpollEventLoop::EpollEventLoop() : epoll_fd_(-1), running_(false) {}

EpollEventLoop::~EpollEventLoop() {
    if (epoll_fd_ >= 0) {
        close(epoll_fd_);
    }
}

Result<bool, Error> EpollEventLoop::init() {
    epoll_fd_ = epoll_create1(EPOLL_CLOEXEC);
    if (epoll_fd_ < 0) {
        return Result<bool, Error>(systemError("Failed to create epoll instance"));
    }

    running_ = true;
    LOG_INFO("Epoll event loop initialized (fd={})", epoll_fd_);
    return true;
}

Result<bool, Error> EpollEventLoop::addFd(int fd, EventType events, EventCallback callback) {
    if (epoll_fd_ < 0) {
        return makeError<bool>(ErrorCode::UNKNOWN, "Event loop not initialized");
    }

    if (fd_map_.find(fd) != fd_map_.end()) {
        return makeError<bool>(ErrorCode::UNKNOWN, "File descriptor already added");
    }

    struct epoll_event ev;
    std::memset(&ev, 0, sizeof(ev));
    ev.events = eventTypeToEpoll(events);
    ev.data.fd = fd;

    if (epoll_ctl(epoll_fd_, EPOLL_CTL_ADD, fd, &ev) < 0) {
        return Result<bool, Error>(systemError("Failed to add fd to epoll"));
    }

    fd_map_[fd] = FdInfo{std::move(callback), events};
    LOG_DEBUG("Added fd={} to epoll with events={}", fd, static_cast<uint32_t>(events));
    return true;
}

Result<bool, Error> EpollEventLoop::modifyFd(int fd, EventType events) {
    if (epoll_fd_ < 0) {
        return makeError<bool>(ErrorCode::UNKNOWN, "Event loop not initialized");
    }

    auto it = fd_map_.find(fd);
    if (it == fd_map_.end()) {
        return makeError<bool>(ErrorCode::UNKNOWN, "File descriptor not found");
    }

    struct epoll_event ev;
    std::memset(&ev, 0, sizeof(ev));
    ev.events = eventTypeToEpoll(events);
    ev.data.fd = fd;

    if (epoll_ctl(epoll_fd_, EPOLL_CTL_MOD, fd, &ev) < 0) {
        return Result<bool, Error>(systemError("Failed to modify fd in epoll"));
    }

    it->second.events = events;
    LOG_DEBUG("Modified fd={} events to {}", fd, static_cast<uint32_t>(events));
    return true;
}

Result<bool, Error> EpollEventLoop::removeFd(int fd) {
    if (epoll_fd_ < 0) {
        return makeError<bool>(ErrorCode::UNKNOWN, "Event loop not initialized");
    }

    auto it = fd_map_.find(fd);
    if (it == fd_map_.end()) {
        return makeError<bool>(ErrorCode::UNKNOWN, "File descriptor not found");
    }

    if (epoll_ctl(epoll_fd_, EPOLL_CTL_DEL, fd, nullptr) < 0) {
        return Result<bool, Error>(systemError("Failed to remove fd from epoll"));
    }

    fd_map_.erase(it);
    LOG_DEBUG("Removed fd={} from epoll", fd);
    return true;
}

Result<int, Error> EpollEventLoop::wait(int timeout_ms) {
    if (epoll_fd_ < 0) {
        return makeError<int>(ErrorCode::UNKNOWN, "Event loop not initialized");
    }

    struct epoll_event events[MAX_EVENTS];
    int nfds = epoll_wait(epoll_fd_, events, MAX_EVENTS, timeout_ms);

    if (nfds < 0) {
        if (errno == EINTR) {
            return 0;  // 被信号中断，不是错误
        }
        return Result<int, Error>(systemError("epoll_wait failed"));
    }

    // 处理所有就绪的事件
    for (int i = 0; i < nfds; ++i) {
        int fd = events[i].data.fd;
        EventType event_type = epollToEventType(events[i].events);

        auto it = fd_map_.find(fd);
        if (it != fd_map_.end() && it->second.callback) {
            it->second.callback(fd, event_type);
        }
    }

    return nfds;
}

void EpollEventLoop::stop() {
    running_ = false;
    LOG_INFO("Stopping epoll event loop");
}

uint32_t EpollEventLoop::eventTypeToEpoll(EventType events) {
    uint32_t epoll_events = 0;

    if (static_cast<uint32_t>(events & EventType::READ)) {
        epoll_events |= EPOLLIN;
    }
    if (static_cast<uint32_t>(events & EventType::WRITE)) {
        epoll_events |= EPOLLOUT;
    }

    // 默认使用边缘触发模式
    epoll_events |= EPOLLET;

    return epoll_events;
}

EventType EpollEventLoop::epollToEventType(uint32_t events) {
    EventType event_type = EventType::NONE;

    if (events & EPOLLIN) {
        event_type = event_type | EventType::READ;
    }
    if (events & EPOLLOUT) {
        event_type = event_type | EventType::WRITE;
    }
    if (events & EPOLLERR) {
        event_type = event_type | EventType::ERROR;
    }
    if (events & EPOLLHUP) {
        event_type = event_type | EventType::HANGUP;
    }

    return event_type;
}

std::unique_ptr<EventLoop> createEventLoop() {
#ifdef PLATFORM_LINUX
    return std::make_unique<EpollEventLoop>();
#else
    #error "Unsupported platform for event loop"
#endif
}

} // namespace tiny_vpn::network

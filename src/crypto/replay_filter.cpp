#include "tiny_vpn/crypto/replay_filter.h"
#include "tiny_vpn/common/logger.h"

namespace tiny_vpn::crypto {

ReplayFilter::ReplayFilter(size_t window_size)
    : expected_counter_(0),
      max_received_counter_(0),
      window_size_(window_size) {
    received_window_.reset();
}

bool ReplayFilter::validateAndUpdate(uint64_t counter) {
    // 第一个数据包
    if (expected_counter_ == 0) {
        expected_counter_ = counter + 1;
        max_received_counter_ = counter;
        received_window_.reset();
        received_window_.set(0);
        return true;
    }

    // 数据包来自未来（正常情况）
    if (counter >= expected_counter_) {
        uint64_t diff = counter - expected_counter_;

        if (diff < window_size_) {
            // 在窗口范围内，左移窗口
            received_window_ <<= diff;
            received_window_.set(0);
        } else {
            // 超出窗口，重置窗口
            received_window_.reset();
            received_window_.set(0);
        }

        expected_counter_ = counter + 1;
        max_received_counter_ = counter;
        return true;
    }

    // 数据包来自过去（乱序或重放）
    uint64_t diff = expected_counter_ - counter - 1;

    // 超出窗口范围，拒绝
    if (diff >= window_size_) {
        LOG_DEBUG("Rejected counter %lu: too old (expected %lu, window %zu)",
                 counter, expected_counter_, window_size_);
        return false;
    }

    // 在窗口范围内，检查是否已接收
    if (received_window_[diff]) {
        // 重放攻击
        LOG_WARN("Replay attack detected: counter %lu", counter);
        return false;
    }

    // 标记为已接收
    received_window_.set(diff);
    return true;
}

void ReplayFilter::reset() {
    expected_counter_ = 0;
    max_received_counter_ = 0;
    received_window_.reset();
    LOG_DEBUG("Replay filter reset");
}

} // namespace tiny_vpn::crypto

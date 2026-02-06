#pragma once

#include "tiny_vpn/common/types.h"
#include <bitset>

namespace tiny_vpn::crypto {

// 防重放攻击过滤器
// 使用滑动窗口算法检测重放的数据包
class ReplayFilter {
public:
    explicit ReplayFilter(size_t window_size = REPLAY_WINDOW_SIZE);

    // 验证并更新计数器
    // 返回true表示这是一个新的有效数据包
    // 返回false表示这是一个重放攻击或乱序太严重的数据包
    bool validateAndUpdate(uint64_t counter);

    // 重置过滤器状态
    void reset();

    // 获取当前期望的计数器值
    uint64_t expectedCounter() const { return expected_counter_; }

    // 获取接收到的最大计数器值
    uint64_t maxReceivedCounter() const { return max_received_counter_; }

private:
    uint64_t expected_counter_;      // 期望接收的下一个计数器
    uint64_t max_received_counter_;  // 已接收的最大计数器
    std::bitset<REPLAY_WINDOW_SIZE> received_window_;  // 接收窗口位图
    size_t window_size_;
};

} // namespace tiny_vpn::crypto

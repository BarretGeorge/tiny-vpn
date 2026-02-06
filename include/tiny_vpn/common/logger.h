#pragma once

#include "compat.h"
#include <string>
#include <iostream>
#include <chrono>
#include <mutex>
#include <sstream>
#include <iomanip>

namespace tiny_vpn {

enum class LogLevel {
    DEBUG,
    INFO,
    WARN,
    ERROR
};

class Logger {
public:
    static Logger& instance() {
        static Logger logger;
        return logger;
    }

    void setLevel(LogLevel level) {
        std::lock_guard<std::mutex> lock(mutex_);
        level_ = level;
    }

    LogLevel getLevel() const {
        return level_;
    }

    template<typename... Args>
    void log(LogLevel level,
             const char* file,
             int line,
             const char* fmt,
             Args&&... args) {
        if (level < level_) {
            return;
        }

        std::lock_guard<std::mutex> lock(mutex_);

        auto now = std::chrono::system_clock::now();
        auto time_str = formatTime(now);

        std::string level_str = levelToString(level);
        std::string message = string_format(fmt, std::forward<Args>(args)...);

        // 格式: [时间] [级别] [文件:行] 消息
        std::cerr << "[" << time_str << "] "
                  << "[" << level_str << "] "
                  << "[" << file << ":" << line << "] "
                  << message << "\n";
    }

private:
    Logger() = default;
    LogLevel level_ = LogLevel::INFO;
    mutable std::mutex mutex_;

    static std::string levelToString(LogLevel level) {
        switch (level) {
            case LogLevel::DEBUG: return "DEBUG";
            case LogLevel::INFO:  return "INFO ";
            case LogLevel::WARN:  return "WARN ";
            case LogLevel::ERROR: return "ERROR";
            default: return "UNKNOWN";
        }
    }

    static std::string formatTime(std::chrono::system_clock::time_point tp) {
        auto time = std::chrono::system_clock::to_time_t(tp);
        auto ms = std::chrono::duration_cast<std::chrono::milliseconds>(
            tp.time_since_epoch()) % 1000;

        std::tm tm;
        localtime_r(&time, &tm);

        char buffer[64];
        std::snprintf(buffer, sizeof(buffer),
                     "%04d-%02d-%02d %02d:%02d:%02d.%03d",
                     tm.tm_year + 1900,
                     tm.tm_mon + 1,
                     tm.tm_mday,
                     tm.tm_hour,
                     tm.tm_min,
                     tm.tm_sec,
                     static_cast<int>(ms.count()));
        return std::string(buffer);
    }
};

// 便捷宏
#define LOG_DEBUG(fmt, ...) \
    tiny_vpn::Logger::instance().log(tiny_vpn::LogLevel::DEBUG, \
                                      __FILE__, __LINE__, fmt, ##__VA_ARGS__)

#define LOG_INFO(fmt, ...) \
    tiny_vpn::Logger::instance().log(tiny_vpn::LogLevel::INFO, \
                                      __FILE__, __LINE__, fmt, ##__VA_ARGS__)

#define LOG_WARN(fmt, ...) \
    tiny_vpn::Logger::instance().log(tiny_vpn::LogLevel::WARN, \
                                      __FILE__, __LINE__, fmt, ##__VA_ARGS__)

#define LOG_ERROR(fmt, ...) \
    tiny_vpn::Logger::instance().log(tiny_vpn::LogLevel::ERROR, \
                                      __FILE__, __LINE__, fmt, ##__VA_ARGS__)

} // namespace tiny_vpn

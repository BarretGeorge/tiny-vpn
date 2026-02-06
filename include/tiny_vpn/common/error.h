#pragma once

#include "compat.h"
#include <string>
#include <system_error>
#include <cerrno>
#include <cstring>

namespace tiny_vpn {

// 错误码
enum class ErrorCode {
    SUCCESS = 0,

    // 设备错误 (1-99)
    DEVICE_CREATE_FAILED = 1,
    DEVICE_CONFIG_FAILED = 2,
    DEVICE_UP_FAILED = 3,
    DEVICE_DOWN_FAILED = 4,
    DEVICE_READ_FAILED = 5,
    DEVICE_WRITE_FAILED = 6,

    // 网络错误 (100-199)
    NETWORK_BIND_FAILED = 100,
    NETWORK_CONNECT_FAILED = 101,
    NETWORK_SEND_FAILED = 102,
    NETWORK_RECEIVE_FAILED = 103,
    NETWORK_TIMEOUT = 104,

    // 加密错误 (200-299)
    CRYPTO_ERROR = 200,
    KEY_GENERATION_FAILED = 201,
    ENCRYPTION_FAILED = 202,
    DECRYPTION_FAILED = 203,
    INVALID_KEY = 204,

    // 协议错误 (300-399)
    HANDSHAKE_FAILED = 300,
    INVALID_PACKET = 301,
    INVALID_MESSAGE_TYPE = 302,
    REPLAY_ATTACK = 303,
    TIMESTAMP_EXPIRED = 304,
    AUTHENTICATION_FAILED = 305,

    // 会话错误 (400-499)
    PEER_NOT_FOUND = 400,
    SESSION_TIMEOUT = 401,
    SESSION_NOT_ESTABLISHED = 402,
    INVALID_STATE = 403,
    NO_SESSION_KEYS = 404,

    // 配置错误 (500-599)
    CONFIG_PARSE_FAILED = 500,
    CONFIG_INVALID = 501,
    CONFIG_FILE_NOT_FOUND = 502,
    CONFIG_ERROR = 503,
    INVALID_ARGUMENT = 504,

    // 系统错误 (600-699)
    PERMISSION_DENIED = 600,
    RESOURCE_EXHAUSTED = 601,
    OPERATION_NOT_SUPPORTED = 602,
    TIMEOUT = 603,

    // 未知错误
    UNKNOWN = 999
};

class Error {
public:
    Error() : code_(ErrorCode::SUCCESS) {}

    Error(ErrorCode code, std::string message)
        : code_(code), message_(std::move(message)) {}

    Error(ErrorCode code, const char* message)
        : code_(code), message_(message) {}

    ErrorCode code() const { return code_; }
    const std::string& message() const { return message_; }

    explicit operator bool() const {
        return code_ != ErrorCode::SUCCESS;
    }

    std::string toString() const {
        return string_format("[%d] %s", static_cast<int>(code_), message_.c_str());
    }

private:
    ErrorCode code_;
    std::string message_;
};

// 便捷函数
inline Error makeError(ErrorCode code, const std::string& message) {
    return Error(code, message);
}

template<typename T>
inline Result<T, Error> makeResult(T&& value) {
    return Result<T, Error>(std::forward<T>(value));
}

template<typename T>
inline Result<T, Error> makeError(ErrorCode code, const std::string& message) {
    return Result<T, Error>(Error(code, message));
}

// 系统错误转换
inline Error systemError(const std::string& message) {
    return Error(
        ErrorCode::UNKNOWN,
        string_format("%s: %s (errno: %d)", message.c_str(), std::strerror(errno), errno)
    );
}

} // namespace tiny_vpn

#pragma once

#include <string>
#include <variant>
#include <sstream>
#include <iomanip>
#include <cstring>

namespace tiny_vpn {

// Simple string formatting function (替代std::format)
template<typename... Args>
std::string format_string(Args&&... args) {
    std::ostringstream oss;
    (oss << ... << std::forward<Args>(args));
    return oss.str();
}

// Variadic template helper for sprintf-style formatting
template<typename... Args>
std::string string_format(const char* format, Args... args) {
    int size_s = std::snprintf(nullptr, 0, format, args...) + 1;
    if (size_s <= 0) {
        return "";
    }
    auto size = static_cast<size_t>(size_s);
    std::string result(size, '\0');
    std::snprintf(result.data(), size, format, args...);
    result.pop_back(); // Remove null terminator
    return result;
}

// Simple Result type (替代std::expected)
template<typename T, typename E>
class Result {
public:
    // Construct with value
    Result(const T& value) : storage_(value), has_value_(true) {}
    Result(T&& value) : storage_(std::move(value)), has_value_(true) {}

    // Construct with error
    Result(const E& error) : storage_(error), has_value_(false) {}
    Result(E&& error) : storage_(std::move(error)), has_value_(false) {}

    // Check if has value
    bool has_value() const { return has_value_; }
    explicit operator bool() const { return has_value_; }

    // Get value
    T& value() & {
        if (!has_value_) throw std::bad_variant_access();
        return std::get<T>(storage_);
    }

    const T& value() const & {
        if (!has_value_) throw std::bad_variant_access();
        return std::get<T>(storage_);
    }

    T&& value() && {
        if (!has_value_) throw std::bad_variant_access();
        return std::get<T>(std::move(storage_));
    }

    // Get error
    E& error() & {
        if (has_value_) throw std::bad_variant_access();
        return std::get<E>(storage_);
    }

    const E& error() const & {
        if (has_value_) throw std::bad_variant_access();
        return std::get<E>(storage_);
    }

    // Dereference operators
    T& operator*() & { return value(); }
    const T& operator*() const & { return value(); }
    T&& operator*() && { return std::move(value()); }

    T* operator->() { return &value(); }
    const T* operator->() const { return &value(); }

private:
    std::variant<T, E> storage_;
    bool has_value_;
};

// Helper for unexpected (error) values
template<typename E>
class Unexpected {
public:
    explicit Unexpected(const E& error) : error_(error) {}
    explicit Unexpected(E&& error) : error_(std::move(error)) {}

    const E& error() const & { return error_; }
    E& error() & { return error_; }
    E&& error() && { return std::move(error_); }

private:
    E error_;
};

template<typename E>
Unexpected<E> unexpected(E&& error) {
    return Unexpected<E>(std::forward<E>(error));
}

} // namespace tiny_vpn

// Macro to simplify error handling
#define TRY(expr) \
    ({ \
        auto _result = (expr); \
        if (!_result) return tiny_vpn::unexpected(std::move(_result.error())); \
        std::move(*_result); \
    })

cmake_minimum_required(VERSION 3.20)
project(tiny-vpn VERSION 0.1.0 LANGUAGES CXX)

# C++20标准
set(CMAKE_CXX_STANDARD 20)
set(CMAKE_CXX_STANDARD_REQUIRED ON)
set(CMAKE_CXX_EXTENSIONS OFF)
set(CMAKE_EXPORT_COMPILE_COMMANDS ON)

# 编译选项
add_compile_options(
    -Wall
    -Wextra
    -Wpedantic
    $<$<CONFIG:Debug>:-g>
    $<$<CONFIG:Debug>:-O0>
    $<$<CONFIG:Debug>:-fsanitize=address>
    $<$<CONFIG:Release>:-O3>
    $<$<CONFIG:Release>:-march=native>
)

# 链接选项
add_link_options(
    $<$<CONFIG:Debug>:-fsanitize=address>
)

# 平台检测
if(CMAKE_SYSTEM_NAME STREQUAL "Linux")
    set(PLATFORM_LINUX TRUE)
    add_definitions(-DPLATFORM_LINUX)
    message(STATUS "Building for Linux")
elseif(CMAKE_SYSTEM_NAME STREQUAL "Darwin")
    set(PLATFORM_MACOS TRUE)
    add_definitions(-DPLATFORM_MACOS)
    message(STATUS "Building for macOS")
elseif(CMAKE_SYSTEM_NAME STREQUAL "Windows")
    set(PLATFORM_WINDOWS TRUE)
    add_definitions(-DPLATFORM_WINDOWS)
    message(STATUS "Building for Windows")
else()
    message(FATAL_ERROR "Unsupported platform: ${CMAKE_SYSTEM_NAME}")
endif()

# 查找libsodium
find_package(PkgConfig REQUIRED)
pkg_check_modules(SODIUM REQUIRED libsodium)

# 包含目录
include_directories(
    ${CMAKE_SOURCE_DIR}/include
    ${CMAKE_SOURCE_DIR}/third_party
    ${SODIUM_INCLUDE_DIRS}
)

# 源文件 - 通用模块
file(GLOB_RECURSE COMMON_SOURCES
    "src/common/*.cpp"
    "src/crypto/*.cpp"
    "src/protocol/*.cpp"
    "src/session/*.cpp"
    "src/network/*.cpp"
)

# 平台特定源文件
if(PLATFORM_LINUX)
    file(GLOB PLATFORM_SOURCES
        "src/device/tun_device.cpp"
        "src/device/linux_tun.cpp"
        "src/routing/linux_route.cpp"
        "src/network/epoll_loop.cpp"
    )
elseif(PLATFORM_MACOS)
    file(GLOB PLATFORM_SOURCES
        "src/device/tun_device.cpp"
        "src/device/macos_utun.cpp"
        "src/routing/macos_route.cpp"
        "src/network/kqueue_loop.cpp"
    )
elseif(PLATFORM_WINDOWS)
    file(GLOB PLATFORM_SOURCES
        "src/device/tun_device.cpp"
        "src/device/windows_wintun.cpp"
        "src/routing/windows_route.cpp"
        "src/network/iocp_loop.cpp"
    )
endif()

# 应用源文件
file(GLOB APP_SOURCES
    "src/app/config.cpp"
)

# 创建库
add_library(tiny_vpn_lib STATIC
    ${COMMON_SOURCES}
    ${PLATFORM_SOURCES}
    ${APP_SOURCES}
)

target_link_libraries(tiny_vpn_lib
    ${SODIUM_LIBRARIES}
    pthread
)

# 客户端可执行文件
add_executable(tiny-vpn-client
    src/app/vpn_client.cpp
    src/app/vpn_client_main.cpp
)

target_link_libraries(tiny-vpn-client
    tiny_vpn_lib
)

# 服务器可执行文件
add_executable(tiny-vpn-server
    src/app/vpn_server.cpp
    src/app/vpn_server_main.cpp
)

target_link_libraries(tiny-vpn-server
    tiny_vpn_lib
)

# 密钥生成工具
add_executable(generate-keys
    examples/generate_keys.cpp
)

target_link_libraries(generate-keys
    tiny_vpn_lib
)

# Windows特定库
if(PLATFORM_WINDOWS)
    target_link_libraries(tiny_vpn_lib ws2_32 iphlpapi)
endif()

# 测试
enable_testing()
add_subdirectory(tests)

# 安装
install(TARGETS tiny-vpn-client tiny-vpn-server generate-keys
    RUNTIME DESTINATION bin
)

# 输出信息
message(STATUS "Tiny-VPN version: ${PROJECT_VERSION}")
message(STATUS "C++ compiler: ${CMAKE_CXX_COMPILER_ID} ${CMAKE_CXX_COMPILER_VERSION}")
message(STATUS "Build type: ${CMAKE_BUILD_TYPE}")

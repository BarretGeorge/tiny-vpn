#include "tiny_vpn/app/vpn_client.h"
#include "tiny_vpn/app/config.h"
#include "tiny_vpn/common/logger.h"
#include <iostream>
#include <csignal>
#include <atomic>

static tiny_vpn::app::VpnClient* g_client = nullptr;

void signalHandler(int signum) {
    LOG_INFO("Received signal %d, shutting down...", signum);
    if (g_client) {
        g_client->stop();
    }
}

int main(int argc, char* argv[]) {
    tiny_vpn::Logger::instance().setLevel(tiny_vpn::LogLevel::INFO);

    if (argc < 2) {
        std::cerr << "Usage: " << argv[0] << " <config_file>\n";
        return 1;
    }

    // 安装信号处理
    std::signal(SIGINT, signalHandler);
    std::signal(SIGTERM, signalHandler);

    LOG_INFO("Tiny-VPN Client starting...");
    LOG_INFO("Config file: %s", argv[1]);

    // 加载配置
    auto config_result = tiny_vpn::app::loadConfig(argv[1]);
    if (!config_result) {
        LOG_ERROR("Failed to load config: %s",
                  config_result.error().message().c_str());
        return 1;
    }

    // 创建并初始化客户端
    tiny_vpn::app::VpnClient client(*config_result);
    g_client = &client;

    auto init_result = client.initialize();
    if (!init_result) {
        LOG_ERROR("Failed to initialize client: %s",
                  init_result.error().message().c_str());
        return 1;
    }

    // 运行客户端
    auto run_result = client.run();
    if (!run_result) {
        LOG_ERROR("Client error: %s",
                  run_result.error().message().c_str());
        return 1;
    }

    g_client = nullptr;
    return 0;
}

#include "tiny_vpn/common/logger.h"
#include <iostream>

int main(int argc, char* argv[]) {
    tiny_vpn::Logger::instance().setLevel(tiny_vpn::LogLevel::INFO);
    LOG_INFO("Tiny-VPN Server starting...");

    if (argc < 2) {
        std::cerr << "Usage: " << argv[0] << " <config_file>\n";
        return 1;
    }

    LOG_INFO("Config file: {}", argv[1]);
    LOG_INFO("Server implementation coming soon!");

    return 0;
}

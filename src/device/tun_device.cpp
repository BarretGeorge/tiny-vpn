#include "tiny_vpn/device/tun_device.h"

#ifdef PLATFORM_LINUX
#include "tiny_vpn/device/linux_tun.h"
#endif

namespace tiny_vpn::device {

std::unique_ptr<TunDevice> TunDevice::create() {
#ifdef PLATFORM_LINUX
    return std::make_unique<LinuxTunDevice>();
#else
    #error "Unsupported platform for TUN device"
#endif
}

} // namespace tiny_vpn::device

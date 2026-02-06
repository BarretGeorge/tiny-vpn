# tiny-vpn

一个使用 C++20 实现的轻量级 VPN 程序，采用 WireGuard 风格的 Noise 协议。

## 特性

- **现代加密**: Noise_IKpsk2 握手协议，ChaCha20-Poly1305 AEAD 加密，Curve25519 密钥交换
- **高性能**: epoll 异步 I/O，零拷贝优化
- **安全**: 防重放攻击（滑动窗口 2048 位），时间戳验证，密钥定期轮换
- **轻量级**: 仅依赖 libsodium，纯 C++20 实现

## 架构

```
┌─────────────────────────────────────────────┐
│                  应用层 (app)                 │
│         VpnClient / VpnServer / Config       │
├─────────────────────────────────────────────┤
│                 会话层 (session)              │
│    SessionManager / Peer / DataPlane         │
├─────────────────────────────────────────────┤
│                 加密层 (crypto)               │
│  NoiseProtocol / CryptoOps / KeyManager      │
├─────────────────────────────────────────────┤
│                 协议层 (protocol)             │
│           Codec / MessageType                │
├──────────────────────┬──────────────────────┤
│    传输层 (network)   │    设备层 (device)    │
│  UdpSocket / Epoll   │  TunDevice / LinuxTun │
└──────────────────────┴──────────────────────┘
```

## 依赖

- CMake >= 3.20
- C++20 编译器 (GCC >= 11, Clang >= 14)
- libsodium >= 1.0.18
- nlohmann/json（已包含在 `third_party/`）

## 构建

```bash
# 安装依赖 (Ubuntu/Debian)
sudo apt-get update
sudo apt-get install build-essential cmake libsodium-dev

# 构建
mkdir -p build && cd build
cmake -DCMAKE_BUILD_TYPE=Release ..
make -j$(nproc)
```

构建产物：

| 文件 | 说明 |
|------|------|
| `build/tiny-vpn-server` | VPN 服务端 |
| `build/tiny-vpn-client` | VPN 客户端 |
| `build/generate-keys` | 密钥生成工具 |

## 快速开始

### 1. 生成密钥

```bash
# 在 examples/keys 目录生成服务端和客户端密钥对
mkdir -p examples/keys
./build/generate-keys examples/keys
```

输出：

```
Generated key pairs in: examples/keys

Server:
  Private key: examples/keys/server.key
  Public key:  examples/keys/server.pub

Client:
  Private key: examples/keys/client.key
  Public key:  examples/keys/client.pub
```

### 2. 配置

项目提供了示例配置文件，密钥路径已指向 `keys/` 子目录，可直接使用：

- `examples/server.json` — 服务端配置
- `examples/client.json` — 客户端配置

> 注意：配置文件中的密钥路径相对于运行程序时的工作目录。建议从 `examples/` 目录运行，或使用绝对路径。

### 3. 启动服务端

```bash
cd examples
sudo ../build/tiny-vpn-server server.json
```

### 4. 启动客户端（另一个终端）

```bash
cd examples
sudo ../build/tiny-vpn-client client.json
```

### 5. 测试连接

```bash
# 从客户端 ping 服务端
ping 10.0.0.1

# 从服务端 ping 客户端
ping 10.0.0.2
```

### 6. 停止

按 `Ctrl+C` 优雅退出。

## 配置参考

### 服务端配置 (`server.json`)

```json
{
    "interface": {
        "name": "tun0",
        "address": "10.0.0.1",
        "netmask": "255.255.255.0",
        "mtu": 1420
    },
    "local": {
        "private_key_file": "keys/server.key",
        "public_key_file": "keys/server.pub",
        "preshared_key_file": "",
        "listen_address": "0.0.0.0",
        "listen_port": 51820
    },
    "peers": [
        {
            "public_key_file": "keys/client.pub",
            "endpoint": "0.0.0.0:0",
            "allowed_ips": ["10.0.0.2/32"]
        }
    ]
}
```

### 客户端配置 (`client.json`)

```json
{
    "interface": {
        "name": "tun1",
        "address": "10.0.0.2",
        "netmask": "255.255.255.0",
        "mtu": 1420
    },
    "local": {
        "private_key_file": "keys/client.key",
        "public_key_file": "keys/client.pub",
        "preshared_key_file": "",
        "listen_address": "0.0.0.0",
        "listen_port": 51821
    },
    "peers": [
        {
            "public_key_file": "keys/server.pub",
            "endpoint": "127.0.0.1:51820",
            "allowed_ips": ["10.0.0.0/24"]
        }
    ]
}
```

### 配置字段说明

| 段 | 字段 | 类型 | 默认值 | 说明 |
|----|------|------|--------|------|
| `interface` | `name` | string | `"tun0"` | TUN 设备名称 |
| | `address` | string | - | TUN 接口 IP 地址 |
| | `netmask` | string | - | 子网掩码 |
| | `mtu` | int | `1420` | 最大传输单元 |
| `local` | `private_key_file` | string | - | 本地私钥文件路径 |
| | `public_key_file` | string | - | 本地公钥文件路径 |
| | `preshared_key_file` | string | `""` | 预共享密钥路径（可选） |
| | `listen_address` | string | `"0.0.0.0"` | UDP 监听地址 |
| | `listen_port` | int | `51820` | UDP 监听端口 |
| `peers[]` | `public_key_file` | string | - | 对端公钥文件路径 |
| | `endpoint` | string | - | 对端地址（`IP:Port`） |
| | `allowed_ips` | string[] | `[]` | 允许的 IP 范围（CIDR） |

## 协议说明

### 握手流程 (Noise_IKpsk2)

```
Client (Initiator)                    Server (Responder)
       |                                     |
       |  ── Handshake Initiation (148B) ──> |
       |     [ephemeral, encrypted_static,   |
       |      encrypted_timestamp, MACs]     |
       |                                     |
       |  <── Handshake Response (92B) ────  |
       |     [ephemeral, encrypted_nothing,  |
       |      MACs]                          |
       |                                     |
       |  ═══ Transport Data ═══════════════ |
       |     [receiver_index, counter,       |
       |      encrypted_payload]             |
```

### 加密算法

- **密钥交换**: Curve25519 (X25519)
- **对称加密**: ChaCha20-Poly1305 (AEAD)
- **哈希函数**: BLAKE2s
- **密钥派生**: HKDF-BLAKE2s

### 安全特性

- 前向安全（临时密钥每次握手更换）
- 防重放攻击（2048 位滑动窗口）
- 可选预共享密钥（抵御量子计算威胁）
- 密钥定期轮换（会话超时 2 分钟）

## 项目结构

```
tiny-vpn/
├── include/tiny_vpn/       # 头文件
│   ├── app/                # 应用层 (Config, VpnClient, VpnServer)
│   ├── common/             # 通用工具 (types, error, logger, ip_address)
│   ├── crypto/             # 加密层 (NoiseProtocol, CryptoOps, KeyManager)
│   ├── device/             # 设备层 (TunDevice, LinuxTun)
│   ├── network/            # 网络层 (UdpSocket, EventLoop, EpollLoop)
│   ├── protocol/           # 协议层 (Codec, MessageType)
│   └── session/            # 会话层 (Peer, SessionManager, DataPlane)
├── src/                    # 源文件（与 include 对应）
├── examples/               # 示例配置和工具
│   ├── server.json         # 服务端配置示例
│   ├── client.json         # 客户端配置示例
│   └── generate_keys.cpp   # 密钥生成工具源码
├── third_party/            # 第三方库 (nlohmann/json)
├── tests/                  # 测试
└── CMakeLists.txt          # 构建配置
```

## 开发进度

- [x] 阶段 1: 基础框架（类型系统、错误处理、日志）
- [x] 阶段 2: 加密和协议（Noise_IKpsk2、ChaCha20-Poly1305、Codec）
- [x] 阶段 3: 数据转发（TUN 设备、UDP Socket、事件循环）
- [x] 阶段 4: 应用集成（VpnClient、VpnServer、配置解析）
- [ ] 阶段 5: 测试和优化

## 许可证

MIT License

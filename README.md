# tiny-vpn

一个使用C++20实现的跨平台VPN程序，采用WireGuard风格的Noise协议。

## 特性

- 🔐 **现代加密**: 使用Noise_IKpsk2协议，ChaCha20-Poly1305加密
- 🚀 **高性能**: 异步I/O，零拷贝优化
- 🌍 **跨平台**: 支持Linux、macOS、Windows
- 🛡️ **安全**: 防重放攻击，时间戳验证，速率限制
- 📦 **轻量级**: 最小依赖，纯C++20实现

## 架构

```
应用层 → 会话层 → 加密层 → 协议层 → 传输层 → 设备层
```

## 依赖

- **必需**:
  - CMake >= 3.20
  - C++20编译器 (GCC >= 11, Clang >= 14)
  - libsodium >= 1.0.18

- **可选**:
  - nlohmann/json (已包含在third_party)

## 构建

```bash
# 安装依赖 (Ubuntu/Debian)
sudo apt-get update
sudo apt-get install build-essential cmake libsodium-dev

# 构建
mkdir build && cd build
cmake -DCMAKE_BUILD_TYPE=Release ..
make -j$(nproc)
```

## 使用

### 1. 生成密钥

```bash
./build/generate-keys
```

### 2. 配置

参考 `examples/client.json` 和 `examples/server.json`

### 3. 运行

```bash
# 启动服务器
sudo ./build/tiny-vpn-server examples/server.json

# 启动客户端
sudo ./build/tiny-vpn-client examples/client.json

# 测试连接
ping 10.0.0.1
```

## 开发进度

- [x] 阶段1: 基础框架（进行中）
- [ ] 阶段2: 加密和协议
- [ ] 阶段3: 数据转发
- [ ] 阶段4: 应用集成
- [ ] 阶段5: 测试和优化

## 文档

详细文档请参考 [docs/](docs/) 目录。

## 许可证

MIT License
# tsu-lab

[下一阶段开发计划](ROADMAP.md) · [隔离验证方法](TESTING.md)

独立 Rust 实验客户端。以 [Yamabiko 312.25-perf.3](https://github.com/cytusc/yamabiko/commit/7af65b621be2a6929be8b29e3c6fcbbc6eaa0320) 为 Git 历史基线，线协议参照 [Tsubasa 312.25-perf.3](https://github.com/cytusc/tsubasa/commit/09bcc544f0adc833abf85c6519a5a369aab88b06)。沿用 [LICENSE](LICENSE) 与 [NOTICE](NOTICE) 的非商业条款。第三方组件按各自许可证使用。

这是开发中的客户端，保留现有 Go 服务端。Rust 进程内直接运行协议适配器，无需启动 Go、Xray 或 sing-box 进程。四类订阅适配器来自 MIT 许可的 meow-config / meow-common 0.33.3，虚拟网卡接入使用 tun2proxy 0.8.10。依赖中包括 BoringSSL 等原生库。

| 出站 | 已实现的范围 |
| --- | --- |
| VMess | Base64 JSON，AEAD，WebSocket + TLS，Host、路径、SNI 和 ALPN |
| VLESS | gRPC gun + TLS，HTTP/2，serviceName、SNI、可选客户端指纹。接受 xudp 参数，当前只转发 TCP |
| Hysteria2 | QUIC，URI 认证、SNI，TCP 目标 |
| Shadowsocks | 显式百分号编码或 SIP002 用户信息，验证过 2022-blake3-aes-256-gcm |
| Tsubasa | Rust v2 UDP 基础流，Argon2id、X25519、HKDF、AES-GCM、路径反馈、流窗口、重传和接收端 FEC |

Tsubasa 每条 TCP 连接单独握手，使用一条路径，协商 CapStream。没有协商混合后量子握手、312 短头、多路径或 UDP 目标，也没有移植完整的性能调度器、发送端 FEC 和会话复用。接收端修复矩阵限制为 32 个未知符号。仅适用于允许基础 v2 流的服务端。请勿用于要求后量子协商的场景。

## 在 Windows 构建

已使用 Rust 1.100 MSVC、Visual Studio 2022 C++ Build Tools、Windows SDK、CMake、Ninja、NASM 和 libclang。打开 x64 Native Tools 命令提示符，确保 LIBCLANG_PATH 指向包含 libclang.dll 的目录。

```bat
set CMAKE_GENERATOR=Ninja
cargo build --locked
cargo test --locked
cargo fmt --check
copy example.toml yamabiko.toml
target\debug\tsu-lab.exe -config yamabiko.toml --check
target\debug\tsu-lab.exe -config yamabiko.toml
```

仅在首次使用时复制模板，随后替换演示节点。配置含凭据，限制为当前用户可读。支持逐行 URI、标准或 URL-safe Base64 订阅。环境变量 TSULAB_SUBSCRIPTION 优先于 [subscription] 表中的 url，订阅取代 nodes 数组。仅允许 HTTPS 或本机回环 HTTP，不跟随重定向。检查模式只解析并创建适配器，不证明节点可用。配置文件和真实订阅不要提交。

## 隔离使用

默认使用本机 19360 端口提供 SOCKS5 CONNECT 和 HTTP CONNECT，19361 端口用于控制。只接受回环地址。控制接口无本地用户认证，仅用于可信单用户机器。不要把端口转发到其他设备。

```bat
curl.exe --proxy socks5h://127.0.0.1:19360 https://example.org/
curl.exe --proxy http://127.0.0.1:19360 https://example.org/
tsubasa-tui.exe --control 127.0.0.1:19361 status
```

TSUI 托盘可用 YAMABIKO_CORE 和 YAMABIKO_CONFIG 指向实验程序及独立配置，控制地址须一致。先在隔离环境使用，避免与正式托盘或 TUN 同时接管网络。

- 支持 -config、/status、/connections、/config/fields、/nodes、/subscription、POST /switch?exit=、POST /quit。切换仅影响后续连接。订阅刷新和节点切换只在内存生效，重启从配置重新加载。
- /nodes 对 TCP 出站测试到服务器的 TCP 连接。Hysteria2 和 Tsubasa 尝试创建到 example.com:443 的流。此结果不等于目标 HTTPS 验证。
- /names 报告未启用，/logs 暂无历史。尚无完整配置写回、专用分流、应用规则、受管 DNS 和网关功能。请使用独立精简配置，不能沿用正式分流策略。
- mode = "adapter" 会通过 tun2proxy 设置系统路由和虚拟 DNS，需要管理员权限及 Windows 的 wintun.dll。当前仅接受 IP 字面量节点，用旁路路由防止递归。开启后禁止在线更新订阅。此模式未完成实机验证，默认使用 proxy。
- 当前实测平台为 Windows x64。其他系统构建与 TUN 路由恢复尚待验证。

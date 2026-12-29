# tsu-lab

[协议能力矩阵](protocol-capabilities.md) · [下一阶段开发计划](ROADMAP.md) · [隔离验证方法](TESTING.md)

独立 Rust 实验客户端。以 [Yamabiko 312.25-perf.3](https://github.com/cytusc/yamabiko/commit/7af65b621be2a6929be8b29e3c6fcbbc6eaa0320) 为 Git 历史基线，线协议参照 [Tsubasa 312.25-perf.3](https://github.com/cytusc/tsubasa/commit/09bcc544f0adc833abf85c6519a5a369aab88b06)。沿用 [LICENSE](LICENSE) 与 [NOTICE](NOTICE) 的非商业条款。第三方组件按各自许可证使用。

这是开发中的客户端，保留现有 Go 服务端。Rust 进程内直接运行协议适配器。七类订阅适配器来自 MIT 许可的 meow-config / meow-common 0.33.3，虚拟网卡接入使用 tun2proxy 0.8.10。依赖中包括 BoringSSL 等原生库。

| 出站 | 已实现的范围 |
| --- | --- |
| VMess | AEAD TCP 或 WS，支持 TLS 或非 TLS、Base64 JSON 链接和 Mihomo YAML |
| VLESS | 链接和 Mihomo YAML 支持 TCP、WS、gRPC gun，TLS 或 REALITY + Vision，支持 `allowInsecure` |
| Hysteria2 | QUIC、密码认证、SNI、端口跳跃、SHA-256 指纹、Salamander/Gecko 混淆；支持链接和 Mihomo YAML |
| Shadowsocks | 显式百分号编码或 SIP002 用户信息。Mihomo YAML 支持 AES-GCM 和 ChaCha20-Poly1305 |
| Trojan | TCP 或 WS + TLS 链接和 YAML，支持 `allowInsecure`。使用依赖默认 ALPN |
| AnyTLS | TLS 和密码认证，支持链接和 YAML，支持 `allowInsecure`，依赖管理会话池 |
| SOCKS5 | `socks://` 或 `socks5://` 链接（Base64 凭据）和 Mihomo YAML |
| Tsubasa | Rust v2 UDP 基础流，Argon2id、X25519、HKDF、AES-GCM、路径反馈、流窗口、重传和接收端 FEC |

Tsubasa 每条 TCP 连接单独握手，使用一条路径，协商 CapStream。仅适用于允许基础 v2 流的服务端。多路径、混合后量子握手、312 短头、UDP 目标、发送端 FEC 和会话复用列在路线图中。接收 FEC 每条带最多 256 个数据包，修复符号上限为 `2*k+8`。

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

仅在首次使用时复制模板，随后替换演示节点。配置含凭据，限制为当前用户可读。支持逐行 URI、标准或 URL-safe Base64，以及 Clash/Mihomo YAML 的顶层 `proxies` 列表。YAML 中的代理组、规则和外部 provider 不参与导入。订阅会跳过不支持的条目，但至少需要一个有效节点；重复且值相同的查询参数会合并，冲突参数仍会拒绝。环境变量 `TSULAB_SUBSCRIPTION` 优先于 `[subscription].url`，订阅取代 `nodes` 数组。订阅下载仅允许 HTTPS 或本机回环 HTTP，并禁止重定向。

出站默认校验证书。只有本地 TOML 显式设置 `[subscription].allow-insecure-node-tls = true` 时，订阅 URI 的 `allowInsecure`/`insecure` 或 YAML 节点的 `skip-cert-verify` 才生效；本地 `nodes` 中的 URI 按显式配置生效。订阅下载始终校验证书。所有出站当前只转发 TCP 目标。

`--help` 和 `--version` 无需配置文件。`--check` 在本地校验监听、模式和节点构造。配置订阅时仅检查本地配置和 URL，启动时才下载并校验订阅节点与 `active`。检查模式无需监听、DNS 或网络。配置文件缺失、TOML 格式或字段类型错误、节点无效和监听失败均返回非零退出码。
配置路径相对于启动进程的工作目录解析，也可传入绝对路径。

## 隔离使用

默认使用本机 19360 端口提供 SOCKS5 CONNECT 和 HTTP CONNECT，19361 端口用于控制。只接受回环地址。控制接口无本地用户认证，仅用于可信单用户机器。不要把端口转发到其他设备。

```bat
curl.exe --proxy socks5h://127.0.0.1:19360 https://example.org/
curl.exe --proxy http://127.0.0.1:19360 https://example.org/
curl.exe http://127.0.0.1:19361/status
curl.exe -X POST "http://127.0.0.1:19361/switch?exit=demo"
curl.exe http://127.0.0.1:19361/subscription
curl.exe -X POST http://127.0.0.1:19361/subscription
```

更换节点使用 `/status` 列出的名称，特殊字符需要按查询参数编码。切换只影响后续连接并保存在内存。每次启动使用 TOML 中的 `active`，省略时使用首节点。未知的 `active` 会使启动失败。

订阅 POST 的空正文刷新已配置 URL，也可提交新的 URL 作为纯文本正文。刷新仅在内存生效，失败时保留原节点集，并发刷新返回 `409`。刷新时优先保留同源名称、协议和端点匹配的节点，其次匹配新旧列表中唯一的同源名称，再回落到首节点。

`GET /subscription` 保留 `url`、`nodes`、`updated`，并提供 `configured`、`effective_nodes`、`refreshing`、`last_result`、`active_valid`。`updated` 是本进程最近一次成功 POST 刷新的 Unix 秒字符串，首次刷新成功前为空。`last_result` 为 `null`、`success` 或 `failed`。并发或 adapter 模式的 `409` 不覆盖上次结果。接口仅报告是否配置订阅。

- `/healthz` 报告控制服务存活。`/status` 提供版本、节点、流量及活动和累计连接数。`/connections` 包含仍在转发的连接，换节点前的连接可以继续结束。`/config/fields` 报告生效的运行模式和配置字段。
- `/nodes` 对 TCP 出站测试到服务器的 TCP 连接。Hysteria2 和 Tsubasa 尝试打开到 `example.com:443` 的流。此结果用于观察节点连接情况，完整目标接入需要独立互通验证。
- `/names` 报告未启用，`/logs` 暂无历史。配置写回、专用分流、应用规则、受管 DNS 和网关功能仍待实现。
- 使用 Ctrl+C 或 `curl.exe -X POST http://127.0.0.1:19361/quit` 退出。
- mode = "adapter" 会通过 tun2proxy 设置系统路由和虚拟 DNS，需要管理员权限及 Windows 的 wintun.dll。当前仅接受 IP 字面量节点，用旁路路由防止递归。开启后禁止在线更新订阅。此模式未完成实机验证，默认使用 proxy。
- Windows x64 MSVC 为本地验收平台。Linux AMD64、ARM64 及其他平台尚待构建和运行验证。

## Windows x64 独立包

在上述原生构建环境中构建 Release，然后从仓库根目录执行打包。打包脚本使用显式指定的当前 Release 产物，输出到新目录，并生成 ZIP 和 `SHA256SUMS`。包内包含回环代理模式需要的文件。Windows TUN 所需的 `wintun.dll` 由部署环境单独提供。

```powershell
cargo build --locked --release
powershell -NoProfile -File scripts/package-windows.ps1 -ReleaseBinary target/release/tsu-lab.exe -OutputDirectory dist
```

解压后在目录内运行 `.\tsu-lab.exe --help`，将 `example.toml` 复制为 `yamabiko.toml` 并配置独立节点。运行 `.\tsu-lab.exe --check` 后用 `.\tsu-lab.exe` 启动，也可以传入 `-config`。

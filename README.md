# tsu-lab

[协议能力矩阵](protocol-capabilities.md) · [下一阶段开发计划](ROADMAP.md) · [隔离验证方法](TESTING.md)

独立 Rust 实验客户端。以 [Yamabiko 312.25-perf.3](https://github.com/cytusc/yamabiko/commit/7af65b621be2a6929be8b29e3c6fcbbc6eaa0320) 为 Git 历史基线，线协议参照 [Tsubasa 312.25-perf.3](https://github.com/cytusc/tsubasa/commit/09bcc544f0adc833abf85c6519a5a369aab88b06)。沿用 [LICENSE](LICENSE) 与 [NOTICE](NOTICE) 的非商业条款。第三方组件按各自许可证使用。

这是开发中的客户端，保留现有 Go 服务端。Rust 进程内直接运行协议适配器。七类订阅适配器来自 MIT 许可的 meow-config、meow-common、meow-proxy 和 meow-transport 0.33.3，虚拟网卡接入使用 tun2proxy 0.8.10。[本地固定的 meow-proxy](vendor/README.md) 包含 Hysteria2 域名回包修复。依赖中包括 BoringSSL 等原生库。

| 出站 | 已实现的范围 |
| --- | --- |
| VMess | AEAD TCP 或 WS，支持 TLS 或非 TLS、Base64 JSON 链接和 Mihomo YAML |
| VLESS | 链接和 Mihomo YAML 支持 TCP、WS、gRPC gun，TLS 或 REALITY + Vision，支持 `allowInsecure` |
| Hysteria2 | QUIC、密码认证、SNI、端口跳跃、SHA-256 指纹、Salamander/Gecko 混淆；支持链接和 Mihomo YAML |
| Shadowsocks | 显式百分号编码或 SIP002 用户信息。Mihomo YAML 支持 AES-GCM 和 ChaCha20-Poly1305 |
| Trojan | TCP、WS、gRPC Gun，支持 TLS、SNI、客户端指纹与显式 ALPN。WS 使用 `http/1.1`，gRPC 使用 `h2`，TCP 可指定协议列表 |
| AnyTLS | TLS 和密码认证，支持链接和 YAML，支持 `allowInsecure`，依赖管理会话池 |
| SOCKS5 | `socks://` 或 `socks5://` 链接（无认证、用户名密码或 Base64 凭据）和 Mihomo YAML |
| Tsubasa | Rust v2 UDP 基础流，Argon2id、X25519、HKDF、AES-GCM、路径反馈、流窗口、重传和接收端 FEC |

Trojan 的 URI 可使用 `fp`、`alpn`，gRPC 还支持 `serviceName`、`authority` 和 `mode=gun`。YAML 对应 `client-fingerprint`、`alpn` 列表和 `grpc-opts` 下的 `grpc-service-name`、`grpc-authority`。不支持 Multi 模式或与传输冲突的 ALPN。扩展路径拒绝未接入的 ECH、证书固定、其他拨号器和网卡选项，避免静默忽略限制。

Tsubasa TCP 的发送节奏、拥塞窗口和接收反馈按官方 `314.67` 更新，参见 [TSU 单路径流传输调优](docs/tsu-transport-tuning.md)。按节点复用单路径会话，每个会话最多承载 32 条并发流，满载时再建立会话。待确认帧清空且没有活动流时，空闲约 20 秒回收会话。服务端需要支持 v2 和 CapStream。UDP 目标仍使用独立会话并要求 CapDatagram。多路径、混合后量子握手、312 短头和发送端 FEC 见路线图。接收 FEC 每条带最多 256 个数据包，修复符号上限为 `2*k+8`。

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

出站默认校验证书。只有本地 TOML 显式设置 `[subscription].allow-insecure-node-tls = true` 时，订阅 URI 的 `allowInsecure`/`insecure` 或 YAML 节点的 `skip-cert-verify` 才生效；本地 `nodes` 中的 URI 按显式配置生效。订阅下载始终校验证书。原生出站能否转发 UDP 取决于适配器与节点配置。`/status` 的 `udp_targets` 表示客户端支持，`udp_negotiated` 表示 Tsubasa 最近一次成功握手的服务端协商结果，尚未握手或其他协议返回 `null`。

`--help` 和 `--version` 无需配置文件。`--check` 在本地校验监听、模式和节点构造。配置订阅时仅检查本地配置和 URL，启动时才下载并校验订阅节点与 `active`。检查模式无需监听、DNS 或网络。配置文件缺失、TOML 格式或字段类型错误、节点无效和监听失败均返回非零退出码。
配置路径相对于启动进程的工作目录解析，也可传入绝对路径。

## 隔离使用

默认使用本机 19360 端口提供 SOCKS5 CONNECT、UDP ASSOCIATE 和 HTTP CONNECT，19361 端口用于控制。只接受回环地址。控制接口无本地用户认证，仅用于可信单用户机器。不要把端口转发到其他设备。

```bat
curl.exe --proxy socks5h://127.0.0.1:19360 https://example.org/
curl.exe --proxy http://127.0.0.1:19360 https://example.org/
curl.exe http://127.0.0.1:19361/status
curl.exe -X POST "http://127.0.0.1:19361/switch?exit=demo"
curl.exe http://127.0.0.1:19361/subscription
curl.exe -X POST http://127.0.0.1:19361/subscription
```

更换节点使用 `/status` 列出的名称，特殊字符需要按查询参数编码。保留出口名 `direct` 表示直连，可在 TOML 中设置 `active = "direct"`，也可使用 `POST /switch?exit=direct` 切换。它不占用节点列表位置，默认出口直接连接目标，显式阻断和分流组规则仍然生效。切换只影响后续连接并保存在内存。每次启动使用 TOML 中的 `active`，省略时使用首节点。其他未知的 `active` 会使启动失败。

订阅 POST 的空正文刷新已配置 URL，也可提交新的 URL 作为纯文本正文。刷新仅在内存生效，失败时保留原节点集和出口，并发刷新返回 `409`。刷新成功时仅保留连接身份唯一匹配的节点；身份包含协议、地址、凭据与传输参数，不包含显示名称。旧身份消失或出现多个匹配时回退 `direct`，同名换地址或凭据也回退直连，不自动选择其他代理。已经选择 `direct` 时后续刷新继续直连。

`GET /subscription` 保留 `url`、`nodes`、`updated`，并提供 `configured`、`effective_nodes`、`refreshing`、`last_result`、`active_valid`。`updated` 是本进程最近一次成功 POST 刷新的 Unix 秒字符串，首次刷新成功前为空。`last_result` 为 `null`、`success` 或 `failed`。并发或 adapter 模式的 `409` 不覆盖上次结果。接口仅报告是否配置订阅。

- `/healthz` 报告控制服务存活。`/status` 提供版本、节点、流量及活动和累计连接数，并通过 `active_valid` 报告默认出口是否有效。直连时 `active` 和 `protocol` 为 `direct`、`active_valid` 和 `udp_targets` 为 `true`、`udp_negotiated` 为 `null`。`/connections` 包含仍在转发的连接，换节点前的连接可以继续结束。`/config/fields` 报告生效的运行模式和配置字段。
- `GET /probe?index=0` 和 `/nodes` 默认使用 URLTest。通过被测节点请求 `https://www.gstatic.com/generate_204`，验证 TLS 证书并读到完整的 HTTP 204 响应头才算成功，不跟随重定向。总超时为 3 秒。`/probe` 返回小数毫秒 `rtt_ms` 和微秒 `rtt_us`。测试目标不可达时，该结果不能代表所有网站的可用性。
- `GET /probe?index=0&payload=tcp` 只测 TCP 建连，受管 TUN 下绑定物理出口；`&payload=icmp` 发送 ICMP Echo 测真实往返延迟，不经过 TCP 代理终止。`&protocol=true` 单独测试到 `example.com:443` 的协议拨号。显式 `payload` 优先。
- `GET /probe?index=0&payload=dns` 通过该节点向 `8.8.8.8:53` 发送一次 TCP DNS 查询，要求收到与 `example.com` 匹配的 A 记录。该模式优先于 `protocol=true`，不读取 DNS 缓存。出口限制 TCP 53 时也会失败。
- `[names]` 的 `enabled = false` 会关闭自动国内域名判断和代理出口的预解析，域名传给出站处理。显式直连仍需解析。开启时，同一出口的同名并发查询共享结果，切换到不同出口后独立解析。
- `/nodes` 对 TCP 出站测试到服务器的 TCP 连接。Hysteria2 和 Tsubasa 尝试打开到 `example.com:443` 的流。此结果用于观察节点连接情况，完整目标接入需要独立互通验证。
- `/names` 报告未启用，`/logs` 暂无历史。配置写回、专用分流、应用规则、受管 DNS 和网关功能仍待实现。
- 使用 Ctrl+C 或 `curl.exe -X POST http://127.0.0.1:19361/quit` 退出。
- mode = "adapter" 会通过 tun2proxy 设置系统路由和虚拟 DNS，需要管理员权限及 Windows 的 wintun.dll。域名节点在启动前固定到 IPv4，再配置旁路路由。开启后禁止在线更新订阅。此模式未完成实机验证，默认使用 proxy。
- 普通代理使用系统路由直连。Windows TUN 的 IPv4 直连绑定启动前的出口网卡，无法确定出口时拒绝直连。非 Windows TUN 尚不支持绑定直连。
- `[route]` 的 `ipv6` 可选 `"direct"`、`"proxy"`、`"block"`。后两项要求 TUN 接管 IPv6。未指定时沿用系统 IPv6 路由，本地代理收到的 IPv6 目标默认走代理。域名预解析优先查询 A。收到有效空结果后，仅在当前出口允许 IPv6 时向同一解析器查询 AAAA。普通代理的 TCP 域名直连在 IPv4 连接失败或 250 ms 后仍未成功时，也会尝试允许的 IPv6 直连，优先使用先成功的连接。该竞速不用于 TUN、UDP 或代理节点。国内 IP 判定沿用 IPv4 表。
- Hysteria2 在关闭预解析时可由服务端解析 UDP 域名目标。若回包来源与本次关联的域名和端口完全一致，客户端沿用原 SOCKS5 地址头。
- Windows x64 MSVC 为本地验收平台。CI 已配置 Linux x64 和 ARM64 原生构建、测试及离线检查；平台可用性以对应提交的 CI 结果为准，TUN 的实机网络验证单独进行。

## Linux 构建与 CI 产物

推送 `dev` 或手动触发 GitHub Actions 的 `Candidate checks` 工作流，会分别在 Ubuntu 24.04 的 x64 和 ARM64 原生运行器上执行格式检查、`cargo test --locked`、Release 构建和解包后的离线检查。Artifacts 名称为 `tsu-lab-linux-x64` 和 `tsu-lab-linux-arm64`，各含 `.tar.gz` 和对应 SHA-256 文件；包内包含程序、示例配置、README、LICENSE、NOTICE 和文件校验清单。

Linux 使用 GNU/glibc 目标（`x86_64-unknown-linux-gnu` / `aarch64-unknown-linux-gnu`），基于 Ubuntu 24.04 构建，不作为 musl 静态包或旧版 glibc 兼容包。可在同架构 Ubuntu 24.04 环境执行：

```sh
sudo apt-get update
sudo apt-get install -y build-essential cmake ninja-build nasm clang libclang-dev pkg-config libssl-dev perl
export CMAKE_GENERATOR=Ninja
cargo fmt --check
cargo test --locked
cargo build --release --locked
./target/release/tsu-lab --config example.toml --check
```

从 Actions 下载对应架构的产物，先用 `sha256sum -c tsu-lab-linux-<架构>.tar.gz.sha256` 校验压缩包；解压进入包目录后执行 `sha256sum -c SHA256SUMS` 和 `./tsu-lab --config example.toml --check`。检查命令使用合成配置，不启动代理或接管路由。

ARM64 小主机的线程数、glibc arena 参数及隔离回环数据见 [Linux 运行参数实测](docs/linux-runtime-tuning.md)，真实 VLESS/VMess 节点的限速对照见 [真实订阅负载验证](docs/linux-real-subscription.md)。当前保留默认线程数；可选分配器参数主要减少虚拟地址空间，尚未证实速度提升。后续代码改动及覆盖范围见 [转发性能候选](docs/performance-candidate.md)，其收益需用候选构建单独验证。

## Windows x64 独立包

在上述原生构建环境中构建 Release，然后从仓库根目录执行打包。打包脚本使用显式指定的当前 Release 产物，输出到新目录，并生成 ZIP 和 `SHA256SUMS`。包内包含回环代理模式需要的文件。Windows TUN 所需的 `wintun.dll` 由部署环境单独提供。

```powershell
cargo build --locked --release
powershell -NoProfile -File scripts/package-windows.ps1 -ReleaseBinary target/release/tsu-lab.exe -OutputDirectory dist
```

解压后在目录内运行 `.\tsu-lab.exe --help`，将 `example.toml` 复制为 `yamabiko.toml` 并配置独立节点。运行 `.\tsu-lab.exe --check` 后用 `.\tsu-lab.exe` 启动，也可以传入 `-config`。

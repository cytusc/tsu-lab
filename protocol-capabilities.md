# 协议能力矩阵

| 能力 | VLESS | VMess | Trojan | AnyTLS | Tsubasa |
| --- | --- | --- | --- | --- | --- |
| TCP 目标 | 已构造，TLS 互通受阻 | 同左 | 同左 | 同左 | 最终 Release 回环通过 |
| UDP 目标 | 路线图暂缓 | 路线图暂缓 | 路线图暂缓 | 路线图暂缓 | 路线图暂缓 |
| IPv4、IPv6、域名目标 | 未完成实际载荷验证 | 同左 | 同左 | 同左 | IPv4 和 IPv6 双入口通过，SOCKS5 域名通过 |
| DNS | 本地解析节点，出站传递目标名称 | 同左 | 同左 | 同左 | 本地解析 UDP 节点，流打开帧传递目标名称 |
| 本地入口 | SOCKS5 CONNECT、HTTP CONNECT | 同左 | 同左 | 同左 | 同左 |
| 传输 | YAML WS/gRPC/TCP 等，链接 gRPC/WS | YAML TCP/WS 等，链接 TCP/WS | YAML TCP/WS，链接 TCP | TLS 上的 TCP | UDP 上的可靠单流 |
| TLS、SNI、ALPN | YAML `tls`、`servername`、`alpn`，链接 TLS/SNI/ALPN | 同左 | 隐式 TLS、`sni`，显式 ALPN 受依赖限制 | 隐式 TLS、`sni`、`alpn` | 不适用 |
| WebSocket 路径、请求头 | YAML `ws-opts`，链接 `path`/`host` | 同左 | YAML `ws-opts` | 不适用 | 不适用 |
| 连接复用 | 当前项目未接入 | 当前项目未接入 | 当前项目未接入 | 依赖管理会话池，已实现但未验证 | 每连接一个会话 |
| 初始化、超时 | 依赖 `dial_tcp`，项目 18 秒上限 | 同左 | 同左 | 同左 | UDP 会话握手、发送可靠流打开帧，外层同为 18 秒 |
| 取消、异常断开、回收 | 公共泵和 RAII，部分实现 | 同左 | 同左 | 同左 | 提前丢弃取消会话，正常关闭仍保留 FIN 确认，部分实现 |
| 半关闭 | 公共泵支持，依赖端到端尚未验证 | 同左 | 同左 | 同左 | 最终 Release 双入口上传 FIN 后收到完整响应 |
| 节点配置与订阅 | TOML 链接，订阅文本/Base64/YAML | 同左 | 同左 | 同左 | TOML 链接，订阅文本/Base64 |
| 错误提示 | 脱敏构造/建连错误与入口失败状态，部分实现 | 同左 | 同左 | 同左 | 同左，另区分会话握手与打开帧发送 |
| 自动化测试 | 适配器构造 | 适配器构造 | 链接与 YAML 构造 | 链接与 YAML 构造 | 构造、帧边界、认证失败、半关闭、提前取消、FEC |

源码追溯优先看 `src/nodes.rs` 的 `spec`、`parse_subscription`、`parse_specs`、`Node::dial`，出站依赖 `meow-config` 与 `meow-common` 0.33.3。公共入口与资源管理见 `src/inbound.rs` 的 `request`、`serve`、`run`。Tsubasa 见 `src/tsu.rs` 的 `Client::dial`、`Session::connect`、`Session::relay`，纠错见 `src/fec.rs`。测试见 `src/tests.rs`、入口及协议模块内测试、`tests/cli.rs`。构造测试仅覆盖配置到适配器，互通需要实际对端。

## 0.1.0 回环互通证据（第十一阶段）

| 协议 | 配置构造 | 入口 | 出站及端到端 | 半关闭 | IPv6 / 域名 |
| --- | --- | --- | --- | --- | --- |
| VLESS WS + TLS | 通过 | CONNECT 502，SOCKS5 选出无认证后连接失败 | Xray v26.12.22 收到 TLS 连接，客户端拒绝测试 CA，载荷未发出 | 未执行 | 未执行 |
| VMess TCP + TLS | 通过 | 同上 | 同一 Xray 对端与测试 CA 拒绝，载荷未发出 | 未执行 | 未执行 |
| Trojan TCP + TLS | 通过 | 同上 | 同一 Xray 对端与测试 CA 拒绝，载荷未发出 | 未执行 | 未执行 |
| AnyTLS | 通过 | 同上 | sing-box v1.14.11 收到 TLS 连接，客户端拒绝测试 CA，载荷未发出 | 未执行 | 未执行 |
| Tsubasa | 通过 | 最终 EXE 两入口均通过 | Go 回环参考端 `09bcc544`，五条连接目标与响应均通过逐字节检查 | 最终 EXE 五条场景均通过 | IPv6 双入口，SOCKS5 域名映射回环 |

四个 TLS 出站在第十阶段候选 EXE 上执行。内置根证书的验证路径拒绝了本地参考端证书，最终 EXE 的出站代码与锁定依赖没有变化，TLS 场景未复测。此前的构造和性能结果另行归档。AnyTLS 会话池行为未验证。

## 0.1.0 集成准备验收（第十四至十七阶段）

| 协议 | 参考端 | HTTP CONNECT | SOCKS5 | 严格 TLS | IPv4 载荷 | IPv6 | 域名 | 半关闭 |
| --- | --- | --- | --- | --- | --- | --- | --- | --- |
| VLESS WS + TLS | Xray v26.12.22 | 上轮 502 | 上轮连接失败 | 测试 CA 不受信，本轮阻塞 | 未传输 | 未执行 | 未执行 | 未执行 |
| VMess TCP + TLS | Xray v26.12.22 | 上轮 502 | 上轮连接失败 | 测试 CA 不受信，本轮阻塞 | 未传输 | 未执行 | 未执行 | 未执行 |
| Trojan TCP + TLS | Xray v26.12.22 | 上轮 502 | 上轮连接失败 | 测试 CA 不受信，本轮阻塞 | 未传输 | 未执行 | 未执行 | 未执行 |
| AnyTLS | sing-box v1.14.11 | 上轮 502 | 上轮连接失败 | 测试 CA 不受信，本轮阻塞 | 未传输 | 未执行 | 未执行 | 未执行 |
| Tsubasa 基础流 | Go `09bcc544` | IPv4、IPv6 通过 | IPv4、IPv6、域名通过 | 不适用 | 两入口均逐字节通过 | 两入口均逐字节通过 | SOCKS5 到 `echo.test` 通过 | 五条均在上传 FIN 后收到完整响应 |

四条 TLS 出站均用 BoringSSL 和编译时嵌入的 Mozilla 根。meow-transport 0.33.3 支持配置级追加根，meow-config 0.33.3 的四个出站入口未把自定义 CA 传入。历史正向夹具显式跳过证书校验，本轮没有重复执行缺少信任锚的八个用例。Tsubasa 沿用同一 Release 候选的五条验收记录，每条上传 64 字节、响应 69 字节，最终活动连接归零。Windows TCP 试点当前仅纳入 Tsubasa 基础流。

## 缺口分类

- A 类映射已补齐 VLESS TCP/WS/gRPC（TLS、REALITY、Vision、`allowInsecure`）、VMess TCP/WS（TLS 或非 TLS）、Trojan TCP/WS、AnyTLS、Hysteria2 混淆/端口跳跃/指纹、SOCKS5 链接，以及 YAML 带方括号 IPv6 和十进制字符串端口。Trojan 的 TLS 构造器只使用传输默认 ALPN，显式 ALPN 返回配置错误。
- B 类修复包括非法地址状态、已写字节计数、提前取消、并发刷新、同名选择和离线检查。订阅导入跳过不支持的条目并原子替换，至少保留一个有效节点；部分无效时保留现有状态。
- C 类包括将依赖的 UDP 接口接入本地入口、数据报转发和节点选择。依赖的 `dial_udp` 与 `ProxyPacketConn` 属于数据报 API，现有 `Pipe`/双向泵只承载字节流。需要独立设计及授权。
- D 类包括 Tsubasa 会话复用、发送端 FEC、多路径、短头、混合后量子协商及完整 TUN/TSUI 验收，见路线图。

Tsubasa 流初始化遵循 Go 基础流的异步语义。发出打开帧后即可返回，目标端失败可能随后以流关闭呈现。与本地缓存的 Go `v1.310.30` `relay.Client.OpenStream`、`internal/stream.Conn.Open` 交叉核对了这一行为。精确历史参考 `09bcc544` 的当前约束由既有测试与归档追溯。

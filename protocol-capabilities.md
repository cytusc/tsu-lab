# 协议能力矩阵

| 协议 | URI | Mihomo YAML | TCP | UDP 出口 |
| --- | --- | --- | --- | --- |
| Shadowsocks | SIP002 | 支持 | 已接入 | 依赖节点能力 |
| VLESS | TCP、WS、gRPC | 支持 | 已接入 | 依赖节点能力 |
| VMess | Base64 JSON | 支持 | 已接入 | 依赖节点能力 |
| Trojan | TCP、WS、gRPC Gun | 支持 | 三类传输回环通过 | TCP、gRPC 传输上 IPv4、IPv6 回环通过，TCP 传输上域名回环通过 |
| AnyTLS | 支持 | 支持 | 回环通过 | IPv4、IPv6 和域名回环通过 |
| Hysteria2 | hy2、hysteria2 | 支持 | 回环通过 | IPv4、IPv6 和域名回环通过 |
| SOCKS5 | 无认证或带凭据 | 支持 | 已接入 | 依赖节点能力 |
| Tsubasa | 支持 | 未接入 | 多流复用 | 独立会话，需要服务端 CapDatagram |

以上列出代码接入范围。SOCKS5 UDP ASSOCIATE 使用独立数据报转发，实际端到端互通需逐协议验收。

## Windows x64 Release 回环基线

本次测试使用 0.1.4 工作区 Release 构建，方法见 [隔离验证](TESTING.md)。服务端为 sing-box 1.14.11。Rust 默认拒绝临时自签证书，表中载荷结果来自仅限回环的显式跳过校验配置。每组 10 条连接均通过双向字节校验。

| 出站 | 首次回应中位数 | 吞吐中位数 | 客户端 CPU（单核） | 峰值工作集 |
| --- | ---: | ---: | ---: | ---: |
| Trojan TCP | 5.73 ms | 135.41 MiB/s | 21.6% | 11.3 MiB |
| Trojan WS | 5.55 ms | 150.26 MiB/s | 27.8% | 12.2 MiB |
| AnyTLS | 2.77 ms | 141.56 MiB/s | 38.4% | 14.0 MiB |
| Hysteria2 | 2.33 ms | 38.30 MiB/s | 53.7% | 13.1 MiB |

本组只覆盖 TCP 目标。Hysteria2 的不受信证书场景只返回会话关闭，不能仅凭此错误判定证书问题。Xray 26.12.22 作为 Trojan 服务端时，Rust 和 sing-box 客户端都完成了本地 SOCKS 应答，但目标未收到连接，服务端日志含阻断记录。该组未通过，不计入基线。

## UDP 目标与 Tsubasa 回归

Windows x64 Release 对接 sing-box 1.14.11。在同一 SOCKS5 UDP 关联内先访问 IPv4 再访问 IPv6，逐包检查返回地址和反序载荷。下表为一次回环测量，时延是各地址族排除首包后的往返中位数，包含测试进程调度时间。

| 协议 | IPv4 成功数 | IPv6 成功数 | IPv4 / IPv6 时延 |
| --- | ---: | ---: | ---: |
| Trojan TCP | 400/400 | 400/400 | 0.212 / 0.211 ms |
| AnyTLS | 400/400 | 400/400 | 0.225 / 0.240 ms |
| Hysteria2 | 400/400 | 400/400 | 0.296 / 0.303 ms |

sing-box 客户端对照中，IPv4 后切换 IPv6 的首包在三组中均超时。独立 IPv6 关联以及先 IPv6 后 IPv4 的顺序均通过。

域名使用服务端静态映射的 `udp.test`。关闭预解析时，Trojan 和 AnyTLS 分别通过 12/12 次。Hysteria2 原版适配器在服务端返回域名时丢弃回包，开启隧道预解析后通过 12/12 次。使用[固定源码补丁](vendor/README.md)后，关闭预解析的同目标测试通过 100/100 次，未启用系统 DNS 回退。

Trojan 的 TCP 自定义 ALPN、WS 和 gRPC Gun 均以 `fp=chrome` 对接 sing-box 进行过 TCP 目标双向载荷校验，默认配置拒绝自签证书。gRPC Gun 承载 UDP 目标时，IPv4 与 IPv6 分别通过 400/400 次。测试没有验证所有指纹与服务端组合。

Tsubasa 使用本机 Go 回环夹具。正常与模拟丢包两组均通过双向各 9 MiB 逐字节校验，再在同一连接上完成 32 轮各 64 KiB 回显，持续约 16 秒。模拟组记录到 40 次主动丢包。另一连接中途取消后，原连接和新连接均完成收发，控制接口活动连接数归零。该结果不证明多流会话复用、长期稳定性或特定 FEC 恢复比例。

## Tsubasa 多流复用验收

多流夹具使用 Go 参考源码 `8290540`，只允许连接指定回环回显端。每次运行重新生成测试口令。在服务端统计不同的 UDP 来源端口，连接内用不同随机载荷检查跨流隔离。32、33 和 65 条并发连接分别观测到 1、2 和 3 个会话。慢读流暂停时，其他流仍能收发。空闲 22 秒后再次拨号创建新会话。

早期版本曾在模拟丢包测试约 17 分钟后断流，加速测试也出现过读取超时。确定性回归用例复现了重叠重传分片丢失后半段的问题。修复后 10 组加速回放各完成 4,500 轮四流并发收发、150 次新建短连接与 1,012 次模拟丢包。未确认早期断流的唯一原因。

## 早期五类出站验收记录（历史快照）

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

- A 类映射已补齐 VLESS TCP/WS/gRPC（TLS、REALITY、Vision、`allowInsecure`）、VMess TCP/WS（TLS 或非 TLS）、Trojan TCP/WS/gRPC Gun、AnyTLS、Hysteria2 混淆/端口跳跃/指纹、SOCKS5 链接，以及 YAML 带方括号 IPv6 和十进制字符串端口。Trojan TCP 可指定 ALPN 列表，WS 和 gRPC 只接受与各自传输一致的单项。
- B 类修复包括非法地址状态、已写字节计数、提前取消、并发刷新、同名选择和离线检查。订阅导入跳过不支持的条目并原子替换，至少保留一个有效节点；全部无效时保留现有状态。
- C 类待验证各协议的 UDP 双向载荷、域名目标及服务端能力协商。
- D 类包括 Tsubasa UDP 会话复用、发送端 FEC、多路径、短头、混合后量子协商及完整 TUN/TSUI 验收，见路线图。

Tsubasa 流初始化遵循 Go 基础流的异步语义。发出打开帧后即可返回，目标端失败可能随后以流关闭呈现。与本地缓存的 Go `v1.310.30` `relay.Client.OpenStream`、`internal/stream.Conn.Open` 交叉核对了这一行为。精确历史参考 `09bcc544` 的当前约束由既有测试与归档追溯。

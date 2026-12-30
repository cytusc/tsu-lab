# 隔离验证

## 基础检查

在项目根目录执行 `cargo test --locked` 和 `cargo fmt --check`。单元测试覆盖八类节点的创建、编码和 URI 错误、重放窗口、路径反馈、整数边界、FEC 恢复和畸形数据。FEC 测试向量来自 Tsubasa 09bcc544 的 Go 函数 fec.NewBlock，原始字节为 abc、defghi、jk。整包和分半两种形式都丢弃后两个源包。CLI 测试检查示例配置以及拒绝非回环 HTTP 订阅时的错误脱敏。

交付快速验证可执行 `cargo test --locked --bin tsu-lab --test cli`。使用独立临时目录检查 Release 包内的 `--help`、`--version`、`--config example.toml --check`、ZIP 文件清单、许可证和校验清单。控制与订阅使用回环端口和合成内容，记录源码测试、实际打包及平台运行各自的结果。

## Windows 受管网络

在仓库根目录执行 `powershell.exe -NoProfile -File tests/managed-network.ps1`。脚本将网络命令和 route.exe 替换为内存模拟，检查瞬态路由的目标、掩码、网卡和 DNS 恢复。覆盖正常退出、IPv6 代理与阻断、同名冲突、缺失路由、出口回环、虚拟 DNS 异常、宿主退出和适配器释放状态。脚本无法验证真实 Wintun 关闭后的路由回收。

使用附带 wintun.dll 的 Release 包和临时受管配置执行 `tsu-lab.exe --config <临时配置> --managed-preflight`。预检只查看运行条件。实际接管、宿主异常退出和路由恢复应在隔离 Windows 环境内比较前后网卡、路由及 DNS 快照。

## 协议回环与性能基线

使用仅监听回环的 sing-box 1.14.11 服务端、一次性凭据及带 localhost SAN 的临时自签证书。依次测试 Trojan TCP、Trojan WS（路径 /ws，ALPN 为 http/1.1）、AnyTLS 和 Hysteria2。先用信任该证书的 sing-box 客户端核对回环目标。Rust 使用独立 proxy 配置，关闭国内直连和域名预解析。先确认默认校验拒绝证书，再仅在隔离夹具中显式允许该自签节点进行载荷测试。不得沿用该设置验证公网节点。

每组预热一次，再连续建立 10 条 SOCKS5 连接。计时从 CONNECT 请求开始，到收到目标的 4 字节回应为止。随后每条连接先上传再下载各 4 MiB 加 1 字节方向标记，双向逐字节校验。吞吐取每条连接 8 MiB 除以传输与校验用时的中位数。CPU 统计客户端进程的用户与内核时间总和除以批次墙钟时间，100% 对应一个逻辑核心。工作集使用进程峰值。

## UDP 目标回环

Trojan 扩展用例包含 TCP 的 `alpn=h2,http/1.1`、WS 的 `alpn=http/1.1` 和 gRPC Gun 的 `alpn=h2&serviceName=test&authority=localhost`。三组均设置 `fp=chrome`，服务端的 WS 路径与 gRPC 服务名应分别匹配。额外以 gRPC 承载 UDP，再次核对 IPv4、IPv6 目标。Hysteria2 关闭预解析时使用 100 次域名回显，确认回复不能带入其他域名或端口。

沿用上方临时服务端，分别为 Trojan TCP、AnyTLS 和 Hysteria2 建立 SOCKS5 UDP ASSOCIATE。保持控制连接，在同一关联内先访问 127.0.0.1 再访问 ::1 上的回显端。每种地址轮换发送 1、64、512、1200 字节随机内容，共 400 包。逐包校验上行字节、下行反序字节和来源端口。分开记录首包和后续往返时间。对照时另测独立 IPv6 关联及反向切换顺序。

域名用例在 sing-box 服务端配置 hosts 解析器，把 `udp.test` 映射到 IPv4 回环。先关闭客户端预解析，观察请求是否到达回显端及回包是否到达客户端。再把夹具内的 TCP DNS 请求交给该解析器，开启隧道预解析，重复 12 次。分开报告未解析、请求未到达和回包超时。

## 独立控制服务

使用独立配置和空闲的回环端口。以下命令读取运行状态、切换演示节点并退出。

```bat
curl.exe -fsS http://127.0.0.1:19361/status
curl.exe -fsS -X POST "http://127.0.0.1:19361/switch?exit=demo"
curl.exe -fsS -X POST http://127.0.0.1:19361/quit
```

测试订阅刷新时，以纯文本 POST 订阅地址到 `/subscription`。成功后检查 `updated` 和 `last_result = success`。返回非法内容应得到 HTTP 502，`last_result` 变为 `failed`，`updated` 和 `/status` 的 `active` 保持上次成功的值。用受控回环响应观察 `refreshing`，第二个刷新应返回 HTTP 409。请求使用其他 Host 或携带跨站 Origin 应返回 HTTP 403。不要将生产订阅写入命令行、测试用例或日志。

## Tsubasa 互通条件

使用上文对应版本的 relay.NewServer，启用 Streams，MaxWire 1452，sizing.Auto，窗口范围 312 至 532，UDP 仅监听回环。使用一次性测试口令。服务端默认拒绝连接回环目标，在隔离测试进程中将 Config.Dial 限定为唯一的本机 HTTP 测试监听地址。正式服务端保持原配置。

1. HTTP 测试服务读取 POST 正文，逐字节核对 0 到 255 循环组成的载荷，校验成功后返回相同载荷并设置 Content-Length。
2. 分别走 SOCKS5 远端域名解析模式和 HTTP CONNECT，各上传和下载 256 KiB，再测 9 MiB。检查客户端退出码、响应长度、所有字节。此测试只度量正确性。
3. 丢包测试在隔离服务端的 WriteToUDP 包装器中只统计长度超过 850 字节的下行数据报，序号从 1 开始，序号除以 211 余 73 时丢弃并向调用方报告写入成功。每轮重启测试服务，记录丢弃总数。
4. 不能从该测试推断公网丢包分布、吞吐、连续运行稳定性或多路径效果。

## 公网协议

在受信任的父进程中设置 TSULAB_SUBSCRIPTION，使用临时的 proxy 配置启动。逐一切换出口，并核对 /status 的 active。经 socks5h 访问 `https://www.google.com/generate_204` ，要求 curl 退出码为零且状态为 204。失败时单独核对节点的 TCP、TLS 及 ALPN，保留证书校验。不要保存响应中的节点标识、地址或订阅材料。

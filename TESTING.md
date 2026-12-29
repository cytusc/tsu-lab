# 隔离验证

## 基础检查

在项目根目录执行 `cargo test --locked` 和 `cargo fmt --check`。单元测试覆盖五种出站的创建、编码和 URI 错误、重放窗口、路径反馈、整数边界、FEC 恢复和畸形数据。FEC 测试向量来自 Tsubasa 09bcc544 的 Go 函数 fec.NewBlock，原始字节为 abc、defghi、jk。整包和分半两种形式都丢弃后两个源包。CLI 测试检查示例配置以及拒绝非回环 HTTP 订阅时的错误脱敏。

交付快速验证可执行 `cargo test --locked --bin tsu-lab --test cli`。使用独立临时目录检查 Release 包内的 `--help`、`--version`、`--config example.toml --check`、ZIP 文件清单、许可证和校验清单。控制与订阅使用回环端口和合成内容，记录源码测试、实际打包及平台运行各自的结果。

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

在受信任的父进程中设置 TSULAB_SUBSCRIPTION，使用临时的 proxy 配置启动。逐一切换出口，并核对 /status 的 active。经 socks5h 访问 https://www.google.com/generate_204 ，要求 curl 退出码为零且状态为 204。失败时单独核对节点的 TCP、TLS 及 ALPN，保留证书校验。不要保存响应中的节点标识、地址或订阅材料。

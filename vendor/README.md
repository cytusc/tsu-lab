# 固定的第三方源码

`meow-proxy-0.33.3/` 来自 [crates.io 的 meow-proxy 0.33.3](https://crates.io/crates/meow-proxy/0.33.3)，原始 `.crate` 的 SHA-256 为 `426c62ece48983fecf8a983e2e3d602d727b700789d91a58429a13452cbb0945`。上游提交为 `431797e00eb5118e5f69f3d3726cc41217fbaba5`，目录为 `crates/meow-proxy`。发布包没有附带仓库根目录的许可证，已从[相同提交](https://github.com/meow-rs/meow-rs/blob/431797e00eb5118e5f69f3d3726cc41217fbaba5/LICENSE)补入 [MIT 许可证](meow-proxy-0.33.3/LICENSE)。Windows ZIP 中对应的文件为 `LICENSE-meow-proxy`。

根目录 `Cargo.toml` 的 `[patch.crates-io]` 使直接引用和 `meow-config` 间接引用使用同一份源码。仅修改了 `src/hysteria2_adapter.rs`。发往域名的 UDP 会话记录请求的 `host:port`。若服务端返回完全相同的域名与端口，适配器用未指定地址通知调用方沿用原始 SOCKS5 地址头。普通 IP 来源继续解析，其他域名、端口不匹配或格式错误时仍丢弃。该处理不发起本机 DNS 查询。

升级时先在无补丁的上游版本上跑域名 UDP 回环用例，方法见 [TESTING.md](../TESTING.md)。若仍需保留补丁，核对来源匹配和上游会话关闭行为，并从仓库根目录运行以下命令。

```sh
cargo test --locked --manifest-path vendor/meow-proxy-0.33.3/Cargo.toml --lib --no-default-features --features hysteria2 only_bound_domain_and_port
cargo test --locked
cargo build --release --locked
```

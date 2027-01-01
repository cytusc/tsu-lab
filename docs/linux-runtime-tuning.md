# Linux ARM64 运行参数实测

2027-01-01 在一台 4 核 Cortex-A53（最高 1.512 GHz）、约 1.8 GiB 内存的 ARM64 主机上进行隔离回环验证。系统为 Armbian / Debian 13、Linux 6.12.91。使用提交 `ef7f2c0442940028678c8a360d63e26c90cf26e8` 的 Linux ARM64 GNU/glibc Release 产物；[CI 53047891516](https://github.com/cytusc/tsu-lab/actions/runs/53047891516) 的 Windows、Linux x64、Linux ARM64 均成功。

被测程序 SHA-256：`f5b4c117cb17f1f10572a74faf544122c671f77ec70effd5dd287c97d309ead4`。

## 结论与使用

保留默认 Tokio worker 数。减少到 1 或 2 个线程的首轮比较未显示稳定的 CPU 或延迟收益。

`MALLOC_ARENA_MAX=1` 可作为 GNU/glibc 环境下的可选地址空间配置，仅对本次启动的独立进程生效：

```sh
MALLOC_ARENA_MAX=1 /path/to/independent/tsu-lab --config /path/to/lab/fixture.toml
```

这项配置主要减少 glibc arena 预留的**虚拟地址空间**。本次观测的驻留内存差值只有约 0.2 MiB；不应把虚拟地址空间减少量理解成释放了相同数量的物理内存。没有据此改变程序默认值、现有服务配置或机器的全局环境变量。

恢复默认配置时，停止自己启动的实验进程，使用以下方式启动同一独立配置：

```sh
env -u MALLOC_ARENA_MAX /path/to/independent/tsu-lab --config /path/to/lab/fixture.toml
```

## 数据

固定默认 4 个 Tokio worker，比较默认分配器参数与 `MALLOC_ARENA_MAX=1`。两个独立批次交替执行，每种设置共 6 次。以下数值为每次测量结果的中位数；P95 一栏是每批 P95 的中位数，并非合并全部请求计算的 P95。

| 指标 | 默认 | `MALLOC_ARENA_MAX=1` |
| --- | ---: | ---: |
| 空闲后 VmSize | 298012 KiB | 36004 KiB |
| 空闲后 VmRSS | 10252 KiB | 10056 KiB |
| 进程总线程数 | 5 | 5 |
| 每轮被测进程 CPU 时间 | 705 ms | 690 ms |
| 单客户端短连接 P50 | 2.558 ms | 2.526 ms |
| 单客户端短连接 P95 | 2.948 ms | 2.787 ms |
| 四客户端同步批次 P95 | 8.104 ms | 8.163 ms |

虚拟地址空间减少 262008 KiB，约 255.9 MiB（87.9%）。驻留内存减少 196 KiB，约 0.19 MiB。

**未证明提速或吞吐提升。** CPU 时间精度为 10 ms，各轮 CPU 范围相互重叠；第二批中四客户端 P95 的中位数为默认 8.054 ms、arena=1 时 8.871 ms。主机上的其他工作及用户态 CPU 预算均可能影响尾延迟。因此该设置只作为地址空间配置候选；对并发延迟敏感的场景继续采用默认值，待匹配实际工作负载的独立复测。

`MALLOC_ARENA_MAX=2` 的三轮测量为 VmSize 101480 KiB、VmRSS 10160 KiB，同样没有证实速度收益。

## 测试方法与限制

- 使用独立配置、`mode="proxy"`、`active="direct"` 和合成节点；没有读取真实订阅或转发到公网。HTTP 控制接口确认每轮仍为有效的直连出口。
- 通过 systemd `PrivateNetwork=yes` 建立独立网络命名空间。SOCKS5 入口、控制端口和 TCP 回显目标只监听该命名空间的 IPv4 回环地址。该测试不覆盖 TUN、DNS、UDP 或任何真实代理协议对端。
- 每轮先校验启动，然后执行 240 次单客户端短请求、120 次四客户端同步批次请求，以及 4 条串行大包连接。短请求载荷 256 字节，平均提交速率上限为 80 次/秒；四客户端使用屏障同步发起，每批全部结束后再进入下一批。
- 每条大包连接上传、回显各 1 MiB，共 4 MiB/方向。以 16 KiB 块发送并逐块核对，块间节奏为每方向最高约 2 MiB/s，不补发调度落后时积累的流量。没有测最大吞吐。
- 所有载荷逐字节比较。部分短请求先半关闭写端，再读回显及 EOF；大包在收完回显后检查半关闭和 EOF。延迟计时不包含最后的 EOF 等待。
- 测试服务设置低进程优先级、192 MiB 内存上限及 64 个任务上限。该主机测试 cgroup 未启用 CPU 控制器，systemd 的 CPU 配额属性没有转化为实际 `cpu.max`；使用只控制本实验进程组的反馈工具限制累计平均 CPU 预算，目标为单个逻辑核心的 0.4。
- 用户态预算按专属 cgroup 累计 CPU 时间反馈，包含基准工具、回显服务、被测进程和预算控制器；25 ms 轮询及累计空闲额度允许瞬时突发。它不是逐窗口硬配额。两批实际平均分别为 0.3594 和 0.3596 个逻辑核心，累计暂停约 3.36 和 3.78 秒。暂停会扰动延迟比较。
- 服务设置运行时限，默认整组终止；结束后核对实验进程退出。正式环境的 7 项服务 PID、启动时间，23 个配置及程序文件指纹，以及宿主路由、规则和地址摘要均与测试前一致；既有面板状态接口返回 HTTP 200。该核对不能代替线上业务质量监控。

## 复现材料

本次受限归档保存于本机 `E:\TSUI-backups\tsu-lab\20270101-linux-tuning`；实验主机上的独立目录为 `/var/lib/tsu-lab-tuning/20270101`。保留以下材料：

- `bench_runtime.py`：回环载荷校验、固定工作量、同步并发、进程 CPU/RSS/VmSize 采样。
- `cpu_budget.py`：专属进程组的累计平均 CPU 预算；由隔离 systemd 服务提供整组清理兜底。
- `run-low-memory.sh`：独立进程的可选 glibc 配置，不修改默认 worker 数或现有服务。
- `summary.json`、`allocator-results.json`、`confirm-results.json`：完整原始结果和两批汇总。
- `protected-verified.json`：正式安装、进程和网络的只读比较结果。
- 首轮 worker 对比、CI 元数据、程序摘要和传输校验和。

不将该主机的结果推广到 musl、其他分配器、大并发、加密代理或长时间运行场景；后续修改 relay 或缓冲策略时，应在独立 ARM64 构建环境中逐项对照。

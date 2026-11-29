# 网络子系统能力与验收账本

## 状态、入口与唯一权威

2026-11-30，从 main 的 aef747a5083e6d7d937dc525048d463f167adb8c 创建独立 worktree，在 codex/network-stack 开发。此次里程碑仅覆盖**进程内的有界 Ethernet/ARP/IPv4/ICMP/UDP 基础协议核心**。网络子系统整体仍为 in_progress；真实网卡、Ring3 网络 ABI 和 Shell 网络命令另行接入与验收。

本文件是该模块能力和边界的唯一账本。入口为 [mod.rs](../src/network/mod.rs)，运行程序为 [harness.rs](../src/network/harness.rs)，同源验收为 [acceptance.py](../tools/network/acceptance.py)，正式结果见 [JSON 回执](network-acceptance-2026-11-30.json)。[README](../README.md)只维护摘要和入口，不维护第二份能力清单。

## 已实现的本轮范围

| 能力 | 实现与语义 |
|---|---|
| 接口 | 回环与 Ethernet 接口；地址/前缀/MTU 校验、link up/down、增删；ID 同时绑定 Network 实例、槽位与不回绕代际 |
| 资源 | 固定数组，核心无堆分配、无 unsafe、无 std；不创建任务、线程、宿主 socket、默认 Runtime 或后台计时器 |
| 报文 | Ethernet II 编解码，最短发送帧补到 60 字节；不含 FCS/preamble；输入检查目的 MAC 和单播源 MAC |
| ARP | Ethernet/IPv4 ARP，核对 sender MAC 与 Ethernet 源；只学习发往本地的有效请求及匹配未过期 pending 的回复；支持重试、绝对截止期和邻居到期 |
| IPv4 | 固定 20 字节头、总长/版本/TTL/头校验和/来源校验；本地单播目的过滤；发送 TTL=64、DF=1；拒绝分片、保留标志位与 options |
| 路由 | 接口绑定的 connected 路由和显式静态路由；最长前缀优先、同前缀较小 metric 优先；网关必须在链路内；不转发 IP 包 |
| ICMP | Echo Request/Reply，核对 ICMP 校验和、code、完整 payload、identifier 和 sequence；回复进入显式有界队列 |
| UDP | 固定接口/端口绑定、冲突拒绝、长度与伪首部校验和；生成非零校验和，计算值零编码为 0xffff；IPv4 接收允许 checksum=0、source port=0；支持空 datagram |
| 队列 | 接口发送、端点接收、Echo 接收均为有界 FIFO；满时返回显式错误；短输出缓冲不消费原 datagram |
| 时间 | 调用者传入单调毫秒，倒退和 deadline 加法溢出明确拒绝；ARP 重试由调用者再次调用驱动，无隐藏 worker |
| 计量 | 调用者持有同一 Budget，按入站/出站 frame 字节和包数扣减；畸形输入也扣入站成本；额度不足不出队、不增加 frame 计数 |
| 失效 | 删除接口清退对应 socket、route、邻居及队列；旧 ID 无效；link down 丢弃排队发送并记数、清空邻居，已收到的数据可继续读取 |

协议收发位于 [engine.rs](../src/network/engine.rs)，报文字段和校验位于 [wire.rs](../src/network/wire.rs)，资源和结果类型位于 [types.rs](../src/network/types.rs)，FIFO 位于 [queue.rs](../src/network/queue.rs)。外部只从 mod.rs 导出公共 API。

## 资源、成本与失败分支

- 同一 Network 最多 4 接口、8 UDP socket、8 显式路由；每接口 8 邻居；每发送/接收队列深度 4。
- MTU 上限 1500、Ethernet frame 上限 1514（不含 FCS）；接口可显式设 68..1500 的 MTU；最大 UDP/Echo payload 为 1472 字节并受接口 MTU 再约束。
- 所有缓冲和元数据内嵌于 Network；实际结构字节数由运行程序输出，不将静态容量上限当性能或硬件规模验收。按固定槽数扫描，报文复制成本为 O(frame bytes)，不会随运行时间积累隐藏列表。
- ARP 最多三次请求，最早间隔 1000 ms；首次请求起 3000 ms 为绝对截止期，调用延迟不能延长。Reachable 邻居有效期为 60000 ms。live 表满不驱逐其他 live 记录。
- SendOutcome::Resolving 明示 next_hop/retry_at/probes_sent，**不保留 payload**。调用者仍持有原始数据，在学习邻居后显式重试。成功入队和实际发出是不同阶段；Queued.bytes 是 IP 长度，链路 Budget 按包括 Ethernet padding 的真实 frame 长度扣减。
- take_transmit 只把 frame 所有权交给调用者，tx_frames/tx_bytes 统计该交接；不冒充硬件发送成功。后续驱动应负责提交/完成、失败返回及 DMA 生命周期。
- RX 校验失败、非本地、未绑定端口、队列满均保持可观察结果。rx_rejected 包括错误和显式 Ignored；不是“成功交给应用”的计数。
- 本轮 Budget 是独立 API 的显式调用额度；**尚未接 Runtime 的 TaskKey/IoShaper/MemoryManager**，不宣称已计入任务共同预算。后续集成必须复用发起者 Runtime，禁止创建默认 Runtime 绕过预算。
- 本轮管理 API 在调用者内部可信域内使用；尚未提供用户权限门、跨进程 socket 能力继承或设备服务 ID 映射，不能外推为 OS 级网络隔离。

## Windows 安全边界

本轮只在本 worktree 写源码、文档及 target 构建产物。所有链路为进程内字节数组。验收脚本只启动 rustfmt、rustc、cargo 及自己构建的测试程序；不打开宿主网络 socket，不调用宿主 ping/ip/netsh，不改变网卡/IP/DNS/路由/代理/防火墙/服务/注册表，不安装 TAP、虚拟网卡或驱动。

既有文件系统 [network_fs.rs](../src/filesystem/network_fs.rs) 使用宿主 TCP，本轮没有替换或调用该传输，也没有将其计入自有协议栈结果。既有 user_runtime 的 socketpair 仍是本地流式 IPC。

## 复现与证据

在本 worktree 执行：

~~~powershell
python -X utf8 -u tools/network/acceptance.py --receipt docs/network-acceptance-2026-11-30.json
~~~

该命令依次执行限定文件格式检查、同源 no_std 严格编译、全部网络专项测试、独立运行程序、Python 独立编解码报文往返、13 项必要性对照、根库网络测试、全目标严格 Clippy 和默认宿主程序构建。首次编译仍取决于本机 Cargo 离线缓存；脚本不自行联网安装工具或依赖。

快速重跑已经构建的程序：

~~~powershell
target/network/network-demo.exe
~~~

程序的回环路径实际传递 IPv4/UDP 和 ICMP frame；两独立 Network 的虚拟链路实际交换 ARP 请求/响应、UDP 请求/响应、ICMP 请求/响应。Python 另按 struct/独立 checksum 生成含 NUL/非 ASCII payload 的输入，并逐字节核对 Rust 发出的 Ethernet/ARP/IPv4/UDP frame，避免只靠同一编解码实现互相证明。

必要性对照在内存中摘除一个生产校验，以 stdin 交给 rustc，原文件不改动；每项必须先编译成功，再在指定断言得到恰好一项测试失败。对照涵盖 IPv4/UDP/ICMP 校验和、分片门、实例、代际、字节/包额度、ARP sender 绑定、最长前缀、过期槽位归属及发送背压。编译失败或非预期 panic 不计对照成功。

回执记录命令/退出码、对照结果、源码 SHA-256 和前后冻结；JSON 写出后重新解析并逐字段比较。专项与根库的网络测试是同一组测试，不重复累计为两倍覆盖。未运行整树历史功能回归，不借用旧模块验收数量。

## 尚未实现与接入顺序

1. 设备会话提供稳定网卡接口后，单独接收发和 IRQ/DMA 完成路径；本模块不提前修改设备框架或 user_runtime 的裸机入口。
2. Runtime 集成 TaskKey、I/O 授权、阻塞/取消、进程退出清退和 socket ABI；需独立 Ring3 与真实后端验收。
3. Shell 会话接查询与诊断命令；本轮不增加 ip/ping 等交互命令，不把宿主命令结果当自有协议结果。
4. TCP 连接/可靠传输、IPv6、IP 分片重组、IP forwarding、完整 ICMP 错误、广播/多播服务、DHCP/DNS/TLS、真实网卡和 Linux 执行均另行立项。

本阶段拒绝分片且没有全部 ICMP 错误行为，不宣称完整 RFC 1122 host 合规，更不宣称网络子系统整体 complete。ARP 的来源一致性和 pending 门不能抵抗链路上的主动伪造者，不是密码学认证。

## 规范溯源与修订

字段与语义核对使用 IETF 原始规范：RFC 791（IPv4）、RFC 792（ICMP）、RFC 768（UDP checksum 及零值语义）、RFC 826（ARP）、RFC 1071（checksum 算法）和 RFC 1122（主机行为边界）。官方正文入口为 https://www.rfc-editor.org/rfc/rfc791 ，其他编号按同一入口替换；规范范围大于本轮实现，以上能力表和未实现项优先界定本模块。

| 日期 | 修订与实证 |
|---|---|
| 2026-11-30 | 首轮 35 项专项为 34 通过、1 失败：过期 ARP pending 槽位复用于另一地址时继承旧重试次数。读状态机后判定为引擎缺陷，按地址与有效期共同约束继承，未修改测试阈值；增加必要性对照锁定该门。最终结果以本页 JSON 回执为准。 |
| 2026-11-30 | 补验先在内存源码中复现显式直连静态路由被 ARP 来源门拒绝：断言得到 Packet(Source)，不是测试阈值问题。统一 on_link 判定为 connected 子网或本接口显式无网关路由，加入双栈 ARP/UDP 实测和第 13 项摘门对照；前轮冻结随源码变化失效，最终重新验收。 |

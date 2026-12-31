# 受管 netd 的 IPv6 自动配置控制 · 2026-12-31

[计划 2.1](network-completion-plan.md)、[唯一账本](network.md)、[接续](network-resume.md)。基线 5c2ea91450ed13fa14470896a739f8c85c7bb111，前置为[只读状态查询](network-ipv6-query-contract.md)。本块只在显式受管双协议专场开放控制权，不把旧授权、命令返回、进程 Ready 或 DHCP 成功当作 IPv6 联通证明。

## 行为和边界

- [控制器](../src/network_runtime/sockets/dhcp_control/managed_ipv6/mod.rs)在原接口 DHCP 控制槽上额外绑定精确 policy owner。必须是原 Manager 中 Starting 或 Ready 的 /bin/netd --supervised、daemon、Notify、无额外环境、当前 Runtime 中相同父子关系、TaskKey、域及代际的根进程。接口必须已有无静态网关的链路本地控制地址且没有另一个 RA/SLAAC 策略。用户不选接口、时钟、IID 或计费主体。fork 不继承；只读 op7/op16、DHCP、策略和手工写权限不自动授权本操作，本操作也不授予查询权限。
- [SDK](../src/user_runtime/sdk/net/managed_ipv6/control.h)和[原 syscall49 op17](../src/user_runtime/sockets/dhcp_control/mod.rs)：八个 LE64 请求字为 [1, status=0/start=1/stop=2, 输出指针, 256, 0, 0, 0, 0]。服务前验证完整可写范围、跨页 pin、ServiceKey、原任务与共享预算；未准入不计费，准入后拒绝 256/0、成功 256/256，失败不覆盖输出。返回 256 字节，前五字为版本 1、长度 256、展示索引、原 service_ms、当前阶段，余零。阶段 0..10 分别为 Stopped、LinkDown、ControlDad、AwaitPolicy、Discovering、CandidateDad、Preferred、Deprecated、Duplicate、ClockExhausted、AwaitActivation。
- [受管循环](../src/user_runtime/apps/net_service/mod.c)只在 EL_NETD_MANAGED_IPV6 专场请求 Start；Again 等原 tick，拒绝不得报告 Ready 或发起 DHCP。Stop 幂等，常规循环退出尝试停止，信号或故障退出依赖原清退。Start 是意图；[原 worker](../src/network_runtime/sockets/dhcp_control/managed_ipv6/worker/mod.rs)独立推进 NUD、控制 DAD、RA/RS、候选 DAD 和激活。采样复用原 ERS1 和 init I/O，失败不装半套策略；控制地址 fe80::1/64、固定测试 IID 17，不声称生产 IID 或物理熵。
- [原 NIC](../src/user_runtime/baremetal/external/mod.rs)在维护、熵重试早退和收发之前核验原 Manager 的 worker TaskKey。外来 Runtime、同 Runtime 的其他任务均不能推进或撤销；仅原 Runtime 的 Zombie 或已消失 PID 可提前触发撤销，Executing 不作退出证据。原 forget 仍清退授权。断链保留意图并撤销策略，恢复后重做 DAD；停止撤销自主代际、学习路由、失效帧和未提交控制 DAD，保留无关 IPv4 FIFO、静态链路本地地址与原 NUD 模式。已提交探测不可倒退；等待从提交后的首次轮询精确计 1000 ms，不以排队或 TX 日志时间代替。

## 冻结与验收门

1. [正式入口](../tools/network/ipv6_managed_formal.py)按 TRACKED 点名 39 件（含最终回执），保护 47 件。冻结源码、合同、工具链和原依赖。共享 large-exec 1515 个唯一测试、四 no_std、格式、严格 Clippy；原 65 组机制加 12 个摘门，必须编译成功后指定测试失败退出 101。保留原查询原生 565+356 项和四个反例；受管及兼容 netd 分别 5110、4793 项，五个 C 摘门均须命中特定原因，ELF 不超过 16384 字节。
2. 原 21 启动不删：NUD 2、学习 3、RS 4、SLAAC 4、查询 1、兼容 6、发行 1。另两次双核 20M QEMU 私网真实 Ring3 启动：[专场](../tools/network/ipv6_managed_guest.py)每场新盘，经原 pre-init、Manager、设备 IRQ 和 DMA 清退。正场两代 netd、故障退避 20 tick、新 PID/TaskKey；首次 300 秒路由和 3/5 秒 Preferred/Valid，地址失效后重获，再经退出撤销和重启重新配置，共四次 DAD、三次 RS/RA、三代实际激活。初始 DORA/ARP 的租约在服务重启时仍相同，再完成 T1 单播续租及应用；共 19 帧。负场保留原 DHCP 权但不给 IPv6，op17 返回 -13、退出 79、Manager 失败 105、无 Ready、无报文。
3. [独立重放](../tools/network/ipv6_managed_verify.py)检查编译命令、镜像、压缩初始卷、原命令与权限、实际链接 ELF；[逐帧重放](../tools/network/ipv6_managed_wire.py)按方向核对原始串口和私网字节，解析校验和、期限、代际、预算、租约、回收。原 174 加 27 个报文及生命周期反例，原 21 加 6 个汇总反例；拒绝原因须符合指定门。归档后落盘重导入，重新审计。合入 main 后核提交和冻结身份，重建原生及 23 场，分别推送并核对两端 main 后只清理本增量独占旧工作目录。

正式命令：python -X utf8 -B -u tools/network/ipv6_managed_formal.py --out-dir target/network-manual-apply/managed6-formal-r3 。复验同命令追加 --verify target/network-manual-apply/managed6-review-r3 。失败原件保留，新批独立冻结，禁止拼接。这里不验收发行默认开启、完整 NUD、双栈应用数据通路、公网 IPv6、物理硬件或完整网络计划；不改 Windows 配置。

修订：formal-r1 的来宾完成后，原独占创建 JSON 被二次保存触发 FileExistsError，整批不计通过。捕获与验证共用最外层 finally 单次保存；旧代码重放须复现 FileExistsError，新代码分别核成功、运行失败、验证失败三条路径均保留原始证据。r2 从头冻结与执行全部矩阵，不复用 r1 通过项。

修订：formal-r2 的旧 NUD 观察器将最后一次 Accepted 后最终等待内的合法数据误拒。保留 r2 失败原件与全部 77 机制结果，不拼批。按原 for_send/advance_state 的真实门，数据须发生在首个单播探测之后、缓存观察仍为 PROBE 且 Absent 之前；末次完整 1000 ms 等待和新解析顺序照旧。旧门假红、新边界正例、撤销后拒绝及历史两场 19 反例均已实测。r3 全量新冻结，不改生产计时或缩减矩阵。

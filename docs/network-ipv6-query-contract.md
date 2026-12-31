# 按接口授权的 IPv6 状态查询 · 2026-12-31

[完整计划](network-completion-plan.md) 2.1、[唯一账本](network.md)、[接续](network-resume.md)。基线 ad92c4a18b486a8e0d69d2c2dbb1a52faef223c9。前一块[前缀恢复](network-ipv6-prefix-recovery-contract.md)只观测 worker，本块要求真实用户进程读取恢复后、邻居确认前后的协议状态。

## 命令、权限和时钟

- [命令](../src/user_runtime/apps/net_config/mod.c) `/bin/ip -6 status net1`（net1 至 net4）只调用 [SDK](../src/user_runtime/sdk/net/config/config.h) 的 syscall49 op16 v1。op7 原静态视图及 ip -6 route 语义不变。缺授权返回错误 13、命令退出 1，不输出状态或退回静态查询；参数错误退出 2；写失败退出 23。每行恰一次完整 write。
- [原 Runtime](../src/user_runtime/sockets/query/mod.rs) 的八个 LE64 请求字为 [1, 输出指针, 1024, 展示索引, 0, 0, 0, 0]。先验证可写和跨页 pin，再核服务身份、共用原任务及全局准入。准入后拒绝计 1024/0，成功 1024/1024；失败不复制，解除本次 pin。原静态查询权不是扩展权。[服务](../src/network_runtime/sockets/query/ipv6/mod.rs) 仅在已有精确 grant 上按接口显式授权，继承和退出沿用原域。索引不替代实例、槽位和代际。
- 1024 字节只读快照来自同一原 Network 时钟和表，不触发轮询、发送、刷新或状态转换。输出 DAD 与激活、SLAAC 代际和撤销、Preferred/Valid、RS、RA 两个默认路由及四个在链前缀、八个共享槽中的 IPv6 NUD 目标。静态槽存在不等于通过 DAD，A=1/L=0 产生自主 /128 而不声称在链 /64。缓存状态按最近一次维护读取，期限为绝对毫秒，不将过时缓存伪造成新确认。
- 仅专用 network-ipv6-query-probe 显式授予 Shell 及其后代 net1 状态权。不是发行默认授权、配置写控制、netd 自动管理、通用多地址策略、完整 NUD、双栈 DNS 或公网 IPv6。无 Windows 配置变更。

## 验收门

1. [冻结入口](../tools/network/ipv6_query_formal.py) 限 27 件（含回执），保护 47 件。共享 large-exec 1506 个唯一测试（原 1502 加 4），四 no_std、格式和严格 Clippy。原 54 组机制加 11 个查询摘门，严格编译成功后指定测试退出 101。实际 SDK 和命令在建模系统调用边界跑 op7 的 565 项、op16 的 356 项及四个编译成功的负对照。建模测试不计来宾。
2. [专用启动](../tools/network/ipv6_nud_guest.py) --query6：原卷前段不变，追加 ping6 和 ip，32 个普通文件，每个新增 ELF 不超过 16384 字节。重跑两代前缀场，第二代激活后首次 Echo 前查询 net1，真实单播 NS/NA 后再次查询 net1，四次 Echo 后查询未授权 net2。四次私网 IPv4 DNS、原 worker、实际进程与资源回收同场验证。另保留 SLAAC 4、RS 4、ND 学习 3、NUD 2、配置与默认回归 6、发行离线 1，共 21 启动。
3. [独立重放](../tools/network/ipv6_query_wire.py) 核命令、进程、退出码、第二条 RA 入站时刻推得的三个期限、NUD 确认与原后端报文。原 138 加专场 19 个底层及 17 个查询拒绝，共 174。 [汇总](../tools/network/ipv6_nud_verify.py) 21 个拒绝，核原件与归档落盘重导入。合入 main 后核提交与冻结身份，重建原生及 21 启动，分别推送和核对双远端后只清理本轮独占旧工作区。

正式命令：python -X utf8 -B -u tools/network/ipv6_query_formal.py --out-dir target/network-manual-apply/config6-formal-r1 。独立复验同命令追加 --verify target/network-manual-apply/config6-review-r1 。批次不得覆盖、混用或以开发结果代替正式结果。

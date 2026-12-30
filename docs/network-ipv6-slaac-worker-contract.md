# 原 worker 的 IPv6 自主地址生命周期 · 2026-12-31

[完整范围](network-completion-plan.md)类别 2.1；[唯一账本](network.md)和[接续](network-resume.md)。本次基线为已交付的[主动 RS](network-ipv6-rs-worker-contract.md)，验收输入和命令见[本次矩阵](../tools/network/ipv6_slaac_formal.py)。

## 可认领边界

- [Service](../src/network_runtime/sockets/slaac/mod.rs)在原单调时钟和原 Runtime 中维护一个候选。先检查工作任务代际、链路本地控制地址、路由发现和策略状态，再由受管 ERS1 为一次安装取一个 0–1000 ms 抖动，准入 176、完成 56。该策略的再次获得沿用同一延迟，固定 IID 只用于此私网配置。拒绝或待预算时不能用零值代替；不从熵包取 IID，不增加用户授权。
- 对照 RFC 4862 §5.4、§5.5.3–4 的有限子集：PIO 的 A 位独立于 L；原 DAD 必须在原后端 Accepted 后才计等待。冲突不能激活，单有 CandidateOnly 意图也不能激活。只有显式 ActivatePreferred 才激活当代 Preferred；Deprecated 不再为全局目的建立新绑定，仍有效的旧绑定可继续使用。Valid、停用、链路周期及重新获得必须区分代际。保留原两小时保护规则；短寿命来自首次公告，不以重复 RA 规避保护。
- [Echo6](../src/network/engine/echo6/mod.rs)绑定含接口身份、链路 epoch、实际 AddressId6；发送归属和接收预览按实际报文，接收队列按绑定分离并按地址撤销。连接 UDP6 经原地址绑定 API，静态地址原有早期开启语义保留。原生 syscall 49 必须实开两类句柄，不能把仅有 Service 描述时的 Unreferenced 解释为任务付费。
- [独立来宾 profile](../src/user_runtime/baremetal/external/slaac/mod.rs)只配 fe80::1/64，无静态全局地址或网关。私网路由器 fe80::63 返回 2001:db8:1::/64，A=1、L=0。候选低 64 位为 17，唯一获准 Echo 目的仍为 2001:db8::2/128。并非自动生成链路本地地址、稳定隐私 IID、增强 DAD、多候选、通用配置服务 ABI、发行默认启用或公网/物理 IPv6 的证据。

## 冻结验收

1. 1498 个共享身份（原 1493 加 5，含 590 核心），四 no_std、局部 rustfmt、严格 Clippy。原 35 组加新 10 组摘门，另原 worker 正反，合计 46 组；所有反例必须严格编译成功，再由指定测试退出 101。保留保护输入 47 项。
2. [来宾](../tools/network/ipv6_nud_guest.py)与[对端](../tools/network/ipv6_slaac_fixture.py)只按实际 NIC 流量应答。acquire 直接获取；reacquire 首次 Preferred/Valid 分别 3/5 秒，经历弃用、失效、重新 RS、同地址新代际及 DAD；duplicate 收到竞争 NS，冲突代不发业务，失效重获后方可用。三次均要求退出 33、原 Shell 四次 ping6 与四次私网 IPv4 DNS、原 NUD 单播确认、内存测试静默窗口、原资源回收。另重建 RS 4、学习 3、NUD 2、原冷暖 6、发行离线 1，共 19 启动。
3. [独立报文重放](../tools/network/ipv6_slaac_wire.py)从 UART 与对端事件重建字节、时序、生命周期、地址身份和费用；同步篡改双方报文时重算 ICMPv6 校验和。三场分别指定拒绝 12、14、14，加原 79 共 119。另有 15 个汇总拒绝。由[复验器](../tools/network/ipv6_nud_verify.py)归档导出、落盘重导入，原件与导入件各自重放而不叠加计数。主线复核身份、重建共享及全部 19 启动，双远端分别推送和读取 main 后检查独占清理范围。

正式命令：python -X utf8 -B -u tools/network/ipv6_slaac_formal.py --out-dir target/network-manual-apply/slaac-worker-formal-r1 。独立复验同命令追加 --verify target/network-manual-apply/slaac-worker-review-r1 。只用新目录，不将开发结果拼入正式批次。

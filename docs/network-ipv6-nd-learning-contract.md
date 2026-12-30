# 类别 2.1：Detect 下的 RA / NS 邻居学习

基线 6c5af90086301449a37325bc61d0e7fcf72f4082，分支 codex/network-ipv6-nd-learning。按[完整计划](network-completion-plan.md)执行；状态只读[账本](network.md)，接续见[入口](network-resume.md)。[前一增量](network-ipv6-nud-contract.md)关于尚无 RA/NS 学习的表述限定于其冻结版本。

## 行为与边界

- RFC 4861 §6.3.4、§7.2.3；原 RA 和 NS 解析器验证整包、选项、链路来源与本机归属后才允许写原 8 槽。仅 Detect；ResolutionOnly 不跟随。SLLA 不是认证，也不是可达证明。新建/解析中/变更 MAC 进入 STALE，清退旧探测及失效数据，不能继承旧 solicited 确认。同 MAC 不刷新可达期、延长 DELAY 或取消探测。
- 有效 RA 即使缺 SLLA 也同步已有项 IsRouter，包括 INCOMPLETE；没有缓存不从 Ethernet 头补造，lifetime=0 撤销默认路由而非否认路由器身份。NS 新建为 host，已有项保留身份；DAD、无 SLLA、错误目标、校验和、重复选项、sender 不符、tentative、未准入不学习。已准入 NS 的观察与 NA 回复出站独立；后者过滤或满队仍返回原错误，不恢复过时 MAC。NA 按原请求独立回复，不把已排队的回复当成业务数据或可达确认。
- 被动学习只用空槽，满表饱和计数 nd_learning_full，不抢 ARP、解析中或已使用项。只有主动解析能回收未使用提示；成功数据入队才把被动提示转为需求项，失败不占用。link cycle 清空。无新增队列、授权、时钟或 Runtime。
- 不交付初始 payload 保留及 ICMP Code 3、Redirect、上层确认、默认发行启用 Detect、完整自动配置/服务/ABI、物理或公网 IPv6。真实私网仅显式 profile，静态源地址 /128、无静态网关，沿用 /128 Echo 授权和实际 ERS1。

## 冻结和验收

[矩阵入口](../tools/network/ipv6_nd_learning_formal.py) TRACKED 逐件限定范围，原保护 47 件逐哈希。新目录一次冻结源码/合同/依赖/工具链，账本、接续、正式回执不作编译输入。原始命令、状态、日志、UART、backend、磁盘和核验件归本批。中断不拼批；步骤仅在同批输入、工具链不变时执行。

1. 共享 large-exec 原清单加实列 6 项，共 1487 唯一项，四 no_std、局部 rustfmt、strict Clippy。原 19 项加 8 项学习摘门，另含原 worker 正反一组共 28 项，均需编译成功后指定测试 101。程序拒绝、预算、FIFO、共享容量、撤销及同 MAC 行为见原引擎测试。
2. [真实来宾](../tools/network/ipv6_nud_guest.py) 从同一初始盘分别冷启动 ra（带 SLLA）、ns（先 NS 后无 SLLA RA）、bare（仅无 SLLA RA）。DAD 后由[私网对端](../tools/network/ipv6_nd_learning_fixture.py)提供帧，不能写来宾状态。每次 4 个独立 ping6 与 4 次私网 DNS；前两次直接发首个 Echo 后等满 DELAY 单播探测 fe80::63，后者须先多播解析路由器。原 NUD confirm/fail 两次、原默认 max/qemu64 冷暖四次、配置冷暖两次、发行离线一次，共 12 次。原 IRQ、资源清退及计费判据不变。
3. [逐帧重放](../tools/network/ipv6_nd_learning_wire.py)与[独立复验](../tools/network/ipv6_nud_verify.py)检查原始字节、构建、批次、顺序、身份及来源，原 19 + 新 23 个 wire 指定拒绝、10 项汇总指定拒绝；安全导出重导入后再核同一集合。合入 main 后核提交/冻结/原件及重导入件，再实际重建共享和 12 次启动，分别双推、查两端完整 SHA，再按归属清理。不删主仓 target、共享缓存、证据和外部工作区。

修订：r1 的 old-data 选用 RA 判据，原路由清退也会清旧数据，摘门后测试仍退出 0；r1 整批失败。对同一变体用 NS 业务测试单独命中 ND_NS_PURGE（1 而非 2，退出 101）。r2 用该唯一判据，保留 RA 正例和全部其他要求，不拼接旧批结果。

修订：r2 的 bare 在内存覆盖测试期间提前收到 RA，原 memory_guard 正确拒绝，整批失败。r3 对端同时等待 DAD Preferred 与 ND_PAUSE_0_BEGIN，两种先后顺序均只发送一次；三次来宾各增加一项网络窗口拒绝，保留原有全部 39 项。

命令：python -X utf8 -B -u tools/network/ipv6_nd_learning_formal.py --out-dir target/network-manual-apply/nd-learning-formal-r3 。复验在同一命令后追加 --verify target/network-manual-apply/nd-learning-review-r3 。只使用新目录，回执禁止覆盖。

# 类别 2.1：原 worker 主动发现 IPv6 默认路由

基线 c5fb6023b0796f6d36b3d8af3d8c2c5026afc3eb，分支 codex/network-ipv6-rs-worker。[完整计划](network-completion-plan.md)规定逐块交付；能力只读[网络账本](network.md)，下一步读[接续](network-resume.md)。本块复用[前一增量](network-ipv6-nd-learning-contract.md)的原始授权、DAD、Detect 和网卡，不复用旧批成绩。

## 接口和适用范围

- 原 Service 控制接口在已有以太网 IPv6 配置上显式开启发现。worker 使用现有接口代际、Runtime、IoOwner、平台 ERS1、共享单调毫秒和原 FIFO，不创建后台计时器或新用户授权。静态网关不被替换，未 Preferred 不采样不排 RS，link down、关闭发现及旧候选走原撤销门。数据与控制计费分开，RS 成功交付才计数，饱和 255 只限制显示值，不是停止条件。背压、过滤、满队、时间回退、溢出与无熵失败不当作 Accepted；源失败保留显式错误并限速重试，不阻塞原 TX/RX。
- RFC 4861 §6.3.7：首发前在 0 至 1000 ms 取一次随机延迟，源是本机通过 DAD 的单播地址，目的 ff02::2。后续走 RFC 7559 §2、§2.1 的多播链路重传，按其引用的 RFC 3315 §14 计算：初始 4000 ms ±10%，之后 2 倍上一实际间隔 ±上一间隔的 10%，超过 3600000 ms 后按该上限 ±10% 取值。每个新间隔使用单独一次受管读（准入 176、完成 56），毫秒整数分桶，仅用于抖动；以提交后首次 poll 锚定，不因读状态、队列停留或突跳补发。旧调用者的独立三次模式保留，两套路径不重复发送。
- 修订：原先收到任意已准入 RA 都停止 RS。先红对照 rs-worker-core-r1 编译成功，RS_ZERO_KEEP_TICKET 实得 None，退出 101。现在只有仍存在默认路由器才停止；寿命 0 仍处理前缀与邻居，但不得消耗排队票据或提前结束等待。最后一条路由到期、撤销或失去后，本地恢复策略等待新的初始重传间隔，避免路由抖动触发立即重发。该恢复策略与首次上链随机延迟分开。
- 仅显式 network-ipv6-rs-probe，静态源 2001:db8::1/128、无静态网关，fe80::63 为私网路由器，原 /128 授权只允许 2001:db8::2。非多播链路、自动生成地址、用户配置 ABI、默认发行启用、物理链路与公网 IPv6 均不在本块认领范围。

## 同一冻结的验收门

1. [矩阵入口](../tools/network/ipv6_rs_formal.py)逐件列明归属及 47 项保护输入，原 1487 共享身份加 6 项，共 1493 唯一测试，包含 588 核心。四 no_std、局部 rustfmt、严格 Clippy；原 27 个摘门加 8 个 RS 摘门，另有原 worker 正反，共 36 组。每个变体先严格编译成功，再指定业务测试退出 101，不能用编译失败抵充。
2. [真实来宾](../tools/network/ipv6_nud_guest.py)由[对端](../tools/network/ipv6_rs_fixture.py)仅按收到的 RS 回包，不根据串口生成 RA。first 首次应答，zero 先零寿命，expire 首条一秒路由失效后重新发现，loss 不答前三次、第四次应答。四次均须在实际 RA 后以原路由发送四个独立 Echo，首次使用后单播探测路由器，完成四次私网 DNS；内存两项在路由发现后、应用发包前独立运行，原无网络判据不变。原 ND 学习 3、NUD 2、默认与配置冷暖 6、发行离线 1，共 16 启动。
3. [报文重放](../tools/network/ipv6_rs_wire.py)独立检查 UART 与 backend 对应、完整报文、DAD、抖动、真实 TX/入站计费、RA 寿命及恢复、Ring3 结果。每场景 9 个指定拒绝，expire 另 1，新增 37，连原 42 共 79。[复验器](../tools/network/ipv6_nud_verify.py)另核 12 个汇总拒绝，归档完整导出再落盘重导入，对两份证据分别复审同一集合，不累加。合入后复核提交和冻结输入、在 main 再建共享与 16 启动，通过后分别推两端并逐个 ls-remote，再核独占旧工作区。保留主仓 target、共享缓存、原件及其他工作区。

正式命令：python -X utf8 -B -u tools/network/ipv6_rs_formal.py --out-dir target/network-manual-apply/rs-worker-formal-r1 。复验同命令追加 --verify target/network-manual-apply/rs-worker-review-r1 。仅使用新目录，任何失败保留原判。

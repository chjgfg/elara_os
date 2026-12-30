# 默认路由仍有效时的 IPv6 自主地址恢复 · 2026-12-31

[完整计划](network-completion-plan.md)类别 2.1；[唯一账本](network.md)、[接续](network-resume.md)、[原 SLAAC 合同](network-ipv6-slaac-worker-contract.md)。基线 207f2b7c2634d4a27f410a0ed03be6ef6d0d8aee。此前的重获场让路由和地址同时过期，不能证明两种有效期独立。

## 行为与界限

- [地址状态](../src/network/ipv6/addressing/mod.rs)仅在已激活一代的 Valid 到期时产生一次恢复机会。Preferred 到期、未激活的候选、停用、改策略和链路重置均不产生该机会。收到新候选即撤销旧恢复意图，哪怕地址字节相同也要重做 DAD 和按新代际激活。
- [原 RS 驱动](../src/network/engine/ipv6_rs/mod.rs)的主动模式复用原时钟、受管熵和队列。默认路由尚在时，从失效后的新采样开始等待 3600–4400 ms；源不可用不臆造期限。退避沿用原 RS 抖动算法，只有 Accepted 计尝试，连续无回应最多三次。不删除或重装路由来触发发现。若最后默认路由消失，原持续路由发现优先，保留已排包、次数与退避，不再套用前缀恢复次数上限。
- [RA 门](../src/network/engine/ipv6_ra/mod.rs)在首次交付前不会让仅含路由信息的公告吞掉刷新请求；收到新候选则取消未交付请求。[策略撤销](../src/network/engine/ipv6_addressing/mod.rs)同样清除不再需要的排队 RS。交付后收到有效默认路由公告即结束本轮，即使没有新 A 前缀；此时仍要等后续公告或默认路由再次丢失，不承诺新前缀一定可用。
- 这是显式私网 worker 的有界恢复策略，不将其表述为 RFC 强制行为。原静态与手动模式不扩权，不改 Windows 配置。尚不代表自动生成控制地址、多候选、通用配置服务/用户 ABI、发行默认启用、完整 NUD 或公网 IPv6。

## 冻结门与复验

1. [正式入口](../tools/network/ipv6_prefix_formal.py)限定 19 件（含回执），保护原 47 件。共享 large-exec 身份 1502（含核心 594），保留 1498，新增 4；四 no_std、局部 rustfmt、严格 Clippy。原 45 个摘门加新 8 个及原 worker 正反共 54 组，严格编译成功后指定测试业务退出 101，不接受构建错误或超时。
2. [来宾](../tools/network/ipv6_nud_guest.py)的 --prefix 在同一 SLAAC 镜像重跑原三场并增加 prefix。只由[对端](../tools/network/ipv6_slaac_fixture.py)按实际 RS 返回首个 300 秒默认路由、3/5 秒 Preferred/Valid 和 A=1、L=0 前缀。第二次 RS 实际交付时[原 worker 观察](../src/user_runtime/baremetal/external/slaac/mod.rs)必须仍有相同路由器和原截止时间。重获同地址不同代际后，真实 Ring3 四次 ping6、四次私网 IPv4 DNS、NUD 及静默窗口通过。另 RS 4、ND 学习 3、NUD 2、原默认及配置冷暖 6、发行离线 1，总计 20 次启动。
3. [独立重放](../tools/network/ipv6_slaac_wire.py)同时核 UART、后端字节、时钟、路由快照和采样费用，变更报文时联动两份原件并重算校验和。新场 19 个指定拒绝，含原场总计 138；[汇总复验](../tools/network/ipv6_nud_verify.py)17 个拒绝。归档后落盘重导入，分别重放而不重复计数。合入后核实际主线身份和原件、重导入件，再重建原生及全部 20 次启动，两端各自 push 和 ls-remote 后仅清理独占旧工作区。

正式命令：python -X utf8 -B -u tools/network/ipv6_prefix_formal.py --out-dir target/network-manual-apply/prefix-recovery-formal-r1 。独立复验同命令追加 --verify target/network-manual-apply/prefix-recovery-review-r1 。使用新目录，不混用开发批次。

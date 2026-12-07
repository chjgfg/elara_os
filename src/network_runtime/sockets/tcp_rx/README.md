# TCP4/TCP6 接收 wire 费用归属

## 已交付状态改判（2026-12-05）

TCP6 FinWait1/纯ACK与FinWait2/data已由def5f5c正式交付：1128共享测试、25项Rust摘门、
24次真实来宾及独立verify，通过后main与两个远端逐个ls-remote核对。唯一正式回执为
[FinWait正式回执](../../../../docs/network-tcp6-finwait-rx-mainline-acceptance-2026-12-05.json)，
具体范围与证据包装限制见[接续账本](../../../../docs/network-resume.md)。
下方开发中/待生成均为历史冻结契约，由本条和正式记录改判；不扩大其他状态或SMP范围。
当前新批为有限受权IPv4 ss -tun，见[网络账本](../../../../docs/network.md)。


## TCP6 FinWait 两组合增量（2026-12-05，开发中）

上一批Established首个纯FIN+ACK已正式交付，提交ecbb40f；回执、独立verify和双远端
实核见[接续账本](../../../../docs/network-resume.md)。下方是旧批冻结契约历史范围，
其中待生成状态由已交付记录改判；当前唯一范围见[网络账本](../../../../docs/network.md)。

当前只新增实际FinWait1/精确空纯ACK，以及实际FinWait2/精确非空ACK或PSH+ACK数据。
交叉组合、半关闭FIN、其他状态仍worker。typed kind/ReadBinding6不代替原协议接受，
旧ingress_binding6保持Established-only投影，专用ingress_read_peer6重验actual state/peer
而不扩大原accept6。原policy、description、Runtime和socket_read_io_owner保持；Wait
不消费原帧/预算/状态，实际Complete observer报告完整收费owner。来宾phase须经独立
Service/Pool查询并绑定此前实际Stream TX独立发布的object/raw tuple/原poll FIFO，不从
production attribution推断。发布前只有精确配对的NoPublishedStreamObject见证；它不
证明description不存在，发布后缺state、查询失败及FW1/FW2的UNBOUND均失败。
正式24boot矩阵、C/no_std/Clippy及摘门/独立verify尚须按顶部契约执行，开发测试不是交付。


## TCP6 首个纯 FIN+ACK 增量（2026-12-05，开发中）

当前只扩展唯一 active Established channel 的空 payload、低12位精确0x0011 FIN+ACK，
沿原只读 preview、真实 Runtime/IoShaper、实际可读 holder 准入和逐帧收费。其他FIN、
CloseWait后重复FIN及原所有保护条件保持worker语义。新Service observer只在实际准入
Complete报告完整IoOwner，不在Wait/Denied/preflight失败回调。
唯一当前契约与16次来宾矩阵见[网络账本](../../../../docs/network.md)，正式入口为
tools/network/tcp6_fin_mainline.py，独立wire与formal复验为tcp6_fin_wire.py。
回执待生成，当前仍开发中；下节是已交付data/ACK批次的历史范围，不能将其中FIN排除
误读为新纯FIN批次已经验收。blocking IPC及FIN确认只由runner整体超时约束。

## TCP6 当前增量（2026-12-05，正式验收门）

TCP6 Established data/纯 ACK 的生产实现和真实 Ring3 fixture 复用本目录入口。
本批正式回执与独立复验、双远端实核缺一不可；旧 TCP4/UDP6 回执只背书其
历史冻结源码。唯一当前范围、覆盖矩阵、完整分阶段命令与后续改判入口见
[网络账本](../../../../docs/network.md#tcp6-established-data纯-ack-的-rx-reader-归属2026-12-05正式验收门)。
正式入口 `tools/network/tcp6_rx_mainline.py` 须在同一冻结源码下运行 native、controls、
八组 guest、aggregate，再由另进程 verify；六组正例各初启/重启共十二次完整成功，
另两个指定业务失败，共十四次启动，均须由本批实际执行证明。MSI-X 配置指块设备共存，
不是 NIC MSI-X 或网络多核分工。正式 JSON、独立 verify 或双远端实核缺少任一项时，
本批均不得报告已交付；通过后的实际结果与 Git 交付记录见[接续记录](../../../../docs/network-resume.md)。

TCP6 沿 `Network::preview_tcp6_ingress`、`Pool::ingress_binding6` 和原
`socket_read_io_owner` 选择唯一 active Established channel 的实际可读 TaskKey。
它额外校验完整 IPv6 tuple、活动 AddressId6/代际、原接口和 TCP epoch，以及原
IPv6/TCP checksum、header/options、filter 和授权门；preview 不修改协议或预算。
真实 ingest 仍先走原 preflight，再向原 Runtime/IoShaper 申请整帧 wire 额度。

来宾宏 `ELARA_TCP6_RX_PROBE` 保留原 256/15 字节 payload 和 fork/exec 继承，
在双方关闭前完成双向 data 与独立 ACK；readiness IPC 不携带 payload。data/ACK
各须出现一次真实读者预算 Wait，原 NIC 帧、Budget、Runtime totals 保持，再唯一
Retry 并只收费一次。raw 帧和握手阶段独立决定预算注入；creator、预期 reader 与
实际 charged task 分别记账，不让生产归属结果替自己选择是否接受必要性检验。

TCP6 的 SYN/FIN/RST、无 ACK、pending/listener、非 Established、未知/歧义 tuple、
无可读引用、撤权、旧 identity/epoch、IPv6 extension/fragment 继续由 worker 承担。
TCP CPU 成本、IPv6 重组、公平接收队列、多队列/SMP、公网 IPv6、实体 NIC、
RA/SLAAC 用户 ABI 和 TLS/HTTPS 不属于本批。构建只复用已有 D 盘网络缓存，
不修改 Windows 网络配置，不产生公网验收连接。

## TCP4/UDP6 历史主线组合验收入口

与 connected、未分片且精确 peer 的 UDP6 RX 一起集成时，使用
`tools/network/rx_mainline_integration.py`，固定原 1002 项共享身份并新增
TCP4 13 项、UDP6 2 项。它顺序运行 1017 项共享测试、三个 no_std、
全目标 Clippy、五个原生摘门失败，以及五组各两次成功启动和两个
指定硬件失败。构建复用现有 D 盘缓存，仅将实际执行的最终产物留在
本批输出内。准备阶段要求当前 HEAD 为已交付 ping 基线。

正式回执为 [主线组合回执](../../../../docs/network-rx-mainline-acceptance-2026-12-03.json)，
实际状态以该文件和独立复验为准。已存在完整本批输出后的只读复验命令：

```powershell
python -X utf8 -B -u tools/network/rx_mainline_evidence.py --output target/network-rx-mainline-r3 --verify-receipt docs/network-rx-mainline-acceptance-2026-12-03.json
```

该复验不启动 VM，检查冻结源码、真实构建命令、独立报文计费、完整
启动归档、原始记录和五种回执篡改拒绝。该历史回执的接收方向不覆盖 TCP6、
Echo、TCP 非 Established 状态、分片重组成本或网络多核分工。

以下已交付 TCP4 契约处理已经连接且处于 `Established` 的 IPv4 TCP 报文归属，复用
`Service::ingest`、原 `Runtime::service_io` 和原 `IoShaper` 的准入/计费门。
它不新建 Runtime、不重新装配 TCP 接收队列，也不把 wire 费用等同于 CPU
成本或用户进程 `read` 数据受益。

## 实际生效条件

1. `Network::preview_tcp4_ingress` 只读检查原接口/link/filter/本地 IPv4、
   非分片、IP 和 TCP checksum，以及 `TcpRepr::parse` 的 header/option 门。
2. token 绑定接口实例、代际和 TCP epoch；池中本地/远端地址与端口四元组
   只能对应唯一的 active `Established` channel。多条候选显式返回 `Ambiguous`。
3. 唯一 TCP description 必须仍有引用、允许读、属于 TCP 且授权未撤销；
   再通过原 `socket_read_io_owner` 选择实际活跃、owned、可读的 Runtime 引用。
   creator 退出后的选择沿用原确定性继承持有者规则，write-only 不能代替。
4. observation 不是 permit。实际 ingest 仍先执行原 preflight，再向所选
   task 申请整帧 wire 预算。`Wait` 不消费 Budget、不推进协议、不交还 NIC
   descriptor；同一原帧获准后只收一次费用。原协议门处理重复数据，真实
   重发/重复 ACK 的每一帧分别计费。合法纯 ACK/窗口更新也计该连接的 wire 费用。

## 明确保留 worker 的分支

SYN、FIN、RST、没有 ACK、监听/pending、非 `Established`、未知/歧义四元组、
无可读持有者、撤权、foreign Runtime、旧接口或 TCP epoch、IPv4 分片和 IPv6
继续使用显式 worker 及原预算。类型 `TcpRxControl` 给出已识别连接的回退原因；
不将任意第一个候选或 creator 的过期 PID 当成资源所有者。

TCP6 当前增量见顶部正式验收门；监听/握手/关闭状态、分片重组成本、TCP CPU 成本、公平接收队列和
多队列/SMP 网络分工仍是后续范围。本增量不证明公网、HTTPS/TLS、DNSSEC
或完整网络子系统完成。

## 可复现入口

测试在本目录 `tests.rs` 和核心 `src/network/tcp/channels/ingress/tests.rs`；
专用真实来宾入口为 `tools/network/tcp_rx_acceptance.py`。命令必须在对应
工作树执行，`--output` 使用本树 `target/` 下未存在的新目录：

```powershell
python -u -X utf8 -B tools/network/tcp_rx_acceptance.py --stage native --output target/network-tcp-rx-owner/native-new
python -u -X utf8 -B tools/network/tcp_rx_acceptance.py --stage controls --output target/network-tcp-rx-owner/controls-new
python -u -X utf8 -B tools/network/tcp_rx_acceptance.py --stage guest --output target/network-tcp-rx-owner/guest-new
python -u -X utf8 -B tools/network/tcp_rx_acceptance.py --stage guest-control --output target/network-tcp-rx-owner/ack-control-new
```

来宾使用两个 QEMU 私有 hubport NIC，UART 只使用宿主 loopback。专用 C
fixture 通过 `ELARA_TCP_RX_PROBE` 替换原 `tcp_probe`，原 ELF 16 KiB 门、
原 parser、原启动验收及 Shell fixture 不变。不修改 Windows 网卡、DNS、
路由、防火墙、代理、服务、驱动或注册表。

证据应区分：严格编译成功、原生业务通过、摘门业务失败、真实双核 Ring3
启动、独立 wire 审计、集成并双远端核对。开发回执不是主线交付证明。

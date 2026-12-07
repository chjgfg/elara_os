# DHCP 强制 IPv4 失效后的原池退休与恢复

网络总账是 `../../../../docs/network.md`。本目录 `mod.rs` 管理传输描述符的
`Binding4`、IPv4 CIDR 同步及私有退休证明；核心家族代际和证明消费入口是
`../../engine/ipv4_tcp/mod.rs`，DHCP 应用门在 `../../engine/dhcp/mod.rs`。
用户描述的退休沿用 `../../../network_runtime/sockets/retirement/mod.rs`。
本说明是独立增量边界，不能替代中央网络覆盖矩阵。

## 缺陷与修复

原生产反例由真实 DHCP/TCP 握手驱动。租约到期或真实 NAK 后，旧 stream 的
send 仍返回 `Ok(10)`；实际旧报文被源地址门拒绝，未观察到旧连接重新出线。
同址候选租约随后仍被活动共享 TCP 池阻断，返回 `ApplyBlocked(TransportInUse)`。
不能把这个现象描述成已经证明旧 TCP 上线复活。

修复让 IPv4 binding 独立携带完整 InterfaceId、家族代际、源地址与前缀。
每次 forced loss 递增家族代际，耗尽后永久为 None；普通旧句柄在轮询前即拒绝，
同址重获不能匹配旧 binding。共享 TCP lease/IPv6 binding 不轮换。

调用顺序是原 Service advance/ingest 驱动失效，原 `Service::poll_tcp` 先用 typed
状态记录用户描述退休，原 `Pool::poll` 在任何 TCP timer、staged output 或 ingress
之前退休旧 IPv4 描述符，并关闭失效监听的未 accept 子连接。原 SocketSet、接口、
端口使用历史、缓冲、ServiceKey、Runtime 授权、计费和 IPv6 描述符继续使用。
只有原 Pool 确认没有活动 IPv4 描述符、IPv4 暂存帧和 IPv4 listener 后才能构造并
消费私有退休证明；核心再允许 `poll_dhcp` 应用已完成原 ARP 探测的候选。
新 IPv4 connect/listen 在原 reservation 上发布新 socket generation 和家族 binding。

accepted stream 的用户引用及缓冲保留到最后 close；轮询不会替调用者消费引用。
原有效租约的普通换址继续 `TransportInUse`；丢失时已挂起的旧 Pool 仍拒绝 resume。
foreign/stale identity、LinkDown 等异常继续上抛，不能伪装 typed 撤销。

## 证据范围

可执行入口 `../../../../tools/network/tcp_ipv4_retirement_acceptance.py` 提供
严格 no_std、原 shared harness 全量回归、逐项严格编译成功后的指定业务摘门、
根库 Clippy、格式和源码冻结验证。当前主线的正式汇总入口为 `../../../../tools/network/tcp_dhcp_recovery_mainline.py`，
回执与能力边界统一见中央网络账本。

进程内真实双栈测试覆盖 expiry、NAK、stop 同址重获和 expiry 换址；原 IPv6
连接贯穿失效及新 TCP4 握手保持双向二进制传输；另外核对监听 backlog/accepted
缓冲、多引用最后 close、同址旧 DNS identity 不复活、代际耗尽和完整身份错误。

本 native 证据不等于真实来宾、NIC/DMA 退休、对端确认或公网验收。真实 TCP4
来宾恢复及摘退休门的指定失败需另有回执，不能用 UDP 来宾替代。所有工作只在
测试协议栈及 QEMU 私有网络内进行，Windows 网络配置改动为零。

## 当前主线的真实 TCP4 来宾交付门

主线另有独立 Ring3 程序 net_tcp_recovery 与原 netd，验收入口为
`../../../../tools/network/tcp_dhcp_recovery_acceptance.py`。四场景为
NAK/expiry各自的同址、换址恢复；实际TCP双向payload后保留旧handle，
失效和恢复后旧send/receive/shutdown/quiescence均须BadHandle（原TCP用户ABI），新流必须实际完成
握手、双向payload、双向FIN和最终ACK。原deferred Pool只首次附着一次，
其后不重建池、Service或Runtime。第五次真实单门对照必须严格构建成功后
命中应用206、Shell206而原完整内核33；原生六个新增对照各自保留，另严格运行两个既有IPv6退休兼容反例；共八个对照。

该门不声称真实Ring3 IPv6 sibling存活、DMA完成或公网可达；
IPv6保留仅使用上文进程内双栈证据。最终汇总回执必须证明原1027项
共享测试和五次来宾使用同一完整源码，再经独立只读重放后才允许交付。

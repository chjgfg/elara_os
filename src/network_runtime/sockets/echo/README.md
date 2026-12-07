# 有界 ICMPv4 Echo 与 ping 接线

实现入口为 [mod.rs](mod.rs)，配置生命周期为 [lifecycle/mod.rs](lifecycle/mod.rs)，普通与真实 Runtime/syscall49 组合测试为 [tests.rs](tests.rs)，真实 DHCP 解析组合为 [dhcp_tests.rs](dhcp_tests.rs)。权威能力状态归 [网络账本](../../../../docs/network.md)；本目录不将开发分支、原生编译或局部测试冒充已合主线的完整网络交付。

Echo 使用独立 Protocol/Policy 与 syscall49 family9，只能向已授权 IPv4 前缀发 Echo Request、读取精确 peer/identifier/sequence 的 Echo Reply；UDP/TCP grant 不授予此权限，也没有 raw socket。读写继续走原 Runtime 的用户拷贝、pin、对象/服务身份、预算与退出清退。实际发送沿原 Network 队列和 wire attribution；dup/fork 共用原描述符和当前持有者归属。IPv4 未分片、本地单播 Echo Reply 的 RX reader 归属见 [rx/mod.rs](rx/mod.rs)，原 family9/Runtime 守卫见 [rx_tests.rs](rx_tests.rs)。它只读核对完整接口、binding、Waiting tuple、read/ref 与原 Runtime 的 live readable owner，实际 wire 收费仍由原 ingest/Runtime/IoShaper 完成；Wait 不消费原 NIC 帧，receive copyout 不重复收帧费。正式交付状态以网络账本和同源正式回执为准，不外推到其他 ICMP、IPv6 Echo、分片重组、多队列或网络 SMP。

## 配置撤销

打开时绑定完整原 InterfaceId，并捕获静态 InterfaceConfig 或完整已应用 DHCP Lease。候选租约、无地址、未到获得时间、到期和链路不可用均不能成为新 Echo 配置；是否有 DNS 服务器不影响合法 Echo。续租等待或候选受阻而旧 applied lease 仍有效时，继续使用旧绑定；新的 Lease 真正应用后，即使地址相同，也撤销旧描述符。

原 Service advance、DHCP start/poll/stop 和 ingest 的刷新点会检查全部有界描述符，send/receive 及普通、owned、fair egress 再次检查。失效状态为锁存的 Revoked，未完成清退有 Pending/Purged/Failed 三态；原队列、待收回复和 sent history 通过精确 identifier 清退，错误分支阻止该接口继续 handoff。设备已经接受的副本不能撤回。旧 handle 只返回 Stale，不因同址重得而复活；需要关闭后重新打开，新的 identifier 不复用旧值。

新增 DHCP 守卫先在旧实现运行：严格编译成功后，三个业务测试 exit101；其中 Stop→同址重得后旧回复错误地返回 Ok(8)，同址续租后旧排队 Echo 仍进入 backend。修复后同一行为守卫通过。中间出现的重复 authorize→Busy 属于测试夹具错误，已改为复用原 grant 重开，没有更改生产权限门或放宽断言。

## 可复现入口与边界

- [原生 SDK/命令 runner](../../../../tools/network/echo_acceptance.py)：12 项 SDK、26 项命令场景，4 个编译成功后触发指定业务断言的必要性反例，以及真正的用户态 ELF。
- [生命周期 runner](../../../../tools/network/echo_lifecycle_acceptance.py)：原根库编译、共享 no_std 严格编译、network/network_runtime/user_runtime 原生回归、9 个逐名新增守卫及全目标 Clippy；不启动来宾。
- [Ring3 runner](../../../../tools/network/echo_ring3_acceptance.py)：原完整双核用户内核、Shell、真实 ping ELF、VirtIO IRQ/DMA，允许/拒绝镜像各初启和重启。目标为 QEMU user 内部网关 10.0.2.2；验证完整 IPv4/ICMP 校验和、精确载荷、独立 identifier、socket wire 费用和最终引用/DMA 回收。内部网关成功不代表公网 ICMP 或百度/YouTube 可 ping。

命令仅为 /bin/ping -c 1 NAME，使用原 NSS，单次绝对 deadline；不支持连续次数、IPv6、raw ICMP 或自动服务监督。底层接收队列仍为接口级，因此每接口只允许一个 live Echo capability（dup/fork 共享它）；identifier 在同一启动生命周期内不复用，最多 65535 次新开，耗尽明确失败。它是当前有界安全策略，不是无限期可扩展的 ping 实现。所有容量、超时和失败分支保留实际费用，不增加 Network、Runtime 或默认 grant。

只有相应同源验收回执实际生成并独立复核后，才记录对应层通过。所有构建、镜像和回执写在项目 target；不改 Windows 网卡、DNS、路由、防火墙、代理、服务、驱动或注册表。

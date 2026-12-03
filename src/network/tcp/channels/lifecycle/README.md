# 原 TCP Pool 空闲挂起与重绑

本增量的源码入口为本目录 `mod.rs`；底层传输状态在 `../../lifecycle/mod.rs`，
接口与 TCP epoch 门在 `../../../engine/tcp_lifecycle/mod.rs`，
原 Runtime 的管理接线在 `../../../../network_runtime/sockets/tcp_lifecycle/mod.rs`。
`Service::attach_tcp_pool` 以包含挂起态的管理身份门接纳原 deferred 或 suspended Pool。
项目网络能力总账仍为 `../../../../../docs/network.md`；本说明仅记录此开发分支的局部增量。

`Pool::deferred` 在 DHCP 首次租约应用前持有原 `SocketStorage` 和调用者 RX/TX 缓冲，
不取得活跃 TCP 传输；`resume` 只读已经应用的配置，不把 Offer 或待应用 ACK 当作地址。
`suspend` / `resume` 保留原 Pool、SocketSet、缓冲、代际耗尽状态、端口使用历史与统计。
正常重绑成功时递增接口 TCP epoch，更新空闲 reservation 的 lease；旧 Channel、ListenerId
和 Egress 的 wire origin 不会获得新 epoch。普通 I/O 在挂起时返回显式状态错误。

仅当原 Pool 完全空闲时才允许转换。用户 stream/listener 引用（包括 dup/fork 的存活引用、
撤权 tombstone 和后端已退役但用户未关闭的 listener）、活跃或关闭未 release 的 channel、
listener 本体、pending backlog、暂存 TX、核心 TCP RX/TX 和 TCP 重组都会返回有类型的
`Lifecycle::Busy`。同一 Pool 的 IPv6 sibling 同样阻止 IPv4 转换；不以 `active == 0`
替代资源清退，也不丢帧换取空闲。原 Runtime、ServiceKey、累计预算、过滤与 wire 记账持续保留。

正常 DHCP 换址可先让原空闲 Pool 挂起，完成 candidate 应用，再用同一 Pool 恢复。
DHCP expiry、NAK 或 `stop_dhcp` 是强制丢失：只要接口已有非零 TCP epoch，接口就保留
`tcp_ipv4_lost`，包括丢失时已挂起的 Pool；新 DHCP client、同址重新 Bound、`tcp_close`
和普通配置应用都不会清除它。原 epoch 的 `resume` 返回 `LifecycleError::ConfigurationLost`，
附着状态下不能借 `suspend` 将其伪装成正常重绑。调用者应显式退出旧 Pool，按新配置独立
`Pool::open`；只有新 `tcp_open` 成功递增 epoch 后才清除标志。身份检查先于丢失检查，
旧 Pool 被新 epoch 取代后返回 `StaleTransport`。这里尚未实现强制丢失后的双族自动清退与恢复，
不声明新的用户 ABI、自动配置策略、对端确认、DMA 完成、Windows 网卡或公网能力。
同一 DHCP client 的 `last_loss` 是保留的历史记录，不能反过来毒化新 TCP epoch；
首次 TCP epoch 尚未产生时的 DHCP 丢失也不妨碍 deferred Pool 在有效租约应用后首次附着。

## 可执行验收与溯源

从当前工作树根目录运行：

```powershell
python -X utf8 -u tools/network/tcp_lifecycle_acceptance.py --quick
python -X utf8 -u tools/network/tcp_lifecycle_acceptance.py --receipt target/network-tcp-lifecycle/acceptance.json
```

正式入口冻结实际 Rust 源码、Cargo 锁及本说明的 SHA-256；运行 no_std 共享构建、共享完整测试、
根库 network/network_runtime/user_runtime 同身份回归、逐项编译成功后指定断言必须变红的摘门
对照、`rustfmt --check`、`git diff --check` 和 `cargo clippy --all-targets -- -D warnings`。
初始“没有挂起状态”业务红证据在 `target/network-tcp-lifecycle/red-baseline.json`；
真实 DORA stop/restart 后同址租约的两项业务红在 `loss-red-baseline.json`。正式 JSON 是当前
验收账本，包含命令、完整输出、执行身份、源码哈希与每项摘门结果，并做 JSON 往返验证。
`--quick --control <name>` 可定向复现单个对照；正式入口禁止只跑部分对照。

这些命令只运行宿主内存夹具和编译器，不创建宿主 socket、不修改 Windows 网络配置、
不运行 QEMU；局部验收不等于整个网络模块或 Ring3 DHCP 配置链路已经完成。

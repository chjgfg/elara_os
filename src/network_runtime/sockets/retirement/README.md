# TCP 用户描述的精确地址撤销收尾

本目录的权威入口是 `mod.rs`，真实 Service 定向测试入口是 `tests.rs`。
核心 pool 身份查询位于 `src/network/tcp/channels/mod.rs` 与
`src/network/tcp/channels/listeners/mod.rs`；自动验收入口是
`tools/network/tcp_retirement_acceptance.py`。中央网络覆盖矩阵由集成提交维护。

## 正常退休范围

仅把一个已核验完整 pool lease、slot、generation 的 TCP 描述所绑定的
**精确 `AddressId6` 已撤销**，识别为 `BindingState::AddressRevoked(id)`。
静态/自主地址都沿原绑定检查，preferred 到期但 valid 仍存活不算撤销。
相同地址字节的新 epoch 不会复活旧 stream、listener 或已排队报文。

foreign/stale pool、旧 channel/listener generation、LinkDown 等其他后端错误
仍按原错误上抛。2026-12-03 增补 `BindingState::Ipv4Revoked(Binding4)` 和
`Backend::Ipv4Retired`，只在完整原 Pool/channel/listener 身份通过后，将精确
IPv4 家族代际或源地址绑定失效识别为正常退休。其多引用、backlog 和最后 close
遵守下文同一契约，旧 DNS publication 在同址重获后仍失效。生产入口及独立验收见
`../../../network/tcp/ipv4/README.md`；此修订不表示 DHCP 到 HTTP 应用链已全部验收。

## 引用和缓冲区契约

Service 在原 `Pool.poll` 前核验仍 Live 的完整后端身份。被撤销的 listener
先关闭真实核心 listener，仅释放未 accept 的 backlog children；已 accept
的 stream 独立保留原缓冲区。随后才把 Service 后端状态标记为 Retired。

stream 的退休标记不消费任何用户引用，也不提前 `Pool.release`。原 pool
轮询移除 transport descriptor，但原 channel 和 caller buffers 仍由 Service
持有，最后一个 close 才释放。重复零工作量轮询不改变引用计数。Retired
描述不能再次读写或 accept；dup/fork/exec/exit 仍逐份关闭原引用。

最终 close 不再把任意 `StaleSocket` 当作正常退休并丢弃 Service 描述；只有
已核验并记录的退休状态走对应收尾。错误身份返回 BadHandle 并保留描述，
便于原拥有者处理，避免错误 lease 消耗别的描述。

## 测试和复现

定向快速验收：

```powershell
python -X utf8 -B -u tools/network/tcp_retirement_acceptance.py --quick
```

完整验收（默认回执已存在时须用 `--receipt` 指定新的 target 内文件）：

```powershell
python -X utf8 -B -u tools/network/tcp_retirement_acceptance.py
```

完整命令运行独立 no_std 编译、原 shared harness、根库 network、
network_runtime、user_runtime 三组身份对账、11 个必要性反例、all-targets
Clippy、局部 rustfmt、diff 检查、源码冻结与回执 JSON 往返验证。
反例只在内存中改变一处生产机制；必须先编译成功，再由指定业务断言红测。
编译失败、超时或其他测试失败不算反例通过。

13 个定向测试覆盖真实 Service、Runtime、syscall49、usercopy、dup/fork、
CLOEXEC/exec、退出、地址有效期、相同字节新 epoch、完整身份错误、最后
引用释放、两个客户端真实握手/accept backlog，以及 IPv4/静态 IPv6 的
真实二进制双向传输。`peer.rs` 是第二套进程内 Ethernet/TCP 栈，帧经过
原 Service ingest/transmit、原 IoOwner 和 Runtime 授权，不使用宿主 socket。
静态 link-local IPv6 流量使用 link-local 对端，保留原作用域路由门。

自主监听测试在正常授权 `open_listener6` 创建真实 Service 描述后，先关闭
其静态核心 listener，再用真实 `bind_listener6_address` 创建精确自主地址
listener，仅替换描述内真实 backend ID，不伪造用户句柄或引用。这验证
Service 收尾能力，**不代表自主监听用户 ABI 已接通**。

测试没有 NIC、QEMU、DMA 完成、宿主网络、外部网络访问或远端确认。
不能从这些进程内结果推断公网 IPv6 或整机外网能力。未修改 Windows
网卡、路由、DNS、代理、防火墙、服务、驱动或注册表。

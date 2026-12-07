# TCP Pool 挂接的显式失败所有权

入口为 [typed API](mod.rs)，原兼容 API 在 [Service](../mod.rs)，
实际测试在 [tests.rs](tests.rs)，复现入口为
[tcp_attachment_acceptance.py](../../../../tools/network/tcp_attachment_acceptance.py)。
本文件仅说明这一增量，不代替[系统网络总账](../../../../docs/network.md)。

Service::try_attach_tcp_pool(interface, pool) 返回 TcpAttachment：

- Attached：原 Pool 已移动到同一个 Service 的空槽。
- Rejected { pool, reason }：将原 Pool 归还调用者，携带 TcpAttachError；
  不关闭、不 poll、不发送、不改原 transport 或授权。

错误按原 attach 顺序细分为 Interface(Error)、Pool(TcpFailure)、
InterfaceMismatch { requested, actual }、AlreadyAttached { interface } 和 NoMemory。
完整 Network 实例／InterfaceId／transport epoch 继续由 Pool::interface_identity
及 Network 原门校验。管理身份允许原 deferred／suspended 存储合法挂接；
它不代表活动传输身份或用户权限，同槽或相同地址不能替代完整身份。

TcpAttachError::errno() 保留原映射：关闭 Pool 的 Closed 仍为 BadHandle，
接口错误按原 errno 映射，接口不匹配／重复挂接为 Invalid，满槽为 NoMemory。
旧 Service::attach_tcp_pool 签名不变，委托同一 typed 预检并保持失败消费 Pool
的旧语义。需恢复或重试的可信调用者须处理返回枚举；must_use 只是编译诊断，
没有新增自动 Drop 关闭行为。

拒绝仍归还原 Pool，保留原 buffer、channel／listener 身份、transport epoch、
队列和累计统计；foreign 或 stale 不被吞成 None 或 AlreadyRemoved。
调用者可把池交回原 Network 的 Service，或显式 shutdown；外来 Network 不能
关闭原池。旧 NIC 已发布副本的完成与回收继续由设备门负责。

原九项测试逐字保留，新增四项生命周期测试：

- deferred／suspended 挂接保留原 UDP 队列、egress candidate、Service key、grant、
  Runtime owner 及累计预算；73＋927 耗尽原 1000 预算，额外 1 被拒绝。
- 同地址 resume 获得新 epoch；旧 channel、listener、wire origin 仍失效。
- 已被 supersede 的 suspended epoch 不可复活；拒绝后当前池仍可合法恢复。
- foreign／无效接口拒绝 suspended 池后返回原存储，回原 Network 可重试。

旧 channel／listener 在 suspend 前已 release／close，不能据此声称活连接迁移。
这一批只增强已有生产门的 native 机制证据；生产 Rust 代码不变，没有新增
Ring3 场景、用户 ABI、默认 grant、Runtime、Pool 重建、DHCP／DNS 发布或裸机接线。

正式冻结后运行：

    python -B -X utf8 -u tools/network/tcp_attachment_acceptance.py --out-dir target/network-tcp-attachment-integrated-r1 --write-receipt docs/network-tcp-attachment-mainline-acceptance-2026-12-04.json

独立只读复验：

    python -B -X utf8 -u tools/network/tcp_attachment_acceptance.py --verify-receipt docs/network-tcp-attachment-mainline-acceptance-2026-12-04.json

runner 从不可变 Git blob 读取已提交的 1065 个测试身份，精确并入四项，要求完整
真实 harness 的 --list 与执行身份均为 1069；attachment 子集精确为 13。
十二个控制都在内存中展开完整同一 harness，以 -D warnings 编译成功后仅 exact
运行指定测试；要求 exit101、唯一失败身份、指定业务断言和 1068 filtered。
另外执行 network::／network_runtime::／user_runtime:: 三个 Cargo lib 前缀，
三项 no_std、原地 rustfmt --check、全目标 Clippy -D warnings 及 diff --check。

依赖取实际 Cargo JSON 唯一 smoltcp artifact，版本锁定 0.14.0，features 为六项
请求加 socket 的精确集合；每个关联 rlib 限定既有 D 盘 native cache 并记录 SHA。
普通及控制 harness 输入均记录 UTF-8 bytes／SHA，冻结 src／tests／tools 源码闭包
与本 README／网络总账；前后无漂移才写入不可覆盖、JSON 往返复验的正式回执。
verify 不建目录、不编译、不跑测试，重新生成身份与十二项变异输入，并读取校验
实际产物、Git 基线、缓存依赖和精确 tamper 拒绝 tag；--quick 不写正式回执。

正式 status 只可在这一批验收通过后为 milestone_passed，scope 固定
native_tcp_attachment_lifecycle_only；guest_boots、public_connections、
windows_network_changes 均为 0。该 runner 不启动 VM、不连公网、不改 Windows
网卡、DNS、路由、代理、防火墙、服务、驱动或注册表，不复用旧 VM 结果证明新能力。

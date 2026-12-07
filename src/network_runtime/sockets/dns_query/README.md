# Applied DHCP DNS 用户只读查询（开发层）

入口为 [mod.rs](mod.rs)，使用原 Service 的 `dns_snapshot`，只投影 `State.lease` 已应用配置；候选租约不构成 Ready。可信发布原门与撤销历史由 [dns_publication](../dns_publication/README.md) 负责。用户门为 [Runtime op9](../../../user_runtime/sockets/dns_query/mod.rs)，SDK 为 [dns_config.h](../../../user_runtime/sdk/net/dns_config/dns_config.h)。本目录不新增 grant 表、socket 权限、Runtime、Network 或用户时钟。

`authorize_query` 是唯一读取授权。display index 只能从该 PID 原 grant 找到完整 `InterfaceId`，并先通过原 Network 的实例及代际校验；即使相同 slot 已被重建也拒绝。fork/spawn 与退出继续复用原 Domain 的继承与清退。query grant 不隐含 DHCP control、UDP/TCP 或解析器发包权限。

Service 层还提供原子 `open_udp_dns`：它同时要求同一完整接口上的 UDP Policy、query grant 和完整 Exact applied publication，再按显式 DNS slot 及原 Policy 建立受 publication 锁定的 UDP description。Runtime syscall49 op10/op11 与用户态 C SDK 已接入；失效时锁存原因并撤销尚未 handoff 的数据报。边界、清退及当前 Service 测试见 [DNS-bound UDP 模块](../dns_binding/README.md)。

syscall49 op9 仍先走原 64 字节请求复制门，固定 128 字节输出先检查写权限、最多 pin 两页，随后复核原 provider 和原 Runtime/IoShaper 预算，再进入 provider。拒绝及等待不写用户输出；已准入失败保留 128 字节 reservation、completed=0；成功 completed=128。第二页 pin 失败只释放本次已成功的第一页，不释放既有 pin。

身份保留原 interface display index 和 Publisher/Network-instance/interface-generation/publication-generation 四元组，完整绑定 `InterfaceId` 的 slot/instance/generation。请求 word1 的低32位为本次选择 index、高32位为票据原 index；首次读取高32位及四元组均为0，Exact 两个 index 都必须1..4且四元组均非零，部分零 Invalid。即使两个已授权接口的 generation 恰好相同，跨 slot 票据仍为 Stale。原构造器从非零 atomic 计数或 `checked_add(1)` 产生身份，耗尽拒绝、不回绕。Publisher 是每个 Service 新建的发布身份，未扩大 `ServiceKey::raw` 可见性。token 是可复制比较值，不是授权或加密认证；伪造原始数字不能越过 query grant。

输出状态显式区分 `Ready`、`Unavailable`、`Blocked`、`Stale`、`ForeignService`。只有 Ready 带四元组、DNS、源地址和原绝对租约时间。其余状态的身份及配置段全零；Exact 失败不自动换用新 DNS。更新时间仍取原 `Service.now_ms`，读取不 poll DHCP、不驱动时钟。固定 ABI 的偏移、状态和 detail 编码以 SDK 头文件为唯一布局定义。

验收入口：

~~~powershell
python -X utf8 -B -u tools/network/dns_query_acceptance.py --out-dir target/network-dns-query
~~~

runner 使用 Cargo JSON 精确锁定 smoltcp 0.14.0 的原无 host features artifact，运行新增 provider/Runtime 门和全共享测试、no_std、全目标严格 Clippy、实际 C SDK native 检查及 16KiB 内 freestanding ELF 链接。Rust/SDK 摘门只驻内存，要求严格编译成功且指定业务测试转红；源码闭包哈希冻结，回执仅写 target 并做 JSON 往返比较。`--quick` 只作开发检查，不生成完整回执。

边界：尚未给 net_service 可信独立 PID 启动/监督、未自动装入 NSS/Resolver。单独 op9 查询返回的是快照，不能授予或撤销用户已经复制的数据；需要持续绑定的 UDP 必须使用 op10/11，Service 会在发送、接收和 egress handoff 时复核原 publication 并撤销未 handoff 的旧报文。已交付答复和已 handoff 帧无法撤回。上述查询 runner 的 native mocked syscall 和 ELF 链接不等于 Ring3、真实 NIC、wire 或 DNSSEC 认证；独立的 DHCP DNS Ring3 runner 已验证有限真实执行，详见 [适配器证据与边界](../../../user_runtime/sdk/net/dns_config/resolver/README.md)，网络整体仍 in_progress。历史正式 JSON 不在本开发层改写。

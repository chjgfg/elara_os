# DHCPv4 有界核心契约

本目录是实现细节与复现入口；模块覆盖状态仍以项目的 docs/network.md 为单一账本。
这里没有宿主网络适配器操作，也不创建线程、时钟、随机数源、套接字或第二个 Runtime。

## 实际入口

- InterfaceConfig::ethernet_unconfigured(mac, mtu) 创建 IPv4 禁用的 Ethernet 接口；MTU 至少 576。
- 原 Network 的 start_dhcp、poll_dhcp、dhcp_status、stop_dhcp 管理同一个接口实例及代际。
- 原 network_runtime::sockets::Service 有同名可信核心入口。其 advance 通过原网络时间门撤销到期租约。
- 调用者提供单调毫秒、非零 transaction ID、初始延迟及有界重试配置；调用者负责部署时的熵与调度。
- 输入依旧走原 Session/Network 接收预算及 ingress filter；输出依旧走原共享四槽队列、egress filter、Runtime/IoShaper 和原后端所有权门。

DISCOVER → OFFER → REQUEST → ACK → ARP 候选地址探测 → Bound 后，原 UDP API 可以使用获得的 IPv4 地址与默认路由，实际完整帧往返有测试。
OFFER 只记录候选服务器与地址，不能配置接口；ACK 要匹配 transaction ID、chaddr、选定服务器及地址。
续租经原单播/ARP 路径，T2 经受限广播重绑定；两者都不借普通用户 UDP/68 冒充控制流。

ARP 等待只在原后端接受探测后、下一次显式 poll 的时钟上启动。排队年龄、预算不足、后端拒绝或背压都不能完成探测。
这里的接受表示原后端接管所有权，不是物理发送完成证明。首增量是一次候选探测，不声称实现完整 RFC 5227 的多次随机探测、公告及持续地址防御。
候选冲突发送 DECLINE 并退避；被 filter 清退的探测必须重新入队及提交。

## 配置与撤销边界

地址、前缀、DHCP 自有默认路由和 DNS 候选只在完整校验及容量预检后一次应用。
路由满、静态路由网关将失效、地址冲突等返回显式 ApplyBlocked，不留下半个配置。
手工路由不被窃取；外部显式删掉 DHCP 路由后，后来新增的同值手工路由也不归 DHCP 所有。
候选验证用独立枚举区分同配置续租、尚待探测的新配置及已经完成探测的新配置。新配置因路由满或活动 TCP 暂停应用时，仍持续经原 ingress filter/预算接收候选冲突，冲突后进入 DECLINE，资源释放不能令它重新绑定。
链路断开会作废新配置的探测证明；恢复后必须重新完成原后端提交和完整等待。同址同前缀续租的 ApplyBlocked 不冒充新地址探测，不因此新增持续地址防御能力。

修订记录：首增量把 ApplyBlocked 当成单纯容量状态，仅在 Probing 监听冲突；交叉审查用实际 ARP 证明阻塞期间冲突会被忽略。本次在保留首提交与旧回执的基础上收紧候选提交边界，并增加对应回归及摘门。

本增量没有同步 smoltcp 中已缓存的 IPv4 配置：活动 TCP transport 阻止新 IPv4/前缀应用，返回 ApplyBlocked(TransportInUse)。
同址同前缀续租允许保留 TCP transport 和 UDP 能力，不通过删除接口或重建 Runtime 绕过限制。

NAK、到期和停止会禁用 IPv4，撤销旧 UDP4 句柄、旧 IPv4 出站/入站队列、IPv4 邻居、重组、ICMP 历史及延迟错误，并移除 DHCP 自有路由。
同接口的 IPv6 身份、DAD 状态、UDP6 能力与 IPv6 帧继续保留。已交给后端的副本仍按原 DMA/完成契约处理，不能靠清空核心队列声称已经撤回物理发送。
所有时间判断都使用调用者提供的单调时间，不会隐式读取 Windows 时钟。

## 明确未覆盖

这是可信内部配置核心，还不是用户态网络配置服务或 Ring3 管理权限接口；未提供租约持久化、系统 NSS/DNS 自动配置或宿主网络配置。
租约仅保存最多两个 DNS 服务器候选，不能据此报告系统解析器已切换。
不支持 relay、option overload/拼接、多路由器列表、超过两个 DNS 地址、无限租期、DHCP 认证、系统熵或指数随机退避。
非法关键 option 的长度/重复、坏校验和、非连续掩码、离链路网关、非法 T1/T2、整数溢出均不能改变配置。

## 复现

在项目工作区运行：

    cargo test --offline --locked --lib dhcp --target-dir target/network-dhcp -- --test-threads=1 --nocapture
    python -X utf8 -B -u tools/network/dhcp_acceptance.py --dep-dir target/network-dhcp/debug/deps --out-dir target/network-dhcp-conflict
    cargo clippy --offline --locked --lib --tests --target-dir target/network-dhcp -- -D warnings

验收脚本独立编译原 no_std + forbid(unsafe_code) 网络边界，执行全部原网络测试与本目录命名专项，并在内存中摘掉十个生产门，要求准确命中各自断言。
变异源码只经 stdin 交给 rustc，原源码不改动；新构建与可往返导入 JSON 回执留在本次 --out-dir，已有回执拒绝覆盖，再次验收须选择新的 target 子目录。
测试仅使用私有内存帧夹具，不访问公网、不修改 Windows 网卡、路由、DNS、代理、防火墙、服务、驱动或注册表。

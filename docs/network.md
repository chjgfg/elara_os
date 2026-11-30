# 网络子系统能力与验收账本

## 状态、入口与唯一权威

2026-11-30，从 main 的 aef747a5083e6d7d937dc525048d463f167adb8c 创建独立 worktree，在 codex/network-stack 开发。当前已实现范围为**进程内的有界 Ethernet/ARP/IPv4/ICMP/UDP 基础协议核心、可信后端同步发送交接、接口级无状态过滤及自有UDP上的DNS客户端**。用户已授权继续补齐完整网络子系统；整体仍为 in_progress，完整范围和当前缺项统一列在下方覆盖矩阵，不把局部验收冒充整个模块完成。

本文件是该模块能力和边界的唯一账本。入口为 [mod.rs](../src/network/mod.rs)，运行程序为 [harness.rs](../src/network/harness.rs)，同源验收为 [acceptance.py](../tools/network/acceptance.py)，正式结果见 [JSON 回执](network-acceptance-2026-11-30.json)。[README](../README.md)只维护摘要和入口，不维护第二份能力清单。

## 已实现的本轮范围

| 能力 | 实现与语义 |
|---|---|
| 接口 | 回环与 Ethernet 接口；地址/前缀/MTU 校验、link up/down、增删；ID 同时绑定 Network 实例、槽位与不回绕代际 |
| 资源 | 固定数组，核心无堆分配、无 unsafe、无 std；不创建任务、线程、宿主 socket、默认 Runtime 或后台计时器 |
| 报文 | Ethernet II 编解码，最短发送帧补到 60 字节；不含 FCS/preamble；输入检查目的 MAC 和单播源 MAC |
| ARP | Ethernet/IPv4 ARP，核对 sender MAC 与 Ethernet 源；只学习发往本地的有效请求及匹配未过期 pending 的回复；支持重试、绝对截止期和邻居到期 |
| IPv4 | 固定 20 字节头、总长/版本/TTL/头校验和/来源校验；本地单播目的过滤；发送 TTL=64、DF=1；拒绝分片、保留标志位与 options |
| 路由 | 接口绑定的 connected 路由和显式静态路由；最长前缀优先、同前缀较小 metric 优先；网关必须在链路内；不转发 IP 包 |
| ICMP | Echo Request/Reply，核对 ICMP 校验和、code、完整 payload、identifier 和 sequence；回复进入显式有界队列 |
| UDP | 固定接口/端口绑定、冲突拒绝、长度与伪首部校验和；生成非零校验和，计算值零编码为 0xffff；IPv4 接收允许 checksum=0、source port=0；支持空 datagram |
| 队列 | 接口发送、端点接收、Echo 接收均为有界 FIFO；满时返回显式错误；短输出缓冲不消费原 datagram |
| 包过滤 | 每接口16条顺序规则，首条匹配；入站/出站默认动作分别显式配置；Any、ARP、IPv4前缀/协议及UDP源/目的端口范围。所有自动回复复用出站门；替换策略清退禁止的旧帧，保留存活帧FIFO次序 |
| 时间 | 调用者传入单调毫秒，倒退和 deadline 加法溢出明确拒绝；ARP 重试由调用者再次调用驱动，无隐藏 worker |
| 计量 | 调用者持有同一 Budget，按入站/出站 frame 字节和包数扣减；畸形输入也扣入站成本；额度不足不出队、不增加 frame 计数 |
| 失效 | 删除接口清退对应 socket、route、邻居及队列；旧 ID 无效；link down 丢弃排队发送并记数、清空邻居，已收到的数据可继续读取 |

协议收发位于 [engine.rs](../src/network/engine.rs)，报文字段和校验位于 [wire.rs](../src/network/wire.rs)，资源和结果类型位于 [types.rs](../src/network/types.rs)，FIFO 位于 [queue.rs](../src/network/queue.rs)。外部只从 mod.rs 导出公共 API。

## 资源、成本与失败分支

- 同一 Network 最多 4 接口、8 UDP socket、8 显式路由；每接口 8 邻居；每发送/接收队列深度 4。
- MTU 上限 1500、Ethernet frame 上限 1514（不含 FCS）；接口可显式设 68..1500 的 MTU；最大 UDP/Echo payload 为 1472 字节并受接口 MTU 再约束。
- 所有缓冲和元数据内嵌于 Network；实际结构字节数由运行程序输出，不将静态容量上限当性能或硬件规模验收。按固定槽数扫描，报文复制成本为 O(frame bytes)，不会随运行时间积累隐藏列表。
- ARP 最多三次请求，最早间隔 1000 ms；首次请求起 3000 ms 为绝对截止期，调用延迟不能延长。Reachable 邻居有效期为 60000 ms。live 表满不驱逐其他 live 记录。
- SendOutcome::Resolving 明示 next_hop/retry_at/probes_sent，**不保留 payload**。调用者仍持有原始数据，在学习邻居后显式重试。成功入队和实际发出是不同阶段；Queued.bytes 是 IP 长度，链路 Budget 按包括 Ethernet padding 的真实 frame 长度扣减。
- take_transmit 只把 frame 所有权交给调用者，tx_frames/tx_bytes 统计该交接；不冒充硬件发送成功。transmit_with 在回调前检查接口和包/字节额度；后端返回 Backpressured 或 Rejected(E) 时保留队首、额度和统计，Accepted 才复用原出队计费路径，恰好提交一次。Accepted 仅表示可信后端已拥有副本，不是物理完成；回调不得在拒收时发布请求，不得在发布后 unwind，也不能将借用 slice 保留给异步 DMA。IRQ/DMA 完成仍待独立实现。
- RX 校验失败、非本地、未绑定端口、队列满均保持可观察结果。rx_rejected 包括错误和显式 Ignored；不是“成功交给应用”的计数。
- 本轮 Budget 是独立 API 的显式调用额度；**尚未接 Runtime 的 TaskKey/IoShaper/MemoryManager**，不宣称已计入任务共同预算。后续集成必须复用发起者 Runtime，禁止创建默认 Runtime 绕过预算。
- 本轮管理 API 在调用者内部可信域内使用；尚未提供用户权限门、跨进程 socket 能力继承或设备服务 ID 映射，不能外推为 OS 级网络隔离。

### 无状态过滤契约

- 类型与匹配在 [filter.rs](../src/network/filter.rs)，公共导出仍只走 mod.rs。Policy::new 显式给入站/出站默认动作；现有可信核心接口初建使用 Allow/Allow 保持原 API 语义，这不是面向用户的安全默认配置。Rule 按插入顺序首条匹配，不按前缀长短重新排序。Prefix 必须是0..32位的规范网络地址；PortRange 包含两端，0为真实端口值而非通配。端口条件当前只支持明确的UDP协议17，其他组合显式拒绝。
- 入站先由原 Budget 扣实际收到的帧字节/包额度，再校验可解析字段和过滤；Drop 返回 Ignored(Filtered)，不向 socket 投递、不学习 ARP、不自动回复。字节额度不足连规则计数也不执行。报文校验门复用原解析器，不因规则允许而绕过校验。
- 主动 IP 发送先检查出站规则，禁止目标不会产生 ARP 探测或 pending 邻居。所有真正排队的帧统一经过 enqueue 出站门，包括 ARP 探测、ARP 回复和 ICMP 自动回复。拒绝返回 Error::Filtered；ARP回复排队失败仍遵守原来的先排队后学习门。
- set_filter 在唯一 &mut Network 权威内替换整个策略，重置该策略计数，并在固定队列上至多检查QUEUE_DEPTH个旧帧：禁止帧立即清退并增加tx_discarded，允许帧保持FIFO。返回实际清退数量；不会按新规则重新发送已经交给可信后端的副本。接口删除销毁策略；down/up保留原策略，不能借重连恢复默认放行。实例/代际门与其他接口API相同。
- FilterStats 的 ingress_allowed/egress_allowed 是通过规则的接收/成功入队次数，不代表应用收到或网卡已发送；egress_dropped/drop_bytes 计排队时或策略替换时被禁止的真实帧，包含Ethernet padding。blocked_sends 单列在构造链路帧前被拒绝的IP发送尝试，不能相加成物理包数。rule_hits只计实际入站/入队及旧帧清退的规则命中，不重复累计IP发送预检。所有计数饱和，不增长日志或分配内存。
- 过滤仅覆盖当前实现的ARP/IPv4入出站链路，是无状态规则；尚无TCP、IPv6、转发、连接跟踪、NAT及用户配置权限门。后续协议和转发必须接同一策略权威，不能据本轮结果宣称这些路径已受保护。

### DNS 客户端与缓存契约

- 入口为 [dns/mod.rs](../src/network/dns/mod.rs)，编解码在 [dns/wire.rs](../src/network/dns/wire.rs)，失败路径与实报文测试在 [dns/tests.rs](../src/network/dns/tests.rs)。Resolver::open 在原 Network 绑定独占 UDP socket；begin/poll 仅走原 send_udp/receive_udp，全部真实帧仍经过原过滤、实例代际和收发 Budget。没有第二套 UDP 栈、宿主解析器或隐藏 Runtime；尚未获得 TaskKey/用户权限集成验收。
- 服务器数值地址/端口、临时源端口、超时、重试间隔、次数和缓存上限全部显式提供，不读取或修改 Windows DNS，也不在失败后切换公共服务器。Name 接口支持 ASCII 标签、大小写归一与单个尾点；非 ASCII/IDNA、搜索域、hosts/NSS、服务发现及 DNS 服务器配置权限尚待接入。
- 无分配固定容量：4个未消费查询、8个缓存键、每答案8个去重地址、512字节经典UDP DNS报文、32个资源记录、最多7跳CNAME及128步名字解码。超容量拒绝，不把截掉的地址集当完整答案。支持IN A/AAAA，AAAA只表示解码IPv6地址，不代表已经能够通过IPv6连接。未知IN记录按有界长度跳过，不把Additional胶水记录当查询答案。
- 应答须来自明确服务器的地址和端口，匹配原事务ID、问题名字、类型、类和响应标志；不匹配或畸形报文只计ignored，不能提前完成请求或填缓存。压缩指针必须指向消息头之后的更早位置；循环、前向指针、越界、截断、错误RDATA长度及尾随垃圾拒绝。CNAME按owner追链，顺序独立，限制循环/冲突；缺少最终答案的别名明确返回IncompleteAlias。
- 正缓存TTL取整条CNAME/地址链的最小值与本地上限；TTL为0或高位非法的值不缓存。负缓存区分NameError与NoData，仅相关后缀SOA存在时使用min(SOA TTL, MINIMUM, CNAME TTL, 本地上限)，无SOA则不缓存；过期键不返回旧值。并发同名结果替换同一个键，优先于较低空槽，防止旧长TTL结果复活。缓存失效/策略变更可显式clear_cache，当前不提供持久化缓存。
- 时间由调用者提供，回退/溢出明确报错；绝对查询期限不因重试或队列背压延长。poll给入总工作上限，另有固定4槽期限扫描；ARP Resolving不冒充DNS已发送，也不保存调用者之外的隐式载荷。TC返回TcpRequired，服务器RCODE错误明确返回，尚未实现TCP回退/EDNS/DNSSEC，不称完整现代DNS协议支持。
- 事务ID与临时端口必须由未来受信运行时的安全熵源提供；本层不内置可预测PRNG或默认固定ID。每Resolver用65536位图阻止本实例生命周期内ID复用；不能把它外推为跨新socket周期的全局不复用保证。运行程序的固定0x1234仅用于可复现夹具，不用于真实服务器。未获安全熵及用户权限验收之前，不对不可信网络宣称完整抗伪造保障。
- QueryId也校验Resolver实例和不回绕代际。cancel、超时和完成清退仍由本栈拥有的该事务UDP副本，其他查询FIFO保留；Network::close_udp统一清退该socket仍排队的UDP，避免端口复用后旧包继续发出。已交给后端的副本不能撤回，链路级共享ARP也不伪称可按DNS查询撤回。close释放socket并清空查询/缓存；接口已移除返回AlreadyRemoved，外来Network不能消费该Resolver所有权。调用者必须在所属Runtime退出门显式close，Drop不持有Network也不创建后台回收线程。
- 内联答案与结果枚举体积固定且按值返回；局部large_enum_variant豁免带有禁堆分配的原因，不通过Box把未计量分配藏入核心。内存上界和调用栈仍需在裸机集成时纳入原MemoryManager预算。

## Windows 安全边界

本轮只在本 worktree 写源码、文档及 target 构建产物。所有链路为进程内字节数组。验收脚本只启动 rustfmt、rustc、cargo 及自己构建的测试程序；不打开宿主网络 socket，不调用宿主 ping/ip/netsh，不改变网卡/IP/DNS/路由/代理/防火墙/服务/注册表，不安装 TAP、虚拟网卡或驱动。

既有文件系统 [network_fs.rs](../src/filesystem/network_fs.rs) 使用宿主 TCP，本轮没有替换或调用该传输，也没有将其计入自有协议栈结果。既有 user_runtime 的 socketpair 仍是本地流式 IPC。

## 复现与证据

在本 worktree 执行：

~~~powershell
python -X utf8 -u tools/network/acceptance.py --receipt docs/network-acceptance-2026-11-30.json
~~~

该命令依次执行限定文件格式检查、同源 no_std 严格编译、全部网络专项测试、独立运行程序、Python 独立编解码报文及压缩CNAME应答往返、30 项必要性对照、根库网络测试、全目标严格 Clippy 和默认宿主程序构建。首次编译仍取决于本机 Cargo 离线缓存；脚本不自行联网安装工具或依赖。

快速重跑已经构建的程序：

~~~powershell
target/network/network-demo.exe
~~~

程序的回环路径实际传递 IPv4/UDP 和 ICMP frame；两独立 Network 的虚拟链路实际交换 ARP 请求/响应、UDP 请求/响应、ICMP 请求/响应。Python 另按 struct/独立 checksum 生成含 NUL/非 ASCII payload 的输入，并逐字节核对 Rust 发出的 Ethernet/ARP/IPv4/UDP frame，避免只靠同一编解码实现互相证明。

必要性对照在内存中摘除一个生产校验，以 stdin 交给 rustc，原文件不改动；每项必须先编译成功，再在指定断言得到恰好一项测试失败。对照涵盖 IPv4/UDP/ICMP 校验和、分片门、实例、代际、字节/包额度、ARP sender 绑定、最长前缀、过期槽位归属、发送背压，以及驱动拒收保留、回调前额度门和接受后实际出队；新增过滤入站门、自动回复出站门、ARP前预检、旧队列清退、源前缀和目的端口匹配6项。编译失败或非预期 panic 不计对照成功。

DNS运行程序实际经本栈UDP查询/应答后再次命中缓存；Python独立构造CNAME加压缩A记录并逐字节核对Rust查询及最终canonical名字。新增8项摘门对照分别针对来源、事务ID、问题、缓存过期、压缩指针、负TTL、查询取消和统一UDP关闭清退；均要求编译成功后指定断言单独转红。

回执记录命令/退出码、对照结果、源码 SHA-256 和前后冻结；JSON 写出后重新解析并逐字段比较。专项与根库的网络测试是同一组测试，不重复累计为两倍覆盖。未运行整树历史功能回归，不借用旧模块验收数量。

## 完整网络范围与覆盖矩阵

范围来源为[模块总览第14章](operating-system-modules.md#14-网络子系统)及[命令账本4.4](ubuntu-style-commands.md#44-存储设备网络服务与维护)。总览标为可选的项目也登记在此，不用“可选”掩盖缺项。每项只有真实入口、失败路径、生命周期、预算和对应验收都成立才可改为已验收；下表不是兼容所有硬件及全部 RFC 扩展的承诺。

| 范围 | 当前实证与剩余工作 | 状态 |
|---|---|---|
| 物理、虚拟、回环接口 | 回环和进程内 Ethernet 已有；物理/虚拟网卡注册、收发与移除待接 | 部分实现 |
| 包缓冲与生命周期 | 固定帧/FIFO、实例代际、同步后端交接已有；DMA pin、完成/取消、设备复位待接 | 部分实现 |
| 收发队列、批处理与 CPU 分工 | 有界 FIFO/背压已有；批次上限、多 CPU 所有权和 IRQ 驱动待接 | 部分实现 |
| Ethernet 与其他链路封装 | Ethernet II 已有；VLAN 等封装仍未实现 | 部分实现 |
| ARP / IPv6 邻居发现 | ARP 重试/到期已有；ND/DAD/RA 待实现 | 部分实现 |
| IPv4 / IPv6 | IPv4 固定头本地单播已有；IPv6、分片重组、广播/多播及选项策略待实现 | 部分实现 |
| 路由与转发 | IPv4 静态最长前缀已有；IPv6 路由、转发与跳数/MTU 错误待实现 | 部分实现 |
| ICMP 控制与诊断 | IPv4 Echo 已有；完整错误关联、限速、PMTU 和 ICMPv6 待实现 | 部分实现 |
| TCP | 连接、可靠流、序号窗口、重传、流控/拥塞、关闭及攻击边界 | 未实现 |
| UDP | IPv4 数据报已有；IPv6、组播、Socket 生命周期集成待接 | 部分实现 |
| Socket / Runtime / Ring3 | 监听连接、能力/权限、原 TaskKey 和共享预算、用户拷贝、阻塞取消、退出清退及 ABI | 未实现 |
| 包过滤 | 已有有界规则、显式默认动作、当前ARP/IPv4入出站、计数与旧队列清退；转发/其他协议和用户配置权限待接 | 部分实现 |
| 连接跟踪 / NAT | 元组/代际、超时回收、地址/端口转换和校验和 | 未实现 |
| QoS / 整形 | 网络链路与原 IoShaper 的预算归属、优先级和排队策略 | 未接入 |
| 网桥 / 虚拟接口 / 隔离视图 | 有界转发表、环路/广播边界、接口路由端口可见域 | 未实现 |
| 隧道 / 特定加密协议 | 封装、MTU、端点授权、密钥/重放及断线回收 | 未实现 |
| DHCP 客户端 | 请求/租期/续租/回退、服务器来源与原配置原子更新 | 未实现 |
| 网络配置服务 | 受权查询/修改分离、地址冲突、接口变化与回滚 | 未实现 |
| DNS / 缓存 / 策略 | 自有UDP客户端、A/AAAA/CNAME、有界解析、来源/事务/问题核对、正负TTL、超时重试已有；TCP回退、EDNS/DNSSEC、系统熵/配置权限、NSS待接 | 部分实现 |
| 无线管理 / 认证 | 驱动能力、扫描连接状态机、凭据授权与失败恢复 | 未实现 |
| VPN 管理 | 隧道及密钥生命周期、显式路由策略与断线恢复 | 未实现 |
| TLS / 证书库 | 可信随机、握手、主机名/证书/时间验证及密钥清退 | 未实现 |
| HTTP 等应用协议 | 基于自有 TCP/Socket 的有界解析和请求/响应，TLS 分别验收 | 未实现 |
| Shell / 网络诊断 | ip addr/link/route、ping、ss、getent、curl 及受权抓包，不能转调宿主工具 | 未接入 |

## 后续连续接入顺序

1. 设备会话提供稳定网卡接口后，单独接收发和 IRQ/DMA 完成路径；本模块不提前修改设备框架或 user_runtime 的裸机入口。
2. Runtime 集成 TaskKey、I/O 授权、阻塞/取消、进程退出清退和 socket ABI；需独立 Ring3 与真实后端验收。
3. Shell 会话接查询与诊断命令；本轮不增加 ip/ping 等交互命令，不把宿主命令结果当自有协议结果。
4. TCP连接/可靠传输、IPv6、IP分片重组、IP forwarding、完整ICMP错误、广播/多播、DHCP、DNS剩余项、TLS、真实网卡和Linux执行均属于用户已授权的连续补齐范围，按矩阵依赖逐项实施和验收，不再用“另行立项”排除缺项。

本阶段拒绝分片且没有全部 ICMP 错误行为，不宣称完整 RFC 1122 host 合规，更不宣称网络子系统整体 complete。ARP 的来源一致性和 pending 门不能抵抗链路上的主动伪造者，不是密码学认证。

## 规范溯源与修订

字段与语义核对使用 IETF 原始规范：RFC 791（IPv4）、RFC 792（ICMP）、RFC 768（UDP checksum 及零值语义）、RFC 826（ARP）、RFC 1071（checksum 算法）和 RFC 1122（主机行为边界）。官方正文入口为 https://www.rfc-editor.org/rfc/rfc791 ，其他编号按同一入口替换；规范范围大于本轮实现，以上能力表和未实现项优先界定本模块。

| 日期 | 修订与实证 |
|---|---|
| 2026-11-30 | 在过滤463aa95基础上接自有UDP上的有界DNS及统一UDP清退。26项DNS测试加原62项为88项；30项必要性对照、独立压缩应答往返及正式冻结以当前JSON回执为准。旧“另行立项”改判为已授权连续范围；DNS的TCP回退、现代扩展与系统权限未验收。 |
| 2026-11-30 | 过滤里程碑463aa95已合main并推Gitee/GitHub，两个远端main均经ls-remote核对；该轮62项及22项必要性对照为历史实证，不冒充后续源码的全量冻结结果。 |
| 2026-11-30 | 用户授权直接补齐网络模块；新增完整覆盖矩阵。同步发送门候选先通过内存同源 48 项测试和16项必要性对照后落地；正式磁盘源码、Cargo 集成和冻结结果以本页 JSON 回执为准。旧41/13回执为前轮历史，不重复累计。 |
| 2026-11-30 | 首轮 35 项专项为 34 通过、1 失败：过期 ARP pending 槽位复用于另一地址时继承旧重试次数。读状态机后判定为引擎缺陷，按地址与有效期共同约束继承，未修改测试阈值；增加必要性对照锁定该门。最终结果以本页 JSON 回执为准。 |
| 2026-11-30 | 补验先在内存源码中复现显式直连静态路由被 ARP 来源门拒绝：断言得到 Packet(Source)，不是测试阈值问题。统一 on_link 判定为 connected 子网或本接口显式无网关路由，加入双栈 ARP/UDP 实测和第 13 项摘门对照；前轮冻结随源码变化失效，最终重新验收。 |

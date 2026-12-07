# ElaraOS · 星澜

[网络完整收尾执行计划](docs/network-completion-plan.md)：先完成必需 HTTPS 联网闭环，再逐项推进全部 11 类能力；每块独立合入 main、验收、交付双远端并按归属清理测试产物。当前完成状态以[网络唯一账本](docs/network.md)为准。

2026-12-05，当前在原 Network/Service/Runtime 和真实双 VirtIO 上接入 TCP6 Established data/纯 ACK 的 RX reader wire 费用归属，覆盖目标包括 creator/可读继承者、data/ACK 各一次真实预算 Wait/同帧 Retry、关闭前双向载荷和独立 ACK。本批状态须由正式回执、独立复验及双远端实核共同判定；十四次同源来宾启动、原生/机制对照、正式聚合和独立复验的入口与边界见[网络唯一账本](docs/network.md#tcp6-established-data纯-ack-的-rx-reader-归属2026-12-05正式验收门)。这不证明 TCP 其他状态、CPU 费用、公平接收、多队列/SMP、公网 IPv6 或完整网络模块完成。

2026-12-02，用户态显式EDNS0已接parser、one-shot resolver、四槽持久TCP流水线及固定NSS的独立native入口；统一同源集成、原NSS四次兼容启动与证据分级见[网络唯一账本](docs/network.md#用户态显式edns与原nss兼容集成2026-12-02)。原16KiB程序门不变；EDNS真实wire、DNSSEC及交互NSS仍待后续验收，只有正式回执与独立verify通过才认领本批交付。

2026-12-02，新增独立受权的用户态 `/bin/ip` 查询和 `/bin/netcfg dhcp` 管理，复用原 Network/Service、Runtime、用户页 pin 与 I/O 桶；未配置来宾网卡的真实 Shell/DHCP 获取、停止、再次获取及无授权镜像，由[网络唯一账本](docs/network.md#ring3-shell-ip与受权dhcp配置2026-12-02)中的同源入口独立验收。只有正式 JSON 为 milestone_passed 且独立 verify 通过才认领整机交付；租约常驻续期、NSS 自动发布及完整自动联网继续建设。

2026-12-02，用户态DNS新增调用者持有的四槽持久TCP流水线，同连接跨批复用、乱序响应归槽、绝对deadline、显式取消和关闭失败保留能力；78项native、8个必要性反例与允许/拒绝各初启重启的4次完整Ring3正式门见[网络唯一账本](docs/network.md#用户态dns持久连接与四槽流水线2026-12-02)。只有正式JSON及独立verify通过才认领该层交付；私有夹具不代表公网解析、EDNS、DNSSEC或NSS自动接线完成。

2026-12-02，DHCPv4可信核心新增有界请求、租约续租/重绑定与原子IPv4配置，候选ARP提交证明、阻塞时冲突及双族选择撤销沿原Network/Service资源门；811共享/10生产门反例及4次静态UDP4/UDP6兼容启动的正式入口、边界和回执条件见[网络唯一账本](docs/network.md#有界dhcpv4与原子ipv4租约配置2026-12-02)。尚不代表Ring3配置服务或自动联网，整个网络继续建设。

2026-12-02，新增显式装载的固定NSS用户库，沿原VFS读取来宾/etc三份配置并严格执行读取权限；双尾点原标签先校验，残缺配置不可使用。42边界/8必要性对照及允许/拒绝配置的4次完整Ring3正式门、真实执行证据与交互命令尚未接入的边界见[网络唯一账本](docs/network.md#用户态固定nss与原vfs配置权限2026-12-02)。仅正式JSON及独立verify通过才认领交付。

2026-12-02，用户态DNS新增显式UDP TC→独立授权TCP53回退，20项native/原8192边界、782共享、3项必要性对照与私有hub的4次完整Ring3启动通过；执行源码、完整wire、权限拒绝和历史回执保持见[网络唯一账本](docs/network.md#用户态dns显式tc到tcp回退2026-12-02)。持久/流水线TCP、NSS、EDNS/DNSSEC及完整七项继续推进。

2026-12-02，新增真实Ring3 Shell `/bin/getent hosts NAME` 与 `/bin/curl [-i] http://NAME/PATH`，沿原fork/exec继承显式网络授权，经原syscall49与VirtIO完成DNS/HTTP。SDK标准编译器内存ABI复用原el_mem*，原16KiB程序容量门保持。正式782共享、8次完整启动、无授权真镜像与独立wire复核的入口和准确限制见[网络唯一账本](docs/network.md#ring3-shell-getent与有限curl2026-12-02)；仅正式JSON及独立verify通过才认领本轮交付。ip/ping/ss、TLS及整个七项继续建设。

2026-12-02，新增独立Ring3父子进程双socket持续争用夹具，沿原网络ABI、Service DRR及真实NIC核对创建者/继承者完整TaskKey；控制IPC不搬网络载荷，并以保留创建者引用、实际FIFO两种镜像验证归属与公平判据。782共享、26次完整启动的正式条件、回执及RX/优先级/多队列/SMP边界见[网络唯一账本](docs/network.md#ring3父子进程持续争用与继承者wire费用2026-12-02)。本增量须正式JSON及独立verify通过才认领；整体七项和完整用户态NET继续建设。

2026-12-02，原SocketProbe默认接Service DRR字节公平发送，复用原Runtime、真实socket费用、四槽队列及VirtIO；新增原Ring3同接口双socket、20/1200字节载荷、真实ACK补包的持续争用验收，FIFO真实镜像必须被同一公平判据拒绝。782共享、18次完整启动目标、发送历史显式退休成本及准确验收范围见[网络唯一账本](docs/network.md#真实nic字节公平接线与ring3持续争用2026-12-02)。此18次门仅覆盖同进程两socket，多进程后续增量见顶部；RX归属、优先级、多队列/SMP仍待建设，整体七项与完整用户态NET未完成。

准确选帧里程碑快照（2026-12-02）：原四深度发送队列新增准确候选与非队头记录发送，保留同socket顺序及每报文分片cursor；旧候选/重放/接口代际在后端前拒绝，原Budget/history/DAD/过滤撤销共用同一提交门。767项共享测试、13项新必要性对照加原31项及12次原六协议Ring3回归见[网络唯一账本](docs/network.md#原队列准确选帧与分片提交核心2026-12-02)。该里程碑只完成选帧基础，后续Service字节公平入口见上节，真实NIC接线另验。

2026-12-02，网络原Service/VirtIO新增socket出站FIFO计费，准确保留双族socket、共享listener和实际accept进程归属，创建者关闭后由合法继承者承担原任务桶费用，控制流量显式分账；751项共享测试、31项必要性对照及12次原六协议Ring3启动的正式回执条件、复现入口与RX/公平排队/SMP边界统一见[网络唯一账本](docs/network.md#实际socket出站wire归属与分账2026-12-02)。整体网络与完整用户态NET仍在持续建设。

2026-12-01，时间V1交付时单列的两项宿主回归已修复：`cat`精确核对65537字节流式输出，已观察的合作式取消不再追加伪错误，原运行时空stderr与worker回收断言保持通过；九项取消边界守卫全部通过，完整库1467通过/0失败/4忽略。随后修复`accounting_cli`旧助手把拒绝诊断错误要求为空stderr的测试契约，15项accounting CLI现为15通过/0失败。相关受影响目标、Clippy与构建均通过，证据统一见[宿主回归账本](docs/shell-improvements.md#2026-12-01-宿主回归修复)。

时间V1交付快照（2026-12-01，9293583）：时间与日期管理 V1 已完成约定的独立模块范围验收：20项时间专项、16个命令进程场景、3组QEMU及6组摘门对照通过，默认构建和最终严格全目标Clippy成功；当时的全库及旧集成两项既存失败保留在历史回执中，后续修复见上方。能力、复现入口、正式回执及后续Shell/Ring3接入边界统一见[时间管理账本](docs/timekeeping.md)。

2026-12-07，init／系统服务管理完成最新 main 集成验收（1256 项策略，Windows/Linux 各 1196 项回归，4 次 SSE/AVX Ring3 启动及 11 项摘门对照）：真实 Ring3 init、两个独立服务、配置依赖、代际就绪、全域回收、自动重启与崩溃抑制、逆依赖关停及持久启动身份。Windows、Linux、SSE、AVX 及摘门对照均按源码摘要绑定；宿主策略测试不代替用户态服务实跑，不外推为 systemd/POSIX 或完整 ACPI 关机。当前实现、可执行命令、容量成本及正式验收/Git收口状态只以[服务管理账本](docs/service-manager.md)为准。

2026-12-01，Shell四项改进及追加收口已集成main的ed98d2c基线，源码范围为558文件。实现、容量边界及当前验收状态统一见[Shell改进账本](docs/shell-improvements.md)，本次同源证据见[12月1日回执](docs/shell-improvements-acceptance-2026-12-01.json)。与网络模块的并行开发使用独立worktree，共享main更新及Gitee/GitHub推送按双方协调的窗口串行进行；网络尚未提交的TCP用户态接线不纳入本次Shell回执。

历史快照2026-11-30：Shell四项改进及追加收口已写入独立分支并完成当前受影响范围验收：Windows 283次测试执行全部通过、严格全目标Clippy零告警，宿主18项与Ring3初启/重启各18项共同用例及摘门反例均通过，430文件同源核对和正式JSON往返验证完成。实现包括双输出流式管道、会话退出释放、嵌套终端归还、Ring3基础编辑与stderr、授权后台spool及宿主补全。范围和容量以[Shell改进账本](docs/shell-improvements.md)及[revision2历史回执](docs/shell-improvements-acceptance-2026-11-30-revision2.json)为准；[首轮回执](docs/shell-improvements-acceptance-2026-11-30.json)只证明历史源码。该快照验收时尚未提交、合并或推送；当前集成状态以12月1日账本和Git记录为准。

2026-11-30，设备平台1～7扩展已完成32阶段同源验收：集成Ring3异步块读IRQ完成、MSI/MSI-X/共享INTx、多设备多队列、ACPI/ECAM/DT及USB/I²C/SPI、热插拔与有界S3、VT-d、AHCI/NVMe/E1000/xHCI/Bochs驱动已有实际运行证据。[本轮正式回执](docs/device-platform-acceptance-2026-11-30.json)记录Windows/Linux各507项相关库测试、另37项Windows宿主集成、71次正例启动及19项摘门对照与1项SPI缺从设备对照通过。容量、费用、异步接入和未验边界统一见[设备账本当前节](docs/device-model.md#当前平台扩展状态2026-11-30)；下述旧17阶段只背书原框架。

2026-11-30，设备模型、总线与驱动框架在独立目录 [src/device](src/device/mod.rs) 和分支 codex/device-model 开发。PCI发现/资源独占、代际生命周期、共享物理池DMA、现代VirtIO Block、既有ATA适配及原用户内核接入已完成既定x86-64/QEMU范围验收：[17阶段正式回执](docs/device-model-acceptance-2026-11-30.json)记录Windows/Linux各342项相关库测试、Windows宿主另37项、9次设备启动、12次用户内核启动及23项必要性对照全部通过。能力、成本、复现命令及未实现项统一见[设备账本](docs/device-model.md)；独立真实INTx与集成Polled分列，未将QEMU有限平台范围外推为全部硬件驱动完成。

2026-11-30，有界Ethernet/ARP/IPv4/ICMP/UDP/TCP与DNS核心已接独立QEMU内核的现代VirtIO网卡、轮询及共享PIC INTx完成门、真实DMA与复位回收，并补1500字节内IPv4分片收发/重组及原过滤、预算和撤销、有界ICMP错误通知/回复、Network内共享限速、重组超时原始引用及4槽ICMP待发/ARP重试、取消、撤销和绝对到期；现增32槽后端接受历史、ingest时固定的ICMP候选/歧义与原端点撤销，候选不当身份认证，不自动改PMTU/TCP。可执行入口、同源验收及资源边界见[网络账本](docs/network.md)。网络子系统整体仍in_progress，可信接口worker已可显式复用原TaskKey/共享IoShaper及原MemoryManager驱动真实NIC/DMA；统一用户内核已接真实设备向量分发并验证原始Ethernet/块设备共存，connected UDP4已接原Runtime能力、用户拷贝、阻塞唤醒和真实Ring3 fork/exec，connected UDP4历史见[Socket验收](tools/network/socket_acceptance.py)；外部缓冲可复用TCP通道及TCP4 Ring3 ABI已接原服务；共享监听端口、backlog和accept已由8f37ebe交付；后续增量在原8槽socket、队列、过滤和Budget上增加IPv6地址族及::1 UDP回环，IPv6历史状态与588项/77次完整门见[网络唯一账本](docs/network.md#ipv6-共享资源与回环-udp2026-12-01)及[IPv6回环验收](tools/network/ipv6_acceptance.py)，监听574项/77次为历史冻结基线；后续静态Ethernet UDP6、有限NS/NA与单地址DAD在原共享池接线，当前643项/70项摘门及实际回执条件见[唯一账本](docs/network.md)；当前connected UDP6已接原Service/syscall49与C SDK，共用原8槽并独立授权，660项共享/23项指定对照已由d4ae2a9交付；真实UDP6 Ring3、两VirtIO上的DAD/ND与5个双向数据报开发双启动已通过，16次完整门及实际回执条件见[唯一账本顶部](docs/network.md)；静态TCP6核心/可复用Pool增量已接原4槽及双族清退，675项/8次原场景回归完整门和实际回执条件见同一账本顶部；TCP6原Runtime/syscall49/C SDK的695项/26项摘门已由1e9d8ba交付；真实TCP6 Ring3已通过两次开发启动，新增公共read/write与IPC对象号隔离守卫，696项共享/18次启动完整门及正式回执条件见同一账本顶部；TCP6共享backlog核心新增bind_listener6/accept6，702项/10次旧Ring3回归完整门及准确边界见同一账本顶部；现进一步接原Runtime/ABI/SDK，719项与新旧54项编译后指定断言及50组SDK编码完整门见顶部；真实IPv6共享backlog Ring3已接两条连接及最后listener关闭后512/384字节传输，719项与20次完整启动的正式条件和原OOM判据修订见同一账本顶部；原队列Egress来源现提供双族tuple、socket代际、TCP epoch及每分片真实帧成本的只读观察，729项/12次原Ring3回归完整门及准确边界见同一账本顶部；Runtime现可按真实网络引用选择创建者/存活继承者，739项及12次原Ring3回归完整门条件见同一账本顶部；该739项历史阶段尚未接实际wire收费；当前已完成原Service/VirtIO的socket出站收费与控制分账，RX仍worker，公平排队、多队列/SMP与Shell网络命令仍待接；RA/完整NUD仍待接；IPv6公网未验收；最小用户态NET已在真实Ring3访问百度HTTP并收到YouTube的HTTPS跳转，594项/10次正式门及准确边界见[网络账本顶部](docs/network.md#ring3-实际外网与用户态-net-基础2026-12-02)。原Rust DNS核心新增有界持久连接/4槽流水线，608项共享/10项必要性对照的正式门和用户库尚未集成的边界见[网络唯一账本](docs/network.md)；当前EDNS0核心增量、620项与14+10项对照的完整门及实际回执条件见同一账本顶部；DO不代表DNSSEC验签。HTTPS/TLS和完整七项仍待补；不修改Windows网络配置。TCP依赖使声明的最低Rust版本提升为1.91，本机实测1.92.0。

2026-11-30，“用户程序运行与系统调用”的六项剩余能力已完成并通过九阶段同源验收，在账本列明的Elara ABI与容量范围内为 **complete**：Ring3 IFUNC与构造/析构、独立dlopen/dlsym/dlclose组、Shell管道/重定向/作业控制、进程信号与pipe/socketpair，以及cwd/持久目录文件环境。共享策略229项、Windows/Linux各254项、Windows宿主集成另37项、AVX/SSE各初启及重启19场景、12项必要性对照全部通过。见[正式回执](docs/user-runtime-completion-acceptance-2026-11-30.json)、[单一能力账本](docs/user-runtime.md)与[复现入口](tools/user_runtime/completion.py)；历史回执仅证明各自快照。

历史基础版本 V3 位于独立模块 [src/user_runtime](src/user_runtime/mod.rs)：双核 Ring3、路径装载与 spawn/exec/fork、有界动态链接/RELRO/TLS、28调用 ABI、可取消阻塞 I/O/显式重启、内存运行库与 M:1 用户线程、有界持久 /data 和交互 Shell，含真实 Ring3 物理耗尽后的回收重试。历史九阶段结果见[V3正式回执](docs/user-runtime-completion-acceptance-2026-11-29.json)。

2026-11-29 异常投递补验已在 Bochs 的 SSE/AVX 两条路径实际观测 #XM(19/0) 与 #AC(17/0)，核对故障指令地址及操作码、异常后的正常进程和完整回收，并通过四项编译后反例；默认双核/NUMA路径的四次启动各16场景/exit33复验通过。能力与复现入口以[用户运行账本](docs/user-runtime.md)和[独立补充回执](docs/user-runtime-exception-acceptance-2026-11-29.json)为准；Bochs专项为单核32MiB，默认TCG仍保留后端未投递标记。M:1线程、有限链接器、有界数据卷与相邻模块边界保持明确。

内存管理扩展已完成冻结验收：在物理页/堆、VMA/缺页/COW/共享、授权文件映射和压缩优先压力路径上，接入 SMP/跨核 TLB、NUMA 分配与迁移、内存热插拔、显式 2 MiB 大页及真实磁盘 swap。Windows/Linux 各 109 项相关回归、双核双节点 24 组 x86-64 硬件场景及 26 个必要性反例通过；能力、容量和复现入口统一见[内存管理账本](docs/memory-management.md)与[扩展正式回执](docs/memory-extensions-acceptance-2026-11-29.json)。独立分支完成验收后交付主分支；默认 Shell 继续使用宿主内存。双核 Ring3 用户任务调度现由[用户运行模块](docs/user-runtime.md)提供；透明大页自动提升及 S4 休眠仍未实现。

任务运行时与资源调度新增独立的单核 x86-64 后端：IRQ 抢占、实时预算与截止期、硬件计时轮、传递优先级捐赠、统一受管物理页及 Jetsam、真实 ATA I/O 整形。当前能力、运行命令及最终验收状态统一见[内核后端账本](docs/task-runtime-kernel.md)；默认程序继续运行宿主 Shell，完整 OS 的其余模块按各自账本推进。

文件系统 V1 冻结快照（先于任务运行时V1）：Windows 整树1152通过、0失败、6忽略，全目标严格Clippy、默认构建、265文件前后冻结及默认程序额外双启动通过。文件系统第7/8项在该范围收口；完整 OS 仍有其他模块待实现。证据见[文件系统冻结验收](docs/filesystem.md#windows-fs78-full-acceptance-2026-11-28)。新增任务运行时源码的当前验证范围见[任务运行时V1](docs/task-lifecycle.md#task-runtime-v1-2026-11-29)和[内核后端](docs/task-runtime-kernel.md)，不外推旧快照的整树通过结论。

2026-11-28接续已推进到任务模块：普通任务ID的TERM/INT、真实worker join、终态wait和会话退休见[任务生命周期](docs/task-lifecycle.md)。文件系统本轮新增宿主水位/StorageFull单次恢复、Store工作集预留、显式数值TCP端点、跨根认证归档；命令、成本和Windows实测见[当前增量账本](docs/filesystem.md#filesystem-pressure-portable-2026-11-28)。当前新源码不继承下方历史Linux/VM回执的通过结论。

历史快照（先于本轮新增源码）：第9/10/11项Windows/Linux VM受影响范围验收完成：显式安全域、多池物理去重、KEK封套轮换、认证发现及数值loopback加密网络FS已实跑。Windows与Linux五核心组均31/0/1（1辅助忽略），新旧两CLI在两平台各1/0；严格全目标Clippy通过。六边界VM突然掉电6/6，7个boot_id互不重复，原子回执与幂等重试通过。宿主物理断电未验证，最新整树长回归依前序决定未重启。完整范围与证据见[第11项权威账本](docs/filesystem.md#linux-vm-acceptance-2026-11-28)。

第8项共享持久块、快照与live overlay已完成当前Windows冻结验收：最新整树1152/0/6、严格Clippy/build、默认程序双启动合并重开通过。实现成本与O(pool)边界保留；旧1084/2/3作为历史保留。当前结果统一见[最新权威账本](docs/filesystem.md#windows-fs78-full-acceptance-2026-11-28)，原实现见[共享卷记录](docs/filesystem.md#shared-live-store-2026-11-28)。

第7项统一空间与IO总账已完成当前Windows冻结验收：全根占用、原生allocation去重、跨进程持久十通道IO、旧FD真实data pin及受管镜像发现均通过；fsstat/full/io/pools双启动核对通过，265文件前后冻结。证据见[最新权威账本](docs/filesystem.md#windows-fs78-full-acceptance-2026-11-28)。

以下保留各历史增量的原快照证据，历史“未完成”描述不作为当前能力判定。

任务租约空间与统一查询已完成Windows受影响范围验收：fsstat tasks / fsstat registered 65536 4。任务活锁长度与已验证内容分列；仍不代表全私有协议或物理空间。314项相关回归、严格Clippy、默认构建及默认双进程烟测通过；活锁1条24字节的内容保持未验证。证据与剩余范围见[权威账本](docs/filesystem.md#accounting-task-and-registered-space-2026-11-27)。

第7项接续（2026-11-27）：fsstat leases / accounting_with_open_lease_controls_as已完成Windows受影响范围验收，只计已登记catalog和已验证owner，payload/witness用Unvalidated明确排除。308项相关回归、十处接线十一命令必要性、严格Clippy/默认build及默认双进程实跑通过；跨进程活租约夹具报告2条160字节。第7项整体仍in_progress，见[租约控制空间权威账本](docs/filesystem.md#accounting-open-lease-control-space-2026-11-27)。

第7项接续（2026-11-27）：root_grant_io根标记计量增量已完成Windows受影响范围验收，区分直接open和bootstrap入口，成功授权后冻结；263项相关回归、严格Clippy/默认build、九处接线十命令必要性与默认双进程实跑通过。新根读19/写19字节、已有根读38/写0字节。第7项整体仍in_progress，详见[根授权IO权威账本](docs/filesystem.md#accounting-root-grant-io-2026-11-27)。

第7项接续（2026-11-27）：显式fsstat transactions / accounting_with_transaction_controls_as的固定事务库控制空间增量已完成Windows受影响范围验收：233项相关回归、严格Clippy、默认build及双进程重开通过，3条56字节；七处接线八命令必要性对照已完成。第7项整体仍in_progress，后续项保持原序。详见[事务控制空间权威账本](docs/filesystem.md#accounting-transaction-control-space-2026-11-27)。

第7项当前增量（2026-11-27）：显式fsstat versions / accounting_with_application_versions_as的应用版本登记记录空间增量complete（Windows受影响范围），按access登记及ledger索引计ledger、archive owner/manifest/payload；17项核心、脚本及三进程CLI首验通过，十处接线十一命令必要性及原bytes恢复完成。225文件配对冻结66644五组去重219/0/0，严格全目标Clippy零告警、默认build、四整文件/五片段格式检查通过，前后摘要一致；默认程序独立双进程重开均报告7条/751字节，payload为2条/11字节。默认不增加版本空间采样，退役树只标被排除登记数，坏记录整份拒绝。第7项整体仍in_progress，详见[本轮权威口径](docs/filesystem.md#accounting-application-version-space-2026-11-27)。

第7项历史日志增量（2026-11-27）：显式策略的当前manifest日志空间增量complete（Windows受影响范围）：API及fsstat log已接，14项新核心、脚本逐字段和新CLI内部三进程通过；九处接线十命令必要性对照完成，三个生产文件原bytes恢复。223文件配对冻结15606五组203/0/0、严格全目标Clippy零告警、默认build及五整文件/五片段格式检查均通过，前后摘要一致；第7项整体仍in_progress。详见[日志空间权威口径](docs/filesystem.md#accounting-log-space-2026-11-27)。

第7项前轮增量（2026-11-27）：当前Host命名空间控制记录空间已接入fsstat：V1/V2活跃目录表及当前文件/目录身份marker，按协议记录数和逻辑字节分列；13项专项、三进程CLI和五处接线六命令必要性对照通过。221文件配对验收六组213/0/0，严格全目标Clippy零告警、默认build和格式检查通过，前后源码摘要一致；第7项整体仍in_progress。详见[空间口径与验收证据](docs/filesystem.md#accounting-namespace-control-space-2026-11-27)。

第7项历史lease增量：lease_io与image key计量增量已通过20项核心专项、三进程CLI及九处接线十路必要性对照；219文件配对冻结53885八组219/0/0、严格Clippy零告警、默认build及格式检查通过，前后摘要一致；详见[租约与密钥计量证据](docs/filesystem.md#accounting-lease-protocol-2026-11-26)。

第7项历史version增量：新增application_version_io，单列ledger与archive owner/manifest/payload直接读取；shared stage写入仍只计transaction_io，pending及namespace marker保持各自通道。16项核心专项、三进程CLI及四处接线必要性对照均已完成；217文件正式冻结71453严格Clippy零告警、七组相关回归178/0/0、默认build及格式检查通过，前后摘要一致，见[version计量证据与边界](docs/filesystem.md#accounting-application-versions-2026-11-26)。

第7项前轮增量：对象/目录owner marker的直接读取已并入catalog_io，owned stage marker读写归transaction_io，覆盖更新树校验及中断清退；hard link不虚构复制。23项核心专项及真实三进程CLI已通过，16路仅摘计量反例均精确转红并恢复；216文件配对冻结39964已完成：严格Clippy零告警、11组相关回归230/0/0、默认build及九文件格式检查通过，前后摘要一致。第7项整体仍进行中；archive/ledger由后续version通道增量扩展，230项不作为新能力证据，见[marker证据与边界](docs/filesystem.md#accounting-namespace-markers-2026-11-26)。此前[intent的206项冻结](docs/filesystem.md#accounting-operation-intents-2026-11-26)仅对应213文件旧快照。

> Rust 操作系统项目 · 完整操作系统模块说明

此前catalog增量：fsstat新增Host命名空间catalog直接IO通道，覆盖V1 files/access、V2 joint、迁移读取/比较及ownership store.owner直接传输，stage仍归transaction_io。9路必要性摘线均精确转红并恢复；Windows受影响冻结严格Clippy、183项相关回归、默认build及210文件配对摘要通过。第7项整体仍进行中，见[catalog证据与边界](docs/filesystem.md#accounting-namespace-catalog-2026-11-26)。

**进行中（2026-11-20）**：[应用安装事务](docs/filesystem.md#application-install-2026-11-18)已通过本机冻结验收；[应用更新/回滚](docs/filesystem.md#application-update-2026-11-19)已通过修后 Windows 本机冻结批次 `bbyykru8v`：严格 Clippy、默认构建、legacy 格式7/0、卸载与更新/回滚CLI专项通过，全目标串行回归 705/0，182 个 Rust/测试/Cargo 文件前后 SHA-256 一致。该结果不代表 Linux 原生或真实断电；自包含依赖管理及其余能力继续按文件系统账本顺序实施。

**接续（2026-11-26）**：后台应用完整脚本回归193/0已收口；自动缓存配额压力驱逐已接入写入源头，`cache policy PATH pressure`由管理员显式启用，旧缓存默认manual。该增量已通过Windows串行全目标测试（exit 0）、默认构建及197文件配对指纹冻结；[第7项统一空间/IO总账](docs/filesystem.md#accounting-2026-11-26)已接入Host载荷、块镜像Device、日志body/journal/metadata、共享事务、命名空间catalog、application version及lease九个明确scope事件IO通道和挂载页去重采样，并新增按载荷代去重的受管Host逻辑空间及同family旧FD保留空间；后续[Host命名空间控制记录空间](docs/filesystem.md#accounting-namespace-control-space-2026-11-27)已接入活跃目录表与当前身份marker，其他协议全空间仍未补齐；现已支持[显式镜像集合](docs/filesystem.md#accounting-block-images-2026-11-26)命令`fsstat blocks IMAGE...`，分列已验证槽、Clean空闲和恢复只读余量。显式镜像集合的213项为对应历史快照；此前[日志API载荷通道](docs/filesystem.md#accounting-log-body-2026-11-26)增量已通过严格Clippy、12组相关回归133/0/0、默认构建及207文件配对指纹，CLI三项内部11进程与独立默认程序两进程验证通过，非all-targets全量。文件系统整体未完成，物理空间、普通/私有协议全空间与全IO、其他family/进程旧代、跨进程持久IO和块池全局空间/驻留统计仍未实现；能力与证据以[单一账本](docs/filesystem.md#accounting-2026-11-26)为准。此前聚合配额754/0/0为对应历史源码的Windows本机冻结。

- 共享事务传输现新增独立的进程family计数；具体覆盖owner标记、恢复校验和私有协议字节暂存，且查询自身会增加门控读取，本机专项验收通过：严格全目标Clippy exit0、默认build exit0、93项去重相关回归通过，边界见[事务IO口径](docs/filesystem.md#accounting-shared-transactions-2026-11-26)。

## 文档信息与入口索引

- **原始问题**：一个完整的操作系统都有哪些模块？
- **整理日期**：2026-11-06。
- **内容来源**：本次对话中的操作系统模块说明，整理为项目文档；未进行外部规范逐条核验。
- **当前状态**：Rust 宿主命令行原型 v0.1.3，非独立内核或 OS 级安全沙箱。共同 Shell/脚本入口、流式管道、作用域作业、受管文件权限与生命周期已接入；文件系统新增内部 inode/VFS、链接、锁、镜像与伪文件系统。当前能力和验收唯一依据为[文件系统账本](docs/filesystem.md#internal-vfs-2026-11-14)，历史测试数量不代表当前源码已全绿。Ubuntu/Linux 原生及真实断电未测。
- **最新增量**：[自有块存储](docs/filesystem.md#block-store-2026-11-15)已贯通增量COW、有限缓存、碎片分配、只读恢复/修复及真实进程重启；[认证加密checkpoint](docs/filesystem.md#sealed-images-2026-11-15)核心/脚本/真实进程专项通过；[运行时去重与冻结overlay](docs/filesystem.md#dedup-overlay-2026-11-15)已接命令并通过专项。历史完整基线543项（331核心、182脚本、30其他；严格Clippy及默认构建通过）；[快照属性持久化](docs/filesystem.md#persistent-snapshot-2026-11-15)已通过专项、严格Clippy及默认构建；[跨内部挂载链接](docs/filesystem.md#cross-mount-links-2026-11-15)与[proc资源租约目录](docs/filesystem.md#proc-task-leases-2026-11-15)已通过专项及默认程序实跑；租约不是JobState或宿主PID。[真实作用域作业目录](docs/filesystem.md#proc-runtime-jobs-2026-11-15)及动态状态旧FD快照修复已通过83项相关测试、默认程序实跑和当时543项全量回归。[打开对象身份](docs/filesystem.md#opened-identity-2026-11-15)专项和默认程序实跑通过；[受管Host协作锁](docs/filesystem.md#host-locks-2026-11-15)V3出生协议、双见证身份及按冲突恢复27项专项通过，默认程序复测亦通过，全目标560项通过（346核心、183脚本、31其他），严格Clippy与默认构建通过。[Host目录项与硬链接](docs/filesystem.md#host-hardlinks-2026-11-15)已通过27项专项（含真实双进程）、严格Clippy、默认构建及默认程序独立重启实跑，迁移后573项全目标回归通过（358核心、183脚本、32其他）；上述560项为迁移前冻结证据。[Host虚拟符号链接与目录共用模型](docs/filesystem.md#host-symlinks-2026-11-15)已通过15项专项、严格Clippy、默认build和默认程序独立重启实跑，586项全目标回归通过（370核心、183脚本、33其他）。[Host覆盖rename](docs/filesystem.md#host-rename-2026-11-15)已通过37项相关测试、真实双进程、严格Clippy与默认build，596项全目标回归与默认程序独立双进程通过。后续[legacy任务及前台执行观察](docs/filesystem.md#proc-foreground-2026-11-15)专项与默认实跑通过，611项测试通过但冻结指纹验收失败；[Host cwd生命周期](docs/filesystem.md#host-cwd-2026-11-16)已通过620项全目标冻结回归（394核心、189脚本、37其他）、严格Clippy与默认程序双进程实跑。[跨后端解析与统一元数据](docs/filesystem.md#cross-backend-2026-11-16)627项全目标冻结回归及默认程序实跑通过；[Host持久联合账本](docs/filesystem.md#joint-catalog-2026-11-16)已接通root升级命令，17项专项及最新默认双进程通过；最新完整回归645通过/3个既有脚本时限守卫失败，FD目标5/5通过；不将专项通过称为全量通过。网络FS与live overlay未完成。不操作宿主磁盘、挂载或实际数据根。
- **权威入口**：本文件负责项目说明、实际实现状态与文档索引；详细通用模块说明以 [完整操作系统模块总览](docs/operating-system-modules.md) 为唯一权威正文。后续新增实现或文档时，应同步更新入口与状态，不将设计设想写成已实现功能。
- **范围说明**：本文描述通用操作系统的模块概览，不表示 ElaraOS 必须一次性实现所有模块。文末开发顺序是建议，不是已经确认或完成的里程碑。

详细文档：

- [init／系统服务管理](docs/service-manager.md)：真实用户 init 与受保护监督适配层、有界配置/依赖/生命周期、授权/后代/资源归属、单调退避及正式验收账本。

- [网络子系统实现与验收](docs/network.md)：安全 Rust、无堆分配的协议核心，回环/虚拟链路、静态路由、有界队列、ARP重试、可信后端发送交接、接口级包过滤、自有UDP/TCP上的有界DNS/TTL缓存与自动TCP回退、TCP可靠流/重传/窗口背压/FIN半关闭及缓冲复用；完整范围和逐项缺口统一见账本覆盖矩阵，整体继续开发。

- [内存管理实现与验收](docs/memory-management.md)：独立模块的物理页、堆、地址空间、缺页/COW、文件映射、压缩回收及 OOM；SMP/TLB、NUMA、热插拔、显式大页、磁盘 swap、宿主授权适配和同源验收记录。
- [完整操作系统模块总览](docs/operating-system-modules.md)：25 个主题章节，展开层次、子模块职责、依赖关系、四条典型协作路径与完整性边界，另附术语、官方核验入口和修订记录。
- [初始化后命令与模块开发对照](docs/ubuntu-style-commands.md)：按 Ubuntu 常见命令组织当前支持命令的实际用法、未支持语法、待实现命令与模块映射；其他会话先读当前能力与验收记录，再结合模块总览选择一个开发增量。
- [文件系统实现与验收](docs/filesystem.md)：单一能力/验收账本，含权限、归属、内部挂载、inode/链接、镜像持久化、恢复边界和后续层未完成项。
- [系统诊断、结构化事件、追踪、性能与崩溃取证](docs/diagnostics.md)：本分支新增的真实内核/Ring3诊断模块唯一能力账本；实现状态、权限与格式、运行/验收证据和限制均以该文档为准。
- [文件句柄命令](docs/file-descriptors.md)：`fd open/read/write/seek/stat/dup/sync/close` 等薄适配，SLOT:GEN 仅当前会话有效；共享脚本表、身份切换关闭能力、实际写入进度与 tests/ 验收。
- [Shell 脚本](docs/shell-scripting.md)：共同词法/AST/求值、常用语法、嵌套调用、并发流式阶段与typed fallback、作用域合作式作业、资源/身份边界及真实程序验收；FS能力只复用接口。
- [设计原则：无垃圾与流畅](docs/design-principles.md)：七条跨模块约束——系统目录只读、可写目录有所有者和生命周期、临时文件不留用户目录、应用自包含、任务 QoS 类别、配置是文件且变更是事务、不提供清理工具。**实现任何写入、任务或资源相关功能前必须先读**；已实现约束与待落实设计分开标注，不将目录分类视为完整生命周期管理。
- [模块总览 HTML 阅读视图](docs/operating-system-modules.html)：读取同目录 Markdown 正文，不另行维护第二份正文；直接从本地文件打开时可能受浏览器读取限制，本地阅读优先使用 Markdown。

阅读索引：

- [宿主命令行原型 v0.1.3](#宿主命令行原型-v013)：源码、数据根边界及当前阻塞状态。

1. 完整操作系统的边界。
2. 启动层。
3. 内核层。
4. I/O 层。
5. 用户态。
6. 交付与维护。
7. 一次文件读取的模块协作。
8. Rust 实现边界与建议开发顺序。
9. 修订记录。

## 宿主命令行原型 v0.1.3

**当前目标**：作为普通 Rust 程序在 Windows/Linux 终端运行，逐步实现操作系统模块。当前不是独立内核，也不是 OS 级安全沙箱。

### 运行方式

在项目目录执行：

```powershell
cargo run
```

Cargo 在项目 `target` 目录构建；程序启动后读取 `.env`，再初始化或校验虚拟根目录。虚拟根不存在时也能构建，运行时由 Rust 创建它。命令说明见[初始化后命令与模块开发对照](docs/ubuntu-style-commands.md)。

### 源码与配置入口

- [Cargo.toml](Cargo.toml)：Rust 工程与版本。
- [src/lib.rs](src/lib.rs)：真实程序与 `tests/` 共用的模块库入口，测试不复制业务实现。
- [src/main.rs](src/main.rs)：读取配置、调用模块库中的 Rust 初始化、进入命令行。
- [src/config.rs](src/config.rs)：集中配置。`ROOTFS_DEFAULTS` 保存系统默认目录布局、根标记文件名及内容；`Config` 严格解析 `.env`，没有缺省数据根或静默回退。
- [src/initialization.rs](src/initialization.rs)：固定目录能力内创建/补全；prepare_open 将根能力与初始化枚举结果一起返回。
- [src/filesystem/host_boundary.rs](src/filesystem/host_boundary.rs)：配置、初始化和打开共用的宿主根位置安全门。
- [tests/host_boundary_cli.rs](tests/host_boundary_cli.rs)：真实启动拒绝、根外哨兵和未知临时数据保留验收；当前完整408项中2/2通过（2.71s）。
- [default ACL 权威增量](docs/filesystem.md#default-acl-2026-11-09)：继承/出生权限事务、V1/V2兼容、命令与成本；15项库专项已通过；2项真实CLI已通过（35.03s），default ACL快照378/378通过。
- [目录setgid与sticky阻塞记录](docs/filesystem.md#directory-setgid-2026-11-09)：GID/子目录位继承专项及真实CLI通过；修订后完整390/390通过，旧388/390失败及原两秒判据保留；历史sticky审批阻塞保留；本轮已接入统一命名门，[当前sticky增量](docs/filesystem.md#sticky-2026-11-09)及见证补强408/408已验收，执行特殊位已由后续执行身份增量替代；当前 VFS 及剩余层见单一账本。
- [tests/filesystem/default_acl.rs](tests/filesystem/default_acl.rs)、[tests/default_acl_cli.rs](tests/default_acl_cli.rs)：对应不变量/故障/守卫对照与真实进程验收，不复用旧通过计数。
- [src/filesystem.rs](src/filesystem.rs)：数据根验证、受限路径、目录验证、只读列举，以及文件创建/读取/写入/追加/删除后端。
- [src/virtual_path.rs](src/virtual_path.rs)：虚拟命名空间内路径归一化与根上越界拒绝，Shell 与文件访问后端共用。
- [src/command_line.rs](src/command_line.rs)：旧独立单行分词器，保留纯函数测试；不再参与普通提示符分发，实际前端为 `src/script/interactive.rs`。
- [src/script/mod.rs](src/script/mod.rs)：选项与脚本入口；lexer/parser/runtime分离，常用语法、嵌套、显式流式/缓冲策略。
- [src/script/pipe.rs](src/script/pipe.rs)、[src/script/streaming.rs](src/script/streaming.rs)、[src/script/control.rs](src/script/control.rs)、[src/script/jobs.rs](src/script/jobs.rs)：有界背压、并发阶段、合作式ACK/取消、作用域join；不是宿主信号或内核调度。
- [src/script/shared.rs](src/script/shared.rs)、[tests/script/jobs.rs](tests/script/jobs.rs)、[tests/script/streaming.rs](tests/script/streaming.rs)、[tests/script/pipe.rs](tests/script/pipe.rs)：真实资源共享及逐功能验收，降级原因与实际消费可观察。
- [src/script/fd.rs](src/script/fd.rs)：FD 会话所有者与参数/权限薄适配，IO 和句柄业务由文件系统实现。
- [tests/script/fd.rs](tests/script/fd.rs)、[tests/fd_cli.rs](tests/fd_cli.rs)：模式/IO/代际/权限/报告功能测试与动态读取 token 的真实进程验收。
- [tests/script_language.rs](tests/script_language.rs)：按词法、语法、运行/模块、Shell 接入分组加载 `tests/script/`，全部调用实际模块库接口。
- [tests/script_cli.rs](tests/script_cli.rs)：真实程序运行脚本文件、语法检查、source 持久状态与错误恢复的验收，不使用当前 `.env` 指向的数据根。
- [src/tasks.rs](src/tasks.rs)：程序内部任务表，`sleep` 后台任务、状态与等待；与宿主进程无关。
- [src/task_runtime/mod.rs](src/task_runtime/mod.rs)：任务运行时与资源调度模块入口；已接五类 QoS、任务归属、共享 worker 名额、合作式 grant、有界就绪队列与交互席位保留，贯通 Shell、脚本、管道和同步应用，范围与验收见[任务运行时V1](docs/task-lifecycle.md#task-runtime-v1-2026-11-29)。
- [共享内核策略](src/task_runtime/policy/mod.rs)、[单核硬件后端](src/task_runtime/baremetal/main.rs)、[验收工具](tools/task_runtime/acceptance.py)：统一置于任务运行时模块内。独立内核使用实际硬件 IRQ、物理页和设备端口；宿主执行模型的边界见[能力账本](docs/task-runtime-kernel.md)。
- [src/users.rs](src/users.rs)：`/etc/passwd` 账户表与 `/etc/shadow` 加盐 SHA-256 密码；`root` 为唯一管理员；账户与宿主账户无关。
- [src/permissions.rs](src/permissions.rs)：访问规则；普通用户不可读 `/root`、`/var/log`、`/etc/shadow`，只可写自己的 home 与 `/tmp`；Windows 大小写别名不能绕过规则。
- [src/sha256.rs](src/sha256.rs)：无依赖的 SHA-256 实现，含 FIPS 测试向量。
- [src/terminal.rs](src/terminal.rs)：通过 `rpassword` 原生 Rust 接口隐藏密码输入，无辅助脚本/子进程；不可用时拒绝可见回退。EOF、空输入、跳过与确认不匹配分别处理。
- [tests/terminal_pty.rs](tests/terminal_pty.rs)：仅供测试的 Windows ConPTY 验收；检查密码不回显、普通输入回显恢复，以及密码不落入 shadow/日志明文。
- [src/logging.rs](src/logging.rs)：日志服务，保留 open/record/tail 接口；普通追加为 HostBuffered，轮转及跟进有显式凭据。
- [src/filesystem/log_store.rs](src/filesystem/log_store.rs)：受管日志 V2、正文/journal 上限、原子切代、服务写入门、有归属恢复；历史无归属日志不自动接管。
- [tests/filesystem/log_store.rs](tests/filesystem/log_store.rs)、[tests/logging_cli.rs](tests/logging_cli.rs)：故障与守卫对照、未知数据保留及双实际进程日志验收。
- [tests/filesystem_cli.rs](tests/filesystem_cli.rs)：mv/cp/stat/find/du 真实命令闭环、拒绝覆盖和宿主路径。
- [src/shell.rs](src/shell.rs)：维护虚拟目录、身份、认证UI与程序退出状态；普通命令走共同前端/runtime，不保留第二份文件/任务分发。
- [src/script/interactive.rs](src/script/interactive.rs)、[tests/script/interactive.rs](tests/script/interactive.rs)：共同前端、操作标识审计、session控制边界及提示符功能验收。
- [src/script/arithmetic.rs](src/script/arithmetic.rs)、[src/script/expansion.rs](src/script/expansion.rs)：检查算术与引用/命令/参数展开，解析深度显式贯穿；没有宿主eval。
- [src/script/globbing.rs](src/script/globbing.rs)、[src/script/pattern.rs](src/script/pattern.rs)：实际有界目录游标、授权glob与模式匹配。
- [tests/script/expansions.rs](tests/script/expansions.rs)、[tests/script/declarations.rs](tests/script/declarations.rs)、[tests/script/globbing.rs](tests/script/globbing.rs)、[tests/script/case.rs](tests/script/case.rs)：逐功能常用语法、数据预算与实际状态守卫。
- [tests/script/nested.rs](tests/script/nested.rs)：嵌套sh/source上下文、参数、输入和调用预算的功能守卫。
- [src/test_support.rs](src/test_support.rs)：测试夹具，仅在测试构建中编译，数据放在项目 `target/test-data`。
- [.env.example](.env.example)：机器相关运行配置示例；复制为本机`.env`后设置虚拟根位置，实际配置不随仓库发布。

### 已撤回的设计

- 已删除 `run.ps1`、`run.sh`、`scripts/init-data.ps1`、`scripts/init-data.sh`、`scripts/init_data.py`，以及空目录 `scripts/`、`.cargo/`。
- 已删除旧演示程序 `bin/elara-host.exe` 和空目录 `bin/`。
- 已删除顶层 `rootfs-layout.txt`、`rootfs-marker.txt`；其内容迁入 `src/config.rs`，值与原文件一致，现有 `D:/os/.elara-root` 继续被识别。
- 已删除项目 `.cargo/config.toml`（备份在 `target/repair-backups/`）。它曾把 Cargo 构建产物和缓存指向虚拟根，并因 `[env]` 中的 `CARGO_HOME` 使 Cargo 失败；构建产物不再写入虚拟根。
- 虚拟根布局不再包含 `var/build` 与 `var/cache/cargo`；`D:/os` 中此前生成的构建文件未自动清理。
- Rust 运行逻辑不生成项目 Cargo 配置，也不调用外部初始化脚本。

### 初始化与数据边界

宿主影响的九类允许范围、实际入口守卫和待运行验收统一见[宿主影响硬边界](docs/filesystem.md#host-impact-boundary-2026-11-09)。自有格式只操作普通镜像，内部挂载不操作宿主卷；这些后端仍未实现。

当前 `.env`：

```dotenv
ELARA_DATA_ROOT=D:/os
```

M 盘在当前机器上不存在；`D:/os` 是此前新建的专用目录，没有映射盘符或修改分区。

Rust 初始化只创建所选数据根本身，父目录必须已存在，不自动创建根外祖先目录；允许新目录或空目录；拒绝接管无项目标记的非空目录。已标记目录只补缺失目录，不覆盖已有文件。目录布局包括 Ubuntu 风格的 `root/tmp/usr/etc/var/home/boot/dev/proc/sys` 等，完整清单以 `src/config.rs` 中的 `ROOTFS_DEFAULTS` 为准。

- 运行时写入只用于配置的数据根及其初始化目录、标记。`.env` 是项目中的必要只读输入。
- `proc/sys/dev` 是项目数据目录，不挂载或映射宿主资源；`snap` 目录不表示实现了 Snap。
- `bin/lib/sbin` 为普通目录，不照搬宿主软链接。
- 不创建 `swapfile`、`lost+found` 或 `*.usr-is-merged`。
- 拒绝越界路径、宿主盘符路径、Windows 设备名、alternate data stream、宿主原生符号链接与 reparse point；受管虚拟链接是独立的inode元数据，不取消宿主边界。
- 不执行宿主命令，不改启动配置、注册表、服务、驱动、分区，不建立网络连接。
- **目录与能力句柄约束不等于 OS 级安全隔离**：路径替换保护、系统只读与事务恢复由文件系统模块实施；宿主原型仍不能限制恶意修改后的程序或宿主其他进程，不声称是完整 OS 安全沙箱。
- 运行时数据根与构建工具行为分开：Cargo 只负责项目 `target` 构建，不读取 `.env`；虚拟根只由运行中的 Rust 程序初始化。
- 项目中的旧 exe、空目录、过期测试夹具和零散 txt 已清理；`target/repair-backups/` 保留 Cargo 配置备份。

### 证据分级

- **历史已验证**：v0.1.2 的 Windows 检查、8 个数据根/配置测试、命令行实际运行及中文输入通过。
- **此前已核验**：五个外部脚本已撤回，Rust 初始化中自动写 Cargo 配置的逻辑已撤回。
- **2026-11-07 已验证**：`cargo test --offline` 中 73 个单元测试、1 个 Windows ConPTY 集成测试全部通过。原生终端测试确认两次密码输入不回显、普通命令输入回显恢复、退出码 0、shadow/日志无测试密码明文。输入流测试同时覆盖一次 Enter 跳过、确认前 EOF、不匹配不修改、拒绝权限操作不消费后续命令。细节见[命令账本 §8.1](docs/ubuntu-style-commands.md#81-原生-rust-密码输入与计数修正验收2026-11-07当前有效)。
- **此前全量快照（2026-11-08，190项）**：`cargo test --offline --target-dir target/script-build -- --test-threads=1` 已通过：133 个模块单元测试、54 个 `tests/script/` 功能测试、1 个 FD 真实进程、1 个脚本真实进程、1 个 ConPTY 测试，合计 190。`cargo clippy --offline --target-dir target/script-build --all-targets -- -D warnings` 通过。FD 14 项包含在 54 中，文件系统批次已包含在 133 内，不重复累计；详见[句柄命令专题](docs/file-descriptors.md)。旧 128 等保留为历史快照。
- **此前稳定全量（2026-11-08）**：`cargo test --offline --target-dir target/shell-build -- --test-threads=1 --nocapture`：169模块+145脚本+6实际进程/ConPTY，**320全过，exit0**；源码/测试前后一致。真实程序验证2MiB→2097152、作业暂停/恢复与取消130、退出7；流式/消费/取消必要性对照成立。**严格Clippy未过**：并行FS的ownership.rs/ownership_model.rs三处lint，未修改其业务/守卫或放宽门槛。五步限定功能的验收及剩余质量门见[脚本账本](docs/shell-scripting.md#9-已批准开发顺序)，FS状态仍由[文件系统账本](docs/filesystem.md)维护。275/236/190只作历史，不累计。
- **2026-11-09 受管句柄增量**：fd 已接账号/对象权限/归属绑定，并贯通跨命令读取与受管 cp/mv；七项既有 Clippy 告警等价修复。最新正式验收和并行/串行证据边界由[文件系统单一账本](docs/filesystem.md#owned-open-2026-11-09)维护；目录权限、umask、共享组/access ACL 和任务临时生命周期的最新实现/阻塞状态见[本轮文件系统账本](docs/filesystem.md#directory-access-task-2026-11-09)，未沿用332项通过结论。
- **未验证**：Ubuntu/Linux 原生运行、快速粘贴竞态、所有 Windows 终端宿主的兼容性；Windows ConPTY 结果不外推为所有终端都已验证。

## 1. 完整操作系统的边界

**完整操作系统不只是内核，而是“启动链路 + 内核 + 驱动 + 系统服务 + 用户环境 + 安装维护体系”。**

Linux 严格说是内核；一个 Linux 发行版把这些东西组合起来，才形成用户能安装、运行、维护的完整系统。嵌入式系统可以裁掉很多模块，桌面系统则通常需要更全面的功能。

这些是功能划分，不是固定的代码部署位置。宏内核通常把较多功能放在内核态；微内核可以将文件系统、驱动等放到用户态，通过 IPC 协作。

UEFI / BIOS 通常属于机器固件，不是必须自行实现的 OS 模块。GUI、动态链接器、包管理器也不是所有操作系统成立的必要条件。

## 2. 启动层：把机器带进操作系统

| 模块 | 负责什么 |
|---|---|
| 引导程序 bootloader | 加载内核，传递内存布局、启动参数等信息 |
| 内核入口与早期初始化 | 建立栈、准备 CPU 状态、初始化最早可用的日志输出 |
| 硬件发现 | 获取 CPU、内存、总线和设备信息，例如 ACPI、设备树 |
| 初始根文件系统 | 在正式磁盘和文件系统可用之前，提供必要的启动文件；不是所有系统都需要 |

可以利用现有固件和 bootloader，不必从机器通电后的第一条指令全部重写。

## 3. 内核层：管理资源、隔离程序

### 3.1 CPU 与中断管理

- CPU 初始化、特权级配置。
- 异常处理：缺页、非法指令、除零等。
- 硬件中断分发。
- 定时器。
- 多核启动、核间中断。

它负责回答：**CPU 遇到异常或设备发来信号时，该怎么处理？**

### 3.2 内存管理

| 子模块 | 作用 |
|---|---|
| 物理内存分配 | 管理实际 RAM 中哪些页空闲、哪些页已占用 |
| 虚拟内存与页表 | 将程序地址映射到物理内存，并控制访问权限 |
| 内核内存分配器 | 给内核对象分配内存 |
| 进程地址空间 | 隔离不同程序的代码与数据 |
| 内存映射 | 映射文件、共享内存、设备内存 |
| 内存压力处理 | 回收缓存、选择是否换页、处理内存不足 |

**“有个堆分配器”不等于“完成了内存管理”。** 进程隔离、缺页处理和回收策略往往更复杂。

换页并非必需功能，但内存耗尽时如何处理必须有明确策略。

### 3.3 进程、线程与调度

- 创建、退出、等待进程。
- 创建与管理线程。
- 保存和恢复执行上下文。
- 选择下一条运行的线程。
- 抢占、优先级、时间片。
- 多核负载分配与 CPU 亲和性。
- 阻塞、唤醒和等待队列。

它负责回答：**谁在什么时候使用哪一个 CPU？**

### 3.4 同步与进程间通信

- 原子操作、锁、信号量。
- 管道、消息队列。
- 共享内存。
- 本地 socket 或其他 IPC。
- 事件通知、信号或类似机制。

**调度解决“谁运行”，同步解决“如何不冲突”，IPC 解决“如何交换信息”。** 这三块关联很紧，但不是一回事。

### 3.5 系统调用与程序接口

用户程序不能直接随意操作硬件，需要受控入口：

- 打开、读写、关闭文件。
- 创建线程或进程。
- 分配、映射内存。
- 等待事件。
- 网络通信。
- 查询时间。

还要规定 **ABI**：参数怎么传、返回值怎么表示、寄存器如何使用、数据结构如何布局。

不一定要兼容 POSIX，但必须有自己的明确契约。

### 3.6 安全与资源控制

- 用户、身份、权限。
- 文件和设备访问控制。
- 用户态 / 内核态隔离。
- 系统调用参数校验。
- 资源配额、限制与记账。
- 随机数与必要的密码学基础设施。
- 沙箱、审计等扩展机制。

**安全不只是登录时检查密码。** 每一次跨越权限边界，都需要正确检查。

## 4. I/O 层：让软件真正使用硬件

### 4.1 设备与驱动框架

不只是写几个驱动，还要有统一的设备生命周期：

- 总线枚举与设备匹配。
- 驱动加载、初始化、卸载。
- 中断处理。
- DMA 与设备缓冲区管理。
- 热插拔、错误恢复。
- 设备资源与电源状态管理。

具体驱动包括：

| 类别 | 例子 |
|---|---|
| 基础设备 | 串口、定时器、中断控制器 |
| 存储 | NVMe、SATA、VirtIO block |
| 网络 | 网卡、VirtIO net |
| 输入 | 键盘、鼠标、触摸设备 |
| 显示 | framebuffer、GPU |
| 其他 | USB、音频、传感器 |

**真实硬件兼容性，是完整 OS 工作量的大头之一。** QEMU 中支持一种虚拟设备，与支持大量真实机器，差距很大。

驱动不一定支持动态加载；功能裁剪应明确，而不是将未实现功能默认为可用。

### 4.2 存储与文件系统

从下往上通常包括：

1. **块设备层**：读取和写入磁盘块。
2. **I/O 队列与缓存**：组织请求、缓存数据、控制写回。
3. **分区与卷管理**：识别分区，可能支持逻辑卷、加密卷。
4. **具体文件系统**：管理文件、目录、元数据和空闲空间。
5. **VFS 或类似抽象**：向应用提供统一接口。
6. **一致性与恢复**：处理掉电、写入中断、损坏检测。

存储引擎开发经验在这里很有用，但 **KV 引擎不直接等于文件系统**。文件系统还需要目录、文件偏移、权限、链接、挂载、打开句柄等语义；具体支持范围取决于系统设计。

### 4.3 网络子系统

- 网卡收发接口。
- 链路层、地址解析。
- IP、路由。
- TCP / UDP 等传输协议。
- socket 接口。
- 缓冲、拥塞控制、超时与重传。

DNS、DHCP、TLS 等功能常由用户态库或服务承担，**不必全部塞进内核**。

### 4.4 时间与电源管理

- 单调时钟、墙上时间。
- 定时器与超时。
- 休眠、唤醒。
- 关机、重启。
- CPU 空闲状态与频率控制。
- 电池、温度和相关设备管理。

这里尤其要区分：**测量经过了多久的时钟，不能随意使用会被校时修改的日历时间。**

## 5. 用户态：让系统能被使用

内核能运行用户程序后，还需要这些：

| 模块 | 负责什么 |
|---|---|
| 可执行文件加载 | 装载程序、建立初始地址空间和栈；可能由内核与用户态共同完成 |
| 运行库 | 为应用包装系统调用，提供常用基础功能 |
| 动态链接器 | 加载共享库、处理符号；全静态系统可以不需要 |
| 初始进程 / 服务管理器 | 启动服务、回收退出进程、管理服务生命周期；具体职责可拆分 |
| shell 与基础工具 | 执行命令、管理文件、查看进程和设备 |
| 系统服务 | 日志、网络配置、身份认证、时间同步等 |
| 图形环境 | 显示服务、合成器、窗口管理、输入处理 |
| 用户应用 | 编辑器、浏览器、终端等 |

**GUI 不是操作系统成立的必要条件。** 无图形界面的服务器或嵌入式系统，同样可以是完整系统。

## 6. 交付与维护：让系统不止在作者机器上能跑

这部分容易被忽略，但决定它能否长期使用：

- **构建体系**：交叉编译、链接、生成启动镜像。
- **安装与部署**：把系统装到设备上，配置启动方式。
- **更新与回滚**：更新失败后还能恢复。
- **配置与软件管理**：维护系统配置、依赖和应用。
- **诊断体系**：日志、崩溃信息、调试器、性能分析。
- **测试体系**：单元测试、虚拟机测试、真实硬件测试、故障注入。
- **恢复环境**：系统无法正常启动时，还能检查和修复。

“包管理器”不是所有 OS 都必须有，但 **系统软件如何交付和更新** 总得有答案。

## 7. 一次文件读取的模块协作

以应用读取一个普通文件为例，下面展示一种常见的缓存读取路径，并非所有 OS 或所有 I/O 模式的唯一实现：

```text
应用调用 read
    ↓
运行库进入系统调用
    ↓
内核检查句柄、权限和用户缓冲区
    ↓
文件系统定位文件数据
    ↓
数据在缓存中？
    ├─ 在：直接返回
    └─ 不在：提交磁盘读取请求
                 ↓
             驱动操作设备
                 ↓
             当前线程阻塞，调度其他线程
                 ↓
             设备完成，触发中断或被轮询发现
                 ↓
             唤醒等待线程
                 ↓
             数据交给应用，返回读取结果
```

**一个普通的文件读取，就可能穿过系统调用、权限、内存、文件系统、缓存、驱动、中断和调度。** 难的不只是分别写出这些模块，而是让它们在并发、错误和资源不足时仍然配合正确。

## 8. Rust 实现边界与建议开发顺序

### 8.1 Rust 能承担什么

Rust 可以用于内核、驱动和用户态组件。裸机内核通常使用 `#![no_std]`，并自行提供启动入口；`#![no_main]` 常用于禁用默认的程序入口安排。

**Rust 不会让底层硬件操作自动安全。** 页表、寄存器、MMIO、上下文切换等部分仍需要 `unsafe` 和少量汇编。重点是把它们封装成边界清楚、约束可验证的接口，而不是到处散落 `unsafe`。

### 8.2 建议的第一条开发主线

建议先以 **x86_64 + QEMU + 现成 bootloader** 为起点。这是起步建议，尚未确定具体依赖、版本或工具链。

逐步推进：

1. **启动**：内核能被加载并输出串口日志。
2. **异常与中断**：可控触发异常并处理，定时器中断可观测。
3. **内存管理**：物理页、页表、内核堆逐步可用。
4. **内核线程**：能够切换线程，并验证阻塞与唤醒。
5. **用户态隔离**：运行用户程序，并验证越权访问被阻止。
6. **系统调用**：用户程序通过明确的 ABI 请求内核服务。
7. **文件系统**：先明确存储介质与一致性目标，再实现文件读写。
8. **shell**：能够从命令环境启动用户程序，形成基本使用闭环。

这条线跑通，得到的是一个有实际功能的基础 OS。再补网络、真实硬件驱动、维护体系和长期稳定性，才逐渐走向可日常使用的系统。

**教学内核与能够替代 Linux 的通用操作系统，是两个量级。** 不应把“能启动”或“模块代码已写完”当作完整系统已经交付。

## 9. 修订记录

| 日期 | 修订内容 |
|---|---|
| 2026-11-08 | 共同前端、嵌套脚本与常用语法限定子集闭环；显式解析深度、字节输出、状态码/EXIT、作用域/IFS/glob接通。累计输入/参数/保存绑定预算守卫落到实际状态；最终152+118+5=275与严格Clippy通过。真正流式/一般作业继续实施，不冒充独立内核或完整Bash。 |
| 2026-11-08 | FD 顶层命令及子命令族薄接入真实文件对象/代际表；打开按账号授权，su关闭旧能力保留代际，脚本共享表；14项FD功能与动态token真实进程通过，摘掉关闭门的对照按预期红。最终133+54+1+1+1=190通过、严格Clippy通过；旧128等为历史，不声称mv/cp/stat已接交互入口。 |
| 2026-11-07 | 增加文件系统专题入口，复核最新全量87+39+1+1=128通过；FS24项已包含在87中。此前126作为历史快照，不累计旧批次。P2任务所有者登记、全量/tmp与/run清扫、日志轮转仍未落实；未声称Linux原生或真实断电验收。 |
| 2026-11-07 | 接入完整脚本语言子集与共享模块命令接口，命令数为24（`.`为source别名）；新增src/lib.rs让实际程序与tests共用模块。脚本新增测试全部位于tests，39个功能测试通过；全量85+39+1+1=126通过。保留旧批次证据，不声称完整Bash、真正进程管道或Linux原生已验收。 |
| 2026-11-06 | 将本次对话的完整操作系统模块说明整理为 ElaraOS 项目入口；补充模块部署位置、可选功能和当前未实现状态，保留文件读取示例与建议开发主线。 |
| 2026-11-06 | 用户确认正式名称为 ElaraOS · 星澜；同步更新文档名称，并将项目目录更名为 elara_os。 |
| 2026-11-06 | 新增详细模块文档与读取同一 Markdown 正文的 HTML 阅读视图，同步入口；保留本文件的项目说明与实际状态，明确通用能力版图不代表已实现功能。 |
| 2026-11-06 | 将仅演示 exe 的阶段更新为完整 Cargo 源码工程，当前目标调整为 Windows/Linux 宿主命令行原型 v0.1.2；新增严格数据根校验、只读目录列举与启动脚本。Windows 检查、8 个测试及真实启动交互通过；Linux 原生运行未实测。 |
| 2026-11-07 | 按用户确认撤回自动写项目 Cargo 配置的 Rust 函数及调用，删除五个外部脚本，保留纯 Rust 初始化；源版本为 v0.1.3。旧 .cargo/config.toml 删除及最新编译测试被自动权限机制阻拦，状态标为未完成，不沿用历史通过结论。 |
| 2026-11-07 | 纠正构建边界：删除把构建产物指向虚拟根的项目 Cargo 配置（备份于 target/repair-backups），测试夹具改到项目 target/test-data；按用户确认清理空目录、旧 exe 与过期测试数据；系统默认目录布局和根标记迁入 src/config.rs，删除顶层 txt。`cargo test` 25 passed，`cargo build`/`cargo run` 通过。 |
| 2026-11-07 | 按用户确认依次完成五个模块：文件读写层、命令解析器、任务模块、`/etc` 用户模块、`/var/log` 日志模块；新增 `command_line.rs`、`tasks.rs`、`users.rs`、`logging.rs`。命令数从八个增至二十个。`cargo test` 54 passed；全新虚拟根真实进程验收通过。 |
| 2026-11-07 | 两轮用户实测反馈修正：新增 `permissions.rs`、`sha256.rs`、`terminal.rs`；权限模型、`/etc/shadow` 密码、`rmdir`、ANSI `clear`、root 密码引导、`su` 自检、交互式隐藏密码输入。命令数二十二；`cargo test` 68 passed；真实进程验收通过。 |
| 2026-11-07 | 收尾修正：命令计数统一为 22；密码输入去除 PowerShell/stty，使用固定版本 Rust 安全库，隐藏失败不读可见输入；一次 Enter 跳过、EOF/不匹配取消和权限预检明确化；新增 shadow 读取及 Windows 大小写别名保护。73 单元测试 + 1 原生 Windows ConPTY 测试通过，验证密码不回显和输入模式恢复；Linux及其他终端兼容性未外推。 |
| 2026-11-07 | 新增初始化后命令账本并与模块总览互链；核对期间源码接入 cd 与虚拟当前目录，就地修正为八命令。当前源码经 rustc 编译、Windows 4 会话 / 54 行输入验收通过，保留旧权限阻塞历史与当前 Cargo 配置失败，不修改源码或配置，不声称 Linux 原生或单元测试全套通过。 |
| 2026-11-07 | 新增设计原则文档（无垃圾与流畅）并接入 README 与命令账本的选模块流程；核对源码后记录 P1 系统目录可写、P3 暂存文件与目标同目录两处与原则不符，列出按优先级排序的六项改造。本轮只写文档，未改源码。 |

第7项主体入口fsstat、fsstat full/io/pools已通过当前Windows整树与双启动验收；范围和证据统一见[最新权威记录](docs/filesystem.md#windows-fs78-full-acceptance-2026-11-28)。历史增量中的未完成描述只保留对应快照意义。

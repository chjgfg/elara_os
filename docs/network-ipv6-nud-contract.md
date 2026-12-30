# IPv6 邻居可达性检测契约（正式矩阵准备中）

开发基线main：dceffa67d0698e962ea020439d87322068aca9b7；分支codex/network-ipv6-nud。范围归属[完整计划](network-completion-plan.md)类别2.1，当前能力与结果仅维护在[网络账本](network.md)，接续看[当前入口](network-resume.md)。本文件不是正式回执，也不认领完整IPv6或完整网络完成。

## 已读原门与规范

- 原共享缓存、容量、入队/最终交付：src/network/engine.rs；IPv4 ARP和IPv6共用原8槽，不能另建邻居表、报文队列或Runtime。
- 原ND/DAD及原提交/丢弃回调：src/network/engine/ipv6_nd/mod.rs、src/network/ipv6/nd/mod.rs；原RA最终next-hop/MAC门：src/network/engine/ipv6_ra/mod.rs。
- 原TCP6及Service入口：src/network/engine/ipv6_tcp/mod.rs、src/network_runtime/sockets/udp6/mod.rs、src/network_runtime/sockets/mod.rs。既有RA/RS/SLAAC核心不重新认领为零实现，也不能把它们的进程内证据当真实来宾。
- RFC 4861第7.2/7.3节、附录C和第10节；原文来源https://www.rfc-editor.org/rfc/rfc4861.txt，2026-12-30本轮实际核读6.3.4、7.2.2、7.2.5、7.3.3及第10节，不靠二手概述；RA零字段保留、Base改变后重采样、每几小时刷新及NA路由撤销分别与本块有限实现和下面保留项区分。

2026-12-30本轮再次从RFC Editor实际读取原文，明确核对原数据源选择、NA的INCOMPLETE/Override/Solicited/Router分支、Accepted后最后等待及常量。下面是有界增量而不是整部RFC符合性声明：初始Resolving仍不保留调用者业务payload，未新增按每个待解析包返回ICMP Code3、RA/NS/Redirect隐式邻居学习或TCP上层正向确认；RA对已有缓存的IsRouter元数据同步也尚未完整接通。这些不得因本块状态机通过而从完整计划中删除。RA的SLLA目前只经原校验门，不作为新的REACHABLE证明或自动写入缓存；NA撤销还独立核原学习路由状态，不能只相信NA历史中的router位。本块可交付不等于complete_nud=true；完整邻居发现与默认发行接通仍须后续增量。

## 本块必须完成的行为

1. 完成原缓存上的INCOMPLETE/REACHABLE/STALE/DELAY/PROBE及失败后的重新解析。REACHABLE到期先STALE；无发送时不探测；STALE首次发送仍可用旧MAC并启动5秒DELAY，不重复延长。DELAY/PROBE仍允许数据发送，不把探测误当阻塞数据的重解析。
2. DELAY到期使用缓存MAC发送真正的单播NS，至多三次实际接受提交，各次及末次失败之间保留完整RetransTimer。进入PROBE后即使没有新的业务发送也继续原调用者驱动的探测，不能等下次send才超时。
3. 入队、预算不足、过滤、backend背压、Accepted、显式时间锚定、队列丢弃分开记账。初始多播解析和后续单播探测的同类通道均审查，不能只修其中一层。队列年龄不能冒充发送间隔；已接受次数不能因purge清零；同一帧不能重复计次。
4. 原NA解析先核hop/code/checksum/目标/选项/MAC/目的地址，再依据Solicited/Override/Router和已有缓存状态更新；非确认RX不能伪造正向可达。路由器失去Router身份须撤销关联学习默认路由，RA SLLA仍不等于可达证明。确认/替换/失效时清理旧排队NS及失效MAC数据，保持其他家族/FIFO/预算不变。
5. 可达时间由原授权调用者提供真实采样参数；开发固定样本只能称fixture。正式接线需明确随机来源、采样区间、重采样与无来源失败，不能用固定值或ticks/MAC冒充随机。不新增隐藏熵源或扩大用户授权。
6. 原实例/接口代际、link cycle、删除重建、静态/自主地址失效、时钟回退/溢出均有明确结果，不能把旧NS提交或旧NA作用到新状态；IPv4 ARP、DAD/RS、RA/SLAAC及原TCP/UDP限制不退化。

后续熵门接线注意：已读取src/user_runtime/baremetal/platform_entropy.rs的Platform::identity/read与src/user_runtime/entropy/mod.rs，批准、身份和有界失败沿用原服务。也已读cpu::trusted_network_seed：它是既有外部TCP探针专用helper，拒绝值0且受原feature门限制；不能直接把这个返回分布当成覆盖全部u64的均匀样本，更不能为NUD新增隐藏RDSEED路径或扩大用户授权。下一块仍须独立说明采样区间、拒绝重采样、有界耗尽、重采样周期以及缺来源时的类型化结果；这里不是已经接线或通过的声明。

## 当前开发状态与不可混用的证据

后续采样开发修订：新增Parameters/受管采样期限与RA参数重采样请求，以及原Service的nud_entropy模块，读取调用者提供的原批准服务ERS1包并由原Runtime owner计费。整数毫秒区间、四次拒绝上限、两小时刷新策略和有限参数范围须与源码/测试一致。这个API本身不是Platform/NIC调用者接线证据；后续Platform调用者与两boot开发证据另见账本顶部。模块测试及worker host控制的provider仍只是fixture，不称硬件随机源。当前唯一进度见账本顶部；下面7项状态模块结果与旧原缓存检查点均为各自历史源码身份，不得当当前正式冻结。

src/network/ipv6/nud/是新建的无分配状态转换模块，已由src/network/ipv6/mod.rs导出。它不持有时钟/队列/邻居表，计时参数由调用者提供；状态明确区分Queued/Submitted/Waiting，失败和可发送结果均为枚举。2026-12-30后续已由src/network/engine/ipv6_nud/接入原共享缓存、Service::advance及真实NA解析/原提交回调；**这修订了此前“尚未接原缓存”的开发状态；后续已补Platform smoke和真实两场景开发原件/独立往返，但尚无正式冻结交付，不能外推完整IPv6。**当前能力与全部数字只维护在[唯一账本顶部](network.md)，不在此另建完成状态表。

2026-12-30实际运行cargo test --offline --locked --lib network::ipv6::nud::tests:: -- --nocapture，宿主RUST_MIN_STACK=16777216，7 passed/0 failed；这只是模块测试。随后target/network-manual-apply/nud_state_development.py实际退出0，NUD_STATE_DEVELOPMENT_OK tests=7 controls=6 no_std=true production_cache_integrated=false formal=false；原源独立no_std严格编译及七测试通过，六项机制变体均先严格编译成功，再由指定单项业务断言退出101（0 passed/1 failed），不把编译失败或超时当通过。[开发原件](../target/network-manual-apply/nud-state-r1/development.json)保留全部命令/原输出/原源哈希及实际依赖身份。不把开发结果拼接到正式矩阵。

## 本增量正式冻结矩阵（准备运行，不是通过声明）

本块交付原8槽缓存与原FIFO上的受管NUD，以及显式network-ipv6-nud-probe profile的原Platform/Runtime/NIC调用者。原默认profile保持ResolutionOnly；不把本块外推为默认发行已全面启用NUD、完整IPv6/公网IPv6、完整类别2或整个网络完成。原固定Timers::new仍为显式调用者fixture，正式真实probe使用原批准Platform ERS1服务。

正式前新增的Detect地址门：初始解析携完整AddressId6，NS源与原数据绑定一致，重试不能跨地址代际；deprecated但仍valid的既有绑定可以重试。最终NS交付独立检查源epoch；地址失效清退与三次真正Accepted且末次完整等待后的不可达，以Retirement6::SourceRetired/Unreachable分型，不能用本地源失效撤销健康学习路由。单播探测使用当前已激活、DAD通过且valid的源，不能把link-local源偷换到全局目标；原RA删除也调用ND/RS discard门。6项地址回归纳入完整共享集合。

正式入口为tools/network/ipv6_nud_formal.py，独立复验为tools/network/ipv6_nud_verify.py，均使用--help/实际参数；正式目录只接受新的target/network-manual-apply子目录。矩阵启动前冻结实际inputs.json、完整源码归档、归属及47保护；运行中禁止修改src或任何冻结输入。文档能力账本/接续和最终正式回执为声明输出，不是构建输入；正式回执自身从后续源码身份比较排除，不能据此排除生产源码或被执行的观察器。

- 原共享large-exec harness精确1481项（1468原无large-exec集合+6项Detect回归+7项既有large-exec测试），保留唯一测试身份；原network/runtime/user/user-large四no_std、Rustfmt及严格Clippy。16MiB宿主栈显式声明，集合重叠不累加；tools/network/ipv6_nud_tests.json固定逐项身份，formal与独立verifier均核对完整清单。正式r1因漏计原7项large-exec测试在清单门失败；旧1468项缺失0、冻结漂移0，r1保持failed，新目录完整重跑，不降低判据。
- 20项机制必要性：原8项缓存/计时/提交/确认/替换/路由门，8项采样/原熵包/计费门，源epoch与清退原因2门，Service维护1门，实际baremetal worker返回门1门；每项须先严格编译成功，再指定单项业务101。worker原件另跑3种来源条件及100tick退避，仅host fixture，不冒称真实无来源CPU boot。
- 2次真实Ring3/NIC生命周期：confirm/fail，原Platform批准身份、每boot四Echo/四DNS、真实Shell sleep与原kernel/任务/IRQ/DMA回收门。确认场景真正单播NS+合法NA；失败场景3次Accepted、PROBE数据存活、每次及末次完整RetransTimer、随后新多播解析。独立重读原UART及完整有序Ethernet，19次指定wire语义拒绝。
- 受影响兼容：原默认max/qemu64各冷暖共4启动，原network-config冷暖2启动；发行默认profile额外1次离线受管控制台及退出/资源清退，不扩大为新增公网或认证时间联网结果。总计9次启动。
- 完整证据导出、逐成员哈希核验、安全重新导入后再次全语义复审，并在原件与导入件各核同一8项汇总语义拒绝门；不将两次复核的计数相加。可再生成的宿主exe/未压缩临时盘不入包，保留冻结源码、实际kernel、初始/默认压缩盘、完整日志、所有命令/结果、原反事实编译输入与overlay。失败原件不改判，不从开发批拼结果。

原nud-current-checkpoint-r1为Detect源修复之前的开发身份；nud-cache-r11为测试Frame移动编译失败，不能当业务反例；nud-cache-r13的578core/18定向是源修复后开发结果，不能替代上述新冻结矩阵。正式通过后才单中文提交、main实测、分别双push/ls-remote与本增量归属清理。AGENTS.md已经位于main历史，无差异不重复造提交。

## 正式出口（仍待执行）

接通原门后，补原缓存/原Service层确定性正反控制、实际Ring3单播NS及数据存活/失败重新解析、权限及资源/身份拒绝、受影响共享测试/no_std/strict Clippy和原默认回归。正式前冻结实际源码/依赖/参数和场景矩阵，再独立复核原UART与有序Ethernet字节；摘除计时/提交/确认/失效任一机制须命中相应业务断言，编译失败和超时不算反例成功。证据导出再导入全复审后才能单中文提交、快进main、主线实际验收、分别双push/ls-remote和按归属清理。

开发中的源文件不合main，不把模块或宿主原缓存测试当类别2.1完成。保留47项既有外部保护输入、共享缓存、正式原件、失败原件和其他四worktree；不改Windows网络/时钟/服务/注册表，不启动子代理、不建定时任务。

2026-12-30矩阵修订：r3完整20机制/共享与前8boot通过，发行离线旧Read观察器不识别当前Apply构建回执而失败；原件保持failed。原观察器根修为显式LegacyManualRead/CurrentManualApply，后者严格核主/库编译标记、字节及哈希，保留原grant/隔离/受管退出门；独立复验同时核真实启动卷中的主/库，新增两项指定拒绝，因此汇总拒绝从6扩为8。独立观察器两处入口改用原guest.h，不改变其实际门。新完整冻结为r4，不拼接r3结果。

2026-12-30执行接续修订：r4外层退出1且无Python结束回执，formal仍running，另存interruption.json判定interrupted_not_passed；冻结输入无漂移，父进程缺失后仅停止该批遗留QEMU，不改原formal。r5不拼r4成功片段，使用同一冻结的prepare/逐step/finalize模式，controls0/1/2分别7/7/5业务变体且最后一段加worker正反；各段独立实际退出/完整日志，最终全体齐全并重核输入/工具/保护才生成通过回执。

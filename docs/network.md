# 网络子系统能力与验收账本

## 2026-12-31 批次：受管 netd IPv6 自动配置控制（正式验收）

r3 全量新冻结已退出 0：[正式回执](network-ipv6-managed-acceptance-2026-12-31.json)为 milestone_passed，共享 1515、四 no_std、格式/严格 Clippy、77 机制、23 次启动全部通过。原件与 3782 成员归档落盘重导入均完成全语义复审，分别核同一组 201 个报文及 27 个汇总指定拒绝；两个层次不重复相加。合入 main、主线重建、双端核对及清理以实时状态为准，只有 delivery_closed 表示交付闭环。

失败修订保留：[r1](../target/network-manual-apply/managed6-formal-r1-failure-review.json)因证据二次独占创建失败；捕获器改最外层 finally 单次保存，旧门红及成功/两类异常保留证据均实测。[r2](../target/network-manual-apply/managed6-formal-r2-failure-review.json)因旧观察器将最终 PROBE 等待内合法数据误拒；按真实状态修正，最终 1000 ms 等待不变，补撤销后拒绝和历史回归。r3 不复用失败批的通过项，不修改生产计时。

[合同](network-ipv6-managed-contract.md)、[实时状态](../target/network-manual-apply/managed6-status-2026-12-31.json)。仅专场新增 op17，Start 表达意图，不等同 Ready 或地址可用。原控制器绑定精确 netd 根进程和 Manager worker，退出后在下一次网络维护前撤销，断链保留意图、恢复重做 DAD。发行默认和既有 op7/op16 不扩权。

正式 r3 正场两代 netd、退避 20 tick、19 帧、四次 DAD/三次 RS/RA；三代激活为 33510、42200、49920 ms，原租约 31290 ms、56400 ms 实际应用 T1 更新。负场保留 DHCP 权但不给 IPv6，为 256/0、退出 79、零帧/无 Ready。原生 SDK 565+356 项和四个反例、netd 兼容 4793/受管 5110 项及五个 C 摘门通过，实际 ELF 15520 字节。不宣称完整 2.1、发行默认启用、双栈应用、物理或公网 IPv6。AGENTS.md 已随 b1d4463d830585b9ec88ff5507fb60c697e18e0f 进入 main，本块无重复差异；47 件外部改动保持独立。

## 2026-12-31 批次：按接口授权的 IPv6 状态查询（正式验收）

[合同](network-ipv6-query-contract.md)、[实时状态](../target/network-manual-apply/config6-status-2026-12-31.json)。原 op7 不扩权；在原接口授权上显式增加 op16 后，/bin/ip -6 status net1 只读原表和原时钟，显示 DAD、激活、地址代际及期限、RS、RA 和 NUD。私网场第二代自主地址激活后，邻居由 stale 经真实 NS/NA 变为 reachable，net2 拒绝且没有回退。只在专用 profile 授权，不等于生命周期控制、netd 自动管理、发行启用或完整类别 2.1。

[正式回执](network-ipv6-query-acceptance-2026-12-31.json)：共享 1506、四 no_std、65 组机制、21 次启动、174 项报文及 21 项汇总拒绝，2618 个成员落盘重导入。原生 SDK/命令 565+356 项检查、4 个负对照；实际 ip 为 16016 字节。专场第二条 RA 于 43410 ms 入站，两个进程在 49050、57860 ms 均读到 Preferred/Valid 截止 223410/343410 ms；后者读到邻居确认截至 95030 ms。第三个进程返回错误 13、退出 1。回执为合并前冻结，交付身份另见实时状态。

## 2026-12-31 批次：有效默认路由下的自主地址恢复（正式验收）

[本块合同](network-ipv6-prefix-recovery-contract.md)、[实时状态](../target/network-manual-apply/prefix-recovery-status-2026-12-31.json)。原 worker 在已激活地址失效后仍停在 RouterReceived，指定测试先退出 101。现在仅该代 Valid 失效才触发一次有界刷新；最多三次实际交付，丢失最后默认路由则由原持续发现接管。仅路由公告不能吞掉首个未交付请求，新候选或停用策略会撤销不再需要的请求。收到有效默认路由应答但无新前缀时结束本轮，不保证地址一定重获。

[正式回执](network-ipv6-prefix-recovery-acceptance-2026-12-31.json)：r1 共享 1502（含核心 594）、四 no_std、54 组机制对照、20 次启动通过。1560 个归档成员重导入，原件和导入件分别验证 138 个报文拒绝、17 个汇总拒绝。正式 prefix 场首条 RA 于 20590 ms 到达，25590 ms 地址失效；29570 ms 第二次 RS 交付时原路由仍截至 320590 ms，剩余 291020 ms。第二代在 30720 ms 激活，随后四次 Echo6、四次 DNS 通过。

仅限显式私网 worker；不代表配置服务 ABI、发行默认启用、完整 NUD、完整 IPv6 或公网验收。合入、主线重建、双端核对及清理以实时状态为准；delivery_closed 后按[接续](network-resume.md)继续类别 2.1。

## 2026-12-31 历史：原 worker 的 SLAAC 地址代际已交付 207f2b7c2634d4a27f410a0ed03be6ef6d0d8aee

[本块合同](network-ipv6-slaac-worker-contract.md)与[实时状态](../target/network-manual-apply/slaac-worker-status-2026-12-31.json)。静态 Echo6 预览在已激活地址上误报 Worker(NotLocal)，原测试编译成功、退出 101；改为绑定实际地址代际后核心 590 通过。首次共享测试直接创建 Service 描述而无 Runtime 句柄，不能证明创建者付费；改经真实 syscall 49 开启并发送，两类协议均核实创建者。共享 1498、四 no_std 和严格 Clippy 通过。

[正式回执](network-ipv6-slaac-worker-acceptance-2026-12-31.json)记录生成时状态；合入、主线重建、双端核对和清理看实时状态，只有 delivery_closed 表示本块已交付。r1 的 46 组机制对照、19 次启动（SLAAC 3、RS 4、ND 学习 3、NUD 2、原冷暖 6、发行离线 1）通过。1548 个归档成员重导入，原件与重导入件分别通过同一组 119 个报文拒绝和 15 个汇总拒绝。

正式 SLAAC 三场均退出 33，每场原 Ring3 ping6 与私网 IPv4 DNS 各四次。重获场首条 RA 于 35010 ms 入站，38010 ms 弃用、40010 ms 失效、45480 ms 同地址第二代激活。竞争场 37230 ms 收到 NS，第一代未激活，46870 ms 第二代激活。只认领显式私网 profile；首条路由与地址同时失效，未证明默认路由仍有效时主动恢复地址，也不代表完整 IPv6、配置服务 ABI、默认发行启用或公网。下一步见[接续](network-resume.md)。

## 2026-12-31 历史：原 worker 主动发现 IPv6 默认路由已交付 7c9e91a39ec3c3b599e871b6edf8864014911e42

[验收合同](network-ipv6-rs-worker-contract.md)限定类别 2.1 的私网 RS → RA → Ring3 ping6。[正式回执](network-ipv6-rs-worker-acceptance-2026-12-31.json)是生成时快照；实际 main 重建、两端 SHA 和清理看[实时状态](../target/network-manual-apply/rs-worker-status-2026-12-31.json)，只有 delivery_closed 表示本块交付完成。

零寿命 RA 误撤排队票据先红后绿。显式 worker 在 DAD 后经原受管熵源抖动发 RS，仅实际交付计数，丢包指数退避，不因零寿命或前缀而停止。最后一条默认路由失效后重新发现，静态网关优先；旧手动三次模式保留。原始来宾第一条一秒路由于 21280 ms 入站，22280 ms 重新计时，25910 ms 第二次 RS 交付；连续丢三次则第四次取得路由。RS/RA 分别由原 worker 支付 70/78 字节，Echo 仍归实际子进程。

r1 十一步通过：1493 共享（含 588 核心）、四 no_std、严格 Clippy 与格式、36 组编译后业务反例、16 次启动（新 RS 4、ND 学习 3、NUD 2、原冷暖 6、发行离线 1）。1066 成员导出后重导入，原件与导入件各通过同一组 79 个报文拒绝和 12 个汇总拒绝。仍为静态 /128 源、无静态网关的显式私网 profile。下一步见[接续](network-resume.md)。完整网络、完整 NUD、自动 SLAAC 地址生命周期接入、服务 ABI、默认发行启用及公网 IPv6 仍未完成。

## 2026-12-30 历史：Detect 下的 RA / NS 邻居学习已交付 c5fb6023b0796f6d36b3d8af3d8c2c5026afc3eb

[本块合同及命令](network-ipv6-nd-learning-contract.md)限定类别 2.1。[正式回执](network-ipv6-nd-learning-acceptance-2026-12-30.json)记录验收时快照；合入、main 重建、两个远端实际 SHA 与清理以[实时交付记录](../target/network-manual-apply/nd-learning-status-2026-12-30.json)为准，只有 delivery_closed 表示交付闭环。

仅 Detect 使用通过校验的 RA / NS 来源选项在原 8 槽安装 STALE，撤销旧探测和失效数据；同 MAC 保留可达期和排队探测。无 SLLA 的 RA 仅同步已有项 IsRouter，不把 Ethernet 头当 MAC 证明；默认路由撤销与身份分开。满表跳过新提示并计数，主动 IPv4/IPv6 解析能回收未使用提示，入站 ARP 不回收。NS 回复失败不回滚已准入的观察。ResolutionOnly 兼容行为不变。

r3 九步退出 0：1487 唯一共享测试（包含 584 核心）、四 no_std、格式及严格 Clippy、28 个编译后业务反例、12 次启动。新私网来宾每次 4 Echo 和 4 DNS：带 SLLA 的 RA、先 NS 后无 SLLA RA 均直接发首包，延迟后单播探测 fe80::63；仅无 SLLA RA 则先多播解析路由器。另有原 NUD 两次、原冷暖六次和发行离线一次。847 成员导出重导入一致；原件和落盘导入件各核同一组 42 个 wire、10 个汇总拒绝。r1 的 RA 对照被二次清退掩盖，r2 对端过早介入内存测试，两批保留失败原判；r3 独立完成，未拼批。

仍为显式私网 profile、静态 /128 源和原授权，不代表自动配置、默认发行全面启用、物理或公网 IPv6。完整计划和完整 NUD 未完成；后续继续原 worker 的 RS、RA/前缀、SLAAC/DAD 生命周期、配置服务与 ABI，另保留初始 payload/ICMP Code 3、Redirect、上层确认等缺口。

## 2026-12-30 历史：受管 NUD 已于 6c5af90086301449a37325bc61d0e7fcf72f4082 完成 main、双推及归属核验

[正式回执](network-ipv6-nud-acceptance-2026-12-30.json)为milestone_passed；[Git交付实时状态](../target/network-manual-apply/nud-status-2026-12-30.json)单独记录main身份、实际main重建、双远端和归属清理。只有实时状态delivery_closed且对应原回执齐全才算本增量交付；formal回执中的main_merged=false/pushed=false是其生成时快照，不是后续交付状态。完整计划仍active。

本块在原8槽共享邻居缓存、原FIFO/Runtime/Accepted及最终交付门实现有限INCOMPLETE/REACHABLE/STALE/DELAY/PROBE；STALE数据可用，DELAY/PROBE继续业务，三次真正Accepted及末次完整等待才失败重新解析。真实批准Platform的ERS1采样由原Runtime计费176/完成56，无来源明确失败和退避，不用固定回退。Detect初始NS携完整AddressId6并保持合法deprecated绑定，最终交付核epoch；SourceRetired与Unreachable分型，不能用本地源失效撤销健康路由。

新冻结nud-formal-r5：1481唯一共享测试（含6项Detect和7项既有large-exec；不与子集合相加）、四no_std、Rustfmt及严格Clippy通过。20项必要性均先严格编译再指定业务101，原worker host三种来源条件/100tick退避另作正例。9次真实启动=NUD confirm/fail各1+原默认max/qemu64冷暖4+原config冷暖2+发行离线控制台1；每个NUD boot四Echo/四DNS，完整原kernel/任务/IRQ/DMA清退。无新增公网结果，无Windows配置修改。

独立原件/安全导出/落盘重导入逐字节一致并全语义复审；19项wire指定拒绝与8项汇总指定拒绝在原件和导入件各核同一集合，不累加。47保护输入不变。r1漏计large-exec清单、r2格式检查拒绝均保持failed，不拼批、不用编译失败充当业务反例。原件与工具入口见[合同](network-ipv6-nud-contract.md)、[formal](../tools/network/ipv6_nud_formal.py)、[verify](../tools/network/ipv6_nud_verify.py)、[main身份复核](../target/network-manual-apply/nud_verify_main.py)、[main实际重建](../target/network-manual-apply/nud_main_tests.py)。

AGENTS.md交付/清理规则已随b1d4463d830585b9ec88ff5507fb60c697e18e0f进入main历史，未造重复差异。本块没有独占旧worktree，其他四worktree/主仓target/共享缓存/正式与失败证据不属于可删旧工作目录；实际清理数由实时回执记录，不能声称已经释放空间。

边界仍为complete_nud=false、complete_ipv6=false、default_nud_enabled=false、complete_network_plan=false；初始payload保留/ICMP Code3、RA/NS/Redirect隐式邻居学习与RA IsRouter同步、TCP上层确认、默认发行全面接通等仍在完整计划类别2.1，不能将本块当全部NUD或整个网络完成。下一步先收齐实时交付闭环，再按原计划补依赖就绪增量，不重跑已过历史大批。

正式证据归档SHA256：73eb6b95bda147c36816c95fe72e566d07715361cdd1bfc2dc3a6c9a36b067e3；成员783。

## 2026-12-30历史开发：Detect地址修复与20机制门通过，进入正式新冻结

r3已完整退出1，20机制/共享/四no_std/前8boot通过；发行离线旧Read观察器与现行Apply回执结构不符，原批保持failed。另校准修正独立verifier的guest.h入口。原观察器按显式构建profile根修并保留原权限/资源门，新增主构建标记及链接库两项拒绝；新完整冻结r4，汇总拒绝8项。

正式r1已退出1，止于清单数量门，尚未执行测试及后续lane；冻结输入漂移0。逐项与1468旧批核对缺失0，新增6项Detect及7项既有large-exec测试，实际1481唯一项。原估1474漏计large-exec条件集合，已原位修订矩阵并新增固定逐项清单，r1保留failed；r2随后1481共享和四no_std已通过，但原RA新增tuple未格式化被Rustfmt拒绝，批次保持failed；修正格式后新冻结r3，并将逐项身份校验纳入原汇总语义门。

本块仍在codex/network-ipv6-nud，基线main为dceffa67d0698e962ea020439d87322068aca9b7；未提交/合main/双推/清理，完整计划active。AGENTS.md已在main历史b1d4463d830585b9ec88ff5507fb60c697e18e0f且无差异，不重复造提交；47外部保护及其他worktree/主仓target保留。

采样r2已实际退出0：1468原共享/严格no_std、8个先编译成功再命中指定业务失败的变体。随后nud_current_checkpoint.py实际退出0，[194成员综合往返](../target/network-manual-apply/nud-current-checkpoint-r1/checkpoint.json)同时核两boot/19语义拒绝/原worker host门/47保护；其归档SHA256为9cc1b3f4632a5121045c6c3928d88c2cc60f245ffe19c324e3a33e47f99a855f。该检查点属于下面修复之前的源码，不再称当前最终冻结；8个采样摘门、worker host与旧两boot不能自动抵充新源正式矩阵。

继续复审原SLAAC/地址代际/最终交付门时，新增测试复用原双栈NS→NA→UDP路径，实际跑红：Detect的初始NS错误使用静态link-local源，而不是原绑定自主全局源。原命令和指定断言见[失败原输出](../target/network-manual-apply/nud-autonomous-source-red.json)，没有降低原判据。当前修复让INCOMPLETE显式携带原AddressId6，首次/重试保留完整代际及仍有效的deprecated绑定；最终NS交付单独校验epoch与wire源；原Service/NIC维护不新建缓存/Runtime。已知邻居单播探测选择当前已激活且valid的源，不能以静态link-local替代全局源；缺源清退与真正不可达用Retirement6分型，源失效不撤销仍有效的学习路由。RA队列删除补原ND/RS discard回调，保持Queued/Accepted分账。

新增6项Detect地址回归覆盖真实双栈交换、deprecated重试/单播、最终epoch门、同地址新代际/旧ticket/未发布NA，以及源失效不伪造路由器不可达。开发r11因测试重复移动Frame而编译失败，保持failed；修成测试显式clone后r12严格no_std及576core已实际通过（包含前4项），不是业务摘门。随后r13最终578core/18原缓存定向/严格no_std实际退出0，全部6项包含在core集合内，不累加。

实际执行tools/network/ipv6_nud_controls.py的nud-business-controls-r1已退出0：[20机制门](../target/network-manual-apply/nud-business-controls-r1/controls.json)全部先严格编译成功，再指定单项业务101；原worker host正例含未批准/不可用/unsupported三条件与100tick退避。结束后逐件核587源码不变并导出[后置源码捕获说明](../target/network-manual-apply/nud-business-controls-r1/postrun-source-capture.json)，明确captured_after_run=true，不假称启动前冻结；归档SHA256为682e64bc1ca210e2fbf9aa27ace0ca3977e3d6023c818dd95e5ebfef92b2aabe。随后补宏显式导入，原sockets/tests.rs恢复HEAD的CRLF，diff只余4行模块声明；新正式矩阵将重新冻结，不冒用旧原件逐字身份。

已建立可随仓复现的formal/verify工具及[矩阵合同](network-ipv6-nud-contract.md)：1481共享/四no_std、20机制门、2真实NUD+6原回归+1发行离线boot；独立19wire/6汇总指定语义拒绝及完整安全往返。源码重建、选择器唯一性、5类安全tar拒绝与Python编译已实际校准，正式仍待执行。此次只交付原缓存有限状态/受管采样接线，complete_nud=false；初始payload保留/ICMP Code3、RA/NS/Redirect邻居学习及RA IsRouter同步、上层确认和默认发行接通仍保留在完整计划，不从“本增量可交付”外推类别2.1或完整IPv6完成。

## 2026-12-30历史开发：NUD真实生命周期与独立往返通过，尚未正式交付

基线和当前main仍为dceffa67d0698e962ea020439d87322068aca9b7，分支codex/network-ipv6-nud。接手再次实际执行git ls-remote，Gitee/GitHub main均为此完整SHA；这是前块租约交付身份，不是当前NUD提交。47件保护输入SHA逐件未变；AGENTS.md与main语义内容一致、清理条款已在历史中，不重复造提交。主仓target和其他四worktree保留，本块尚未执行提交/合main/推送/清理，完整计划active。

新增受管Parameters/SamplingStatus：在整数毫秒区间ceil(Base/2)..floor(3*Base/2)对完整u64样本做拒绝取模，零不被额外剔除，拒绝要求新样本，不使用固定回退。Base支持1..=3,600,000ms，Retransmit为非零u32；本项目明确选择两小时重采样周期，不称规范精确常量。到期或RA改变Base后拒绝新的REACHABLE确认，但既有确认期限不被重采样延长，STALE数据和已Accepted探测仍走原机器。RA零字段保留原值，仅Retransmit改变保留采样期限，超出支持范围明确返回InvalidConfig且不半安装路由；CallerProvided保持显式fixture分支，不冒充受管来源。

原缓存refresh校验接口/链路、完整expected计时快照、采样参数与sampled_at==now；不能用旧RA快照提交，不能把重采样当确认、清队列或清Accepted次数。实际命令python -X utf8 -B -u target/network-manual-apply/nud_cache_development.py --out-dir target/network-manual-apply/nud-cache-r10退出0：[core r10](../target/network-manual-apply/nud-cache-r10/development.json)严格no_std、18原缓存定向和完整572 core通过，宿主栈16MiB。18项包含在572中，不累加。r10未执行Service，不外推真实熵来源或来宾。

新增原Service::sample_ipv6_neighbor_timers，显式Enable/Refresh，复用调用者原Runtime/IoOwner和原批准熵服务的ERS1包，不建source/Runtime、不批准或扩大权限。每包48+8字节，原cost(56)准入176字节；每调用至多4包、每包原provider至多16次word尝试。拒绝样本/后端失败保留准入计费；Wait/Denied不读源。完整校验magic/version/header/source/quality/virtualized/instance/generation/object/seed长度/reserved。无批准、后端失败/短读/超报、包错误、拒绝耗尽、Wait、Denied和安装错误分开返回，兼容模式/未到期不消耗熵。

实际命令python -X utf8 -B -u target/network-manual-apply/nud_service_development.py --out-dir target/network-manual-apply/nud-service-r5退出0：[Service r5](../target/network-manual-apply/nud-service-r5/development.json)严格Clippy、原2定向和全部266 network_runtime通过。r4因新增测试漏导入、私有访问和泛型推断而编译失败，原件保持failed，不算业务反例。r5后追加了链路/配置读源前门及两项有界重采样/中途Wait控制，因此r5不是这次追加后源码的最终冻结结果。当前新共享根/摘门验证从target/network-manual-apply/nud_sampling_controls.py开始，未退出前不认领通过。

后续同一采样源码的nud-service-r6已实际退出0，strict Clippy、2原定向/268完整network_runtime通过；nud-sampling-controls-r1亦退出0，原共享harness完整1468项/严格no_std通过，8项摘门都严格编译成功后命中指定业务单项101，分别验证拒绝取模、到期拒绝、RA重采样、expected快照、熵包身份/reserved、176计费和四次拒绝上限。实际执行nud_sampling_checkpoint.py --out-dir target/network-manual-apply/nud-sampling-checkpoint-r1退出0，[采样开发检查点](../target/network-manual-apply/nud-sampling-checkpoint-r1/checkpoint.json)将21成员安全导入后再次语义复审，47保护核同；归档SHA256 c2acdc7cbaa2e2731758304d6b207874132eef9942af790a6cde63444af03323。该归档包括添加本索引前文档快照，不是正式/Git交付回执。

随后新增显式network-ipv6-nud-probe feature（复用原ping6 profile）及external/nud/实际调用者，复用Io内同一个Platform实例、原identity/descriptor/read和原worker/Runtime，未创建来源或批准；原main两处service轮询均传同一实例。每次包读取有四样本上限，失败原worker按100tick退避、日志限两次，不改成固定计时或旧模式。默认feature未启用NUD，不改变用户授权。实际Platform smoke r1严格构建/Clippy通过后因旧归档观察器拒绝当前只读信任目录而failed；已按原BootArchive的32 regular槽门新建独立观察器，不删目录、不扩容量。r2真实采样/四ping/四DNS出现在raw，但旧UART采集器不支持原tuple控制事件而TypeError，整批仍failed。根修为复用当前原生capture_vm及其completion守卫后，python -X utf8 -B -u target/network-manual-apply/nud_guest_development.py --out-dir target/network-manual-apply/nud-platform-smoke-r3实际退出0：[r3原件](../target/network-manual-apply/nud-platform-smoke-r3/development.json)完整kernel生命周期、原四Ring3 ping6与四DNS、独立wire通过；采样41561ms、原实例1/代际1/object4611686018427387906与ENTROPY_SOURCE一致，176计费/56完成/1包。失败原件保留；smoke不包含到期/单播，不等于正式完整NUD。

旧nud-integrated-checkpoint-r1及下面五批仅为新采样改动之前的历史开发证据；nud-sampling-checkpoint-r1为随后添加baremetal调用者之前的源码，二者source_current均不能外推为当前最终冻结，不覆盖旧回执。当前后续开发已补真正Ring3单播NS与数据/失败重解析，见下一段；完整正式矩阵、其余地址/最终门复审和main出口仍待完成，不把本次两boot开发往返当正式出口。本段不认领NUD或类别2.1完成；Windows配置/时钟改动0。

后续加入只读Service::ipv6_neighbor观察入口，裸机profile只在快照变化时记录原缓存，读数不驱动时钟或转换。实际执行python -X utf8 -B -u tools/network/ipv6_nud_guest.py --out-dir target/network-manual-apply/nud-lifecycle-r1退出0：[两boot原件](../target/network-manual-apply/nud-lifecycle-r1/development.json)含确认/失败两场景，均真实Shell等待5000/510/400tick（10ms/tick），不快进/重写时钟。每boot均四独立Ring3 Echo及四DNS、原kernel/任务/IRQ/DMA回收回归；当前源码baremetal严格构建及Clippy均通过。确认场景STALE首用仍交付旧MAC数据，5秒后一个真正单播NS获合法NA回REACHABLE；失败场景三个单播NS实际Accepted，PROBE期间第三Echo仍成功，末次完整1000ms后Absent，第四Echo新多播解析后成功。普通Echo Reply没有刷新邻居确认。两boot不是公网、默认发行配置、任意IPv6规模或正式完整NUD。

实际执行python -X utf8 -B -u target/network-manual-apply/nud_lifecycle_review.py --out-dir target/network-manual-apply/nud-lifecycle-review-r1退出0：[独立复审/往返](../target/network-manual-apply/nud-lifecycle-review-r1/review.json)重开两份原raw及有序完整Ethernet，原冻结reader与当前加严reader均通过；19次指定语义门拒绝（9/10），32 regular槽未扩大，当前31 regular/33成员保留两个只读信任目录。13成员归档安全再导入后再次全复审，47保护核同。boot后仅ipv6_nud_wire.py增加DAD、真实sleep、Queued与Accepted分账及语义控制，差异在回执中点名；不是所有tools逐字未变，更不拿旧source_current冒充新冻结。

原baremetal NUD worker源码另在宿主共享根上直接导入，不重写worker机器；[worker r2](../target/network-manual-apply/nud-worker-host-r2/development.json)已实际退出0：未批准/连续不可用/unsupported三条件均不安装、不降级，原100tick重试，无忙读，读取及16次provider上限分账。摘掉worker失败返回门的变体先严格编译成功后，指定单项必须命中NUD_WORKER_NO_FALLBACK/101；这只是host fixture，不称不支持CPU实际启动。worker r1因Stats::attempts实际u64而harness声明usize编译失败，仍failed，不计业务反例。

当前Service r7已实际退出0：[当前源码回归](../target/network-manual-apply/nud-service-r7/development.json)strict Clippy、2原定向及全部268 network_runtime通过（集合有重叠不累加）。采样controls-r2已完整1468共享/no_std通过，八项变体仍运行中，整批未退出前不认领全部通过。上述都是开发检查点，未提交/合main/双推；完整11类计划active。

## 2026-12-30开发历史：租约块I/O已双推，IPv6 NUD原缓存接线检查点

租约增量已按单中文提交→快进main→主线验收→分别双push/ls-remote→归属清理完成，main和两远端实际均dceffa67d0698e962ea020439d87322068aca9b7。[主线独立核验](../target/network-manual-apply/lease-block-main-verification-2026-12-30.json)实际核1553冻结输入、原件/导入件及15门；3个外部输入不冒称已提交。[主线实测](../target/network-manual-apply/lease-block-main-tests-2026-12-30.json)30定向及实际重建8boot通过，正式kernel/volume一致；[双远端交付](../target/network-manual-apply/lease-block-delivery-2026-12-30.json)及[归属回读](../target/network-manual-apply/lease-block-cleanup-2026-12-30.json)均退出0。47保护未变，AGENTS.md已在main历史且清理条款不变；无本块独占旧worktree，实际删除0目录/0字节，保留主仓target/必要证据/共享缓存/其他四worktree。不重跑租约整批。

当前分支codex/network-ipv6-nud，依[开发契约](network-ipv6-nud-contract.md)推进类别2.1原8槽共享缓存上的NUD，不重复已有RA/RS/SLAAC核心。新增src/network/ipv6/nud/状态转换模块，实际cargo test --offline --locked --lib network::ipv6::nud::tests:: -- --nocapture在显式16MiB栈下7 passed/0 failed；Queued/Submitted/Waiting、被动STALE、首用DELAY、三次实际提交及末次完整等待、确认/丢弃/溢出均有模块测试。随后python -X utf8 -B -u target/network-manual-apply/nud_state_development.py实际退出0，NUD_STATE_DEVELOPMENT_OK tests=7 controls=6 no_std=true production_cache_integrated=false formal=false；[开发原件](../target/network-manual-apply/nud-state-r1/development.json)保留原源/实际cap-3依赖身份及命令输出。独立原源no_std严格编译通过；六变体各先严格编译成功，再命中指定单测试业务断言，均退出101/0 passed/1 failed，不以编译失败或超时充数。

后续开发修订：上述7项/6变体是接线前nud-state-r1历史原件，不代表当前源码身份。当前src/network/engine/ipv6_nud/已接原8槽IPv4/IPv6共享缓存及原TX FIFO、Accepted/discarded回调，Service::advance驱动邻居维护；NA的Solicited/Override/Router、旧MAC数据和排队NS撤销均在原接收/最终交付门执行。默认显式ResolutionOnly保持旧有限解析，不宣称NUD；Detect必须由特权调用者在首次解析前启用，活条目不允许换模式。

当前开发命令python -X utf8 -B -u target/network-manual-apply/nud_cache_development.py --out-dir target/network-manual-apply/nud-cache-r9实际退出0：[原缓存r9](../target/network-manual-apply/nud-cache-r9/development.json)独立no_std严格编译、15项原缓存测试及全部564项core测试通过，显式宿主栈16MiB；15项包含在564中，不累加。原缓存测试覆盖初始多播及后续单播各3次Accepted与末次完整等待、被动STALE/首用DELAY、filter purge不清零、无新业务持续轮询、未知/缺选项NA、Override、真正RA默认路由撤销及替代选择、原IPv4共享8槽、link/身份与时间错误。

python -X utf8 -B -u target/network-manual-apply/nud_service_development.py --out-dir target/network-manual-apply/nud-service-r3实际退出0，[Service r3](../target/network-manual-apply/nud-service-r3/development.json)当前源码严格Clippy、2项定向及全部259项network_runtime根库测试通过，冻结前后身份一致。两定向实际走原Service/Runtime/transmit_owned：无新业务时继续3次单播NS、末次完整等待后重新多播解析；Network预算、Runtime Wait、backend背压/拒绝分别验证，NS仍归原WireCharge::Control。2项包含在259中，core、根库和共享根集合也有重叠，不相加。

[原缓存反事实r2](../target/network-manual-apply/nud-cache-controls-r2/development.json)8项均先-D warnings严格编译成功，再命中指定业务测试的101/0 passed/1 failed，覆盖可达期限、Accepted次数、末次等待、未发布确认、Override、Solicited、旧MAC数据purge和Router标志撤销。[Service必要性r2](../target/network-manual-apply/nud-service-control-r2/development.json)原共享根的同一指定测试先通过，只摘掉Service维护调用后严格编译仍通过，但单项真实报Network(WouldBlock)/101；不把编译失败、超时或“有调用没生效”当必要性通过。nud-cache-r7/r8、controls-r1和service-control-r1均为各自源码身份的历史开发来源，不外推为当前正式结果。

python -X utf8 -B -u target/network-manual-apply/nud_shared_development.py --out-dir target/network-manual-apply/nud-shared-r2 --control target/network-manual-apply/nud-service-control-r2 --baseline target/network-manual-apply/nud-cache-r9实际退出0，[共享根r2](../target/network-manual-apply/nud-shared-r2/development.json)原src/network_runtime/harness.rs的全部1451项测试、无过滤完整执行及严格no_std编译通过，实际smoltcp cap-3依赖和当前源逐件核同。该共享集包含原core/Service/用户运行模块的交叉测试，不与564/259或定向重复相加；未运行默认发行或来宾启动，不以宿主证明NIC/公网。

开发检查点命令python -X utf8 -B -u target/network-manual-apply/nud_checkpoint.py --out-dir target/network-manual-apply/nud-integrated-checkpoint-r1已实际退出0，[检查点](../target/network-manual-apply/nud-integrated-checkpoint-r1/checkpoint.json)为development_checkpoint_reviewed/formal=false：当前五批源逐件匹配、47保护未变，38成员[开发证据归档](../target/network-manual-apply/nud-integrated-checkpoint-r1/development-evidence.tar.gz)已安全再导入并逐成员核SHA，另重新打开core/Service两份源码归档逐件核原回执。归档SHA256为e516eb910afaacbce702976ddd2547d99d76bd1935c5488cf2a4a23f3009e440；归档包含本段添加检查点索引前的账本快照及失败原件，不冒充正式冻结或Git交付回执。

两处生产半提交均先原门实证再修复：nud-cache-r2在满原FIFO后残留新INCOMPLETE，指定测试退出101；现在成功入队前不安装新条目。nud-cache-r5在返回期限溢出前已入队重试NS，指定测试退出101；现在send和维护均先检完整重试期限。两红批原件保留；nud-cache-r4测试漏导入Matcher/Rule导致编译失败，仍判failed，不计业务反例。service-r1虽然原命令2/259通过，但冻结后源码变化，整批仍failed；service-r2仍因两处nonminimal_bool严格Clippy拒绝而failed。修复布尔门表达式后用r9/r3及新反事实批重跑，不修改或抵充旧失败批。

ReachableTime仍只是调用者参数，开发固定样本不是随机来源；真实采样/重采样、原批准熵服务接线、实际Ring3/NIC、正式矩阵和新源码反事实复核仍待完成。当前无本块正式回执、未提交/合main/双推，不声称NUD、类别2.1、长期运行、物理断电耐久或完整网络已完成；Windows配置/时钟改动0。后续仍须完成本块出口后单中文提交、main实测、分别双push/ls-remote及按归属清理；不能为赶交付先合局部开发代码。

## 2026-12-30当前状态：租约自动保存真实块I/O正式r1及独立往返通过

策略增量已单中文提交并快进main，Gitee/GitHub分别push及ls-remote核完整SHA 02a013bfd348ba85480866155dcc5ab885fdc941。[main身份](../target/network-manual-apply/policy-block-main-verification-2026-12-30.json)、[main实跑](../target/network-manual-apply/policy-block-main-tests-2026-12-30.json)、[双远端交付](../target/network-manual-apply/policy-block-delivery-2026-12-30.json)、[清理归属](../target/network-manual-apply/policy-block-cleanup-2026-12-30.json)均实际回读：30定向、实际默认发行重建及8boot通过，正式kernel/volume逐字相同；1549冻结中3个受保护外部输入不认领已提交，47保护未变。AGENTS.md已在main历史，无差异，不重复提交。仅主仓无本块独占worktree，删除0目录/0字节；主仓target/必要证据/共享cache/其他四worktree保留。

本块开发分支codex/network-lease-block-io，基线02a013bfd348ba85480866155dcc5ab885fdc941。[冻结合同](network-lease-block-io-contract.md)中的尚未验收是冻结时历史状态，本段以[正式回执](network-lease-block-acceptance-2026-12-30.json)更新：milestone_passed，不等于类别3.3或[完整计划](network-completion-plan.md)完成。

- 实跑 python -X utf8 -B -u tools/network/lease_block_formal.py --out-dir target/network-manual-apply/lease-block-formal-r1，退出0，LEASE_BLOCK_RESULTS_OK rust_tests=1434 boots=22 private_http=13 private_dns=26 power_loss=false。1553冻结输入及47保护输入结束逐件核验；1434共享Rust唯一身份、30定向、四no_std、fmt/strict Clippy；SDK I/O5286/5反例、reconcile77/7、request CLI2590/5、netd Apply1813/5、DHCP-only daemon4793/37及5监督反例、DHCP SDK1545/3均按当前源码重跑。宿主栈明确16MiB，不声称默认栈通过；原16384 ELF门与授权未扩大，syscall模型不冒充来宾。
- 当前默认发行实际重建/strict Clippy，三项真实qemu-io及两项采集生命周期控制通过。seed真实冷启动DHCP15并保存历史租约，再由手工42/24、DNS3、metric321持有。原CLI Clear提交tombstone后，新DORA/ARP取得15/metric100，再由原netd自动保存/data/netd.lease；故障命中这次租约事务，不是启动epoch或Clear。正常及五故障均Clear=0；五故障后manual读取78，ip/route/NSS/HTTP仍0，不把live联网当持久化确认。原服务一次20tick退避，新代际Ready前Failed105；无写风暴，原资源/DMA清退。
- CLI前73成功写/3flush/0错误；Clear窗口包含Clear自身及其后lease两次事务，none/payload/payload72/header/flush1/flush2的成功写/成功flush/失败写/失败flush分别为(146,6,0,0)/(73,3,1,0)/(144,3,1,0)/(145,4,1,0)/(145,3,0,1)/(146,4,0,1)。原始QMP回复、实际graph、设备身份及错误事件独立核验。首payload恢复Committed OLD，末payload/header/首flush恢复Previous OLD并核discarded_bank，末flush恢复Committed NEW但旧服务未确认，不补造耐久成功。
- 六场景各故障/同盘恢复加seed共13boot；每次原失败盘直接重启，不复制回seed、不清journal，完整disk/kernel/非journal身份及journal连续。每恢复都要求新DORA/ARP，历史15仅作option50偏好，本boot ACK前不得复活历史IPv4。最终160字节lease全部字段、序号及obtained与本boot ACK匹配；Rewritten与Unchanged分支显式分账，实际观测分支见原件，不外推未命中分支。13私网HTTP/26 fixture.elara DNS，新增公网/HTTPS0。
- 从实际seed原字节复制、不清journal，原manual_config_apply_ring3默认无后端三boot通过，原-drive命令无-blockdev/-qmp/-S；原max/qemu64冷暖四boot和network-config冷暖两boot完整回归通过，合计22boot。不拼开发批，不重复认领前块故障矩阵。
- 实跑 python -X utf8 -B -u tools/network/lease_block_verify.py --out-dir target/network-manual-apply/lease-block-formal-r1 --roundtrip target/network-manual-apply/lease-block-roundtrip-r1 --receipt docs/network-lease-block-acceptance-2026-12-30.json，退出0，LEASE_BLOCK_EVIDENCE_OK rust_tests=1434 boots=22 private_http=13 private_dns=26 roundtrip=true power_loss=false。独立原UART/QMP/有序逐帧peer/双bank复审，15项指定门语义破坏拒绝；完整684成员安全导出再导入后全语义复审通过。[归档](../target/network-manual-apply/lease-block-roundtrip-r1/evidence.tar.gz) SHA256为43e55e89d6c485682c522ea4c4a35b88d9a438e6e4c9f8559aa5050702707359。

开发r1正常三boot/raw行为通过，但cost tuple经JSON变list导致runner严格往返退出1，整批仍failed；[失败修订](../target/network-manual-apply/lease-block-r1-review.json)与源码归档保留。根修JSON API后开发r2七boot/raw review/叶审计通过，1202输入改前逐件核后归档；这些不是正式批，不拼接。本块精确7文件（合同、network/resume、三个新工具、正式回执），生产Rust/C/SDK/授权未改，47保护不混入。AGENTS.md已在b1d4463提交，main含清理规则，不重复提交。

正式通过不是Git交付证明。main核验/实际重建30定向及8boot、分别双push/ls-remote、归属清理依次运行已存在的target/network-manual-apply/lease_block_verify_main.py、lease_block_main_tests.py、lease_block_deliver.py、lease_block_finish_delivery.py；实际状态只认同目录lease-block-main-verification/main-tests/delivery/cleanup-2026-12-30.json的回读。仅主仓，无本块独占旧worktree；主仓target、必要证据/共享缓存及其他四worktree保留，清理候选0。TCG虚拟块I/O错误不是物理磁盘故障/主机掉电；物理断电耐久、真实长期运行、Ring3 IPv6 sibling及其余完整计划仍未完成，Windows配置/时钟改动0。

## 2026-12-30：DHCP策略真实块I/O与同盘恢复正式r1通过

基线main为1a7ecd466ff094958f963d618bd60b5a8c128e5e，开发分支codex/network-policy-block-io。本段更新[冻结合同](network-policy-block-io-contract.md)中冻结时尚未验收的历史状态；[正式回执](network-policy-block-acceptance-2026-12-30.json)已为milestone_passed，不等于类别3.3或[完整计划](network-completion-plan.md)完成。

- 实跑python -X utf8 -B -u tools/network/dhcp_policy_block_formal.py --out-dir target/network-manual-apply/policy-block-formal-r1，退出0，POLICY_BLOCK_RESULTS_OK rust_tests=1434 boots=22 private_http=13 private_dns=26 power_loss=false。1549冻结输入、47保护输入结束逐件重核；1434共享Rust唯一身份、30定向、四no_std、fmt/strict Clippy，SDK I/O5286/5反例、reconcile77/7、request CLI2590/5、netd Apply1813/5、DHCP-only daemon4793/37及5监督反例、DHCP SDK1545/3全部当前源码重跑。宿主栈仍16MiB，syscall模型与真实来宾分账，ELF原16384门未扩大。
- 原默认发行实际重建/strict Clippy；seed加none/payload/payload72/header/flush1/flush2各故障及同盘恢复，共13boot。完整160字节策略OLD=0/4000/4/1000/10000/321、NEW=0/7000/3/2000/20000/322；policy保存/show仅改变next-boot文件，当前手工42/321仍正常NSS/HTTP。五故障set/show均78，不能默认回退；同boot再set仍78且无额外块写/flush，原服务一次20tick退避后新代际Ready前Failed105，原资源/DMA清退。
- CLI前精确73成功写/3成功flush/0错；六场景CLI窗口成功写/成功flush/失败写/失败flush依次(73,3,0,0)/(0,0,1,0)/(71,0,1,0)/(72,1,1,0)/(72,0,0,1)/(73,1,0,1)。原始QMP回复、实际graph/错误事件/后端身份均独立核验。首payload恢复Committed OLD，末payload/header/首flush恢复Previous OLD并核discarded_bank，末flush恢复Committed NEW；末flush旧CLI仍未确认，不保证未写入，不能事后改判成功。
- 六场景均用失败后原盘直接重启，kernel/full-disk/非journal身份及journal连续，不复制回seed。恢复实际show选中值、再保存NEW成功，随后Clear手工配置才由原netd全新DORA/ARP、实际15/metric322/NSS/HTTP，最终manual tombstone及本次ACK完整租约匹配。合计13私网HTTP/26 fixture.elara DNS；新增公网/HTTPS0。原NETD_POLICY每代际仅打一次，不假造Clear后的全字段日志；完整记录/next-boot六字段与实际生效route分层，不宣称重试时长、耗尽或所有六字段动态行为均已验收。
- 实际seed原字节复制、不清journal，原manual_config_apply_ring3默认无后端三boot和原-drive命令通过，无-blockdev/-qmp/-S；原max/qemu64冷暖四boot、network-config冷暖两boot完整回归重新通过。正式合计22boot，不将前块故障矩阵重复加入。
- 实跑python -X utf8 -B -u tools/network/dhcp_policy_block_verify.py --out-dir target/network-manual-apply/policy-block-formal-r1 --roundtrip target/network-manual-apply/policy-block-roundtrip-r1 --receipt docs/network-policy-block-acceptance-2026-12-30.json，退出0，POLICY_BLOCK_EVIDENCE_OK。独立原UART/QMP/逐帧peer/双bank、15项指定门语义破坏拒绝、完整684成员安全导出再导入全语义复审通过。[归档](../target/network-manual-apply/policy-block-roundtrip-r1/evidence.tar.gz)摘要以正式回执为准。开发r1及历史native仅用于叶审计校准，没有拼批或改旧失败批。

本块精确7文件（合同、network/resume、三个新工具、正式回执），生产Rust/C/SDK/授权未改。AGENTS.md已在b1d4463提交且main包含原worktree清理规则，不制造重复提交。Git交付只认[main核验助手](../target/network-manual-apply/policy_block_verify_main.py)、[main实际重建八boot助手](../target/network-manual-apply/policy_block_main_tests.py)、[分别双推助手](../target/network-manual-apply/policy_block_deliver.py)、[交付回读归属助手](../target/network-manual-apply/policy_block_finish_delivery.py)的现场回执，不由正式通过推定已推送。main出口为30定向、实际重建策略五boot及原默认无后端三boot、正式kernel/volume身份核对。仅用主仓，没有本块独占旧worktree；主仓target、必要证据/共享cache/其他四worktree保留，清理候选0。物理断电、真实长期运行、租约真实I/O失败及其余完整计划继续，Windows配置/时钟修改0。

## 历史开发：手工块I/O已交付，继续DHCP策略真实I/O增量

前块正式22boot及588成员往返已通过，main额外30定向与5次实际重建启动均退出0；[主线核验](../target/network-manual-apply/block-main-verification-2026-12-30.json)、[main实跑](../target/network-manual-apply/block-main-tests-2026-12-30.json)、[双远端交付](../target/network-manual-apply/block-delivery-2026-12-30.json)、[清理归属](../target/network-manual-apply/block-cleanup-2026-12-30.json)均已回读。本地main和最近实跑ls-remote的Gitee/GitHub main均1a7ecd466ff094958f963d618bd60b5a8c128e5e；单中文提交精确10件。AGENTS.md已包含于main历史，worktree清理条款未变；本块没有独占旧worktree，实际删除0目录/0字节，主仓target/共享缓存/其他四worktree保留。

下一块开发分支codex/network-policy-block-io，仍按类别3.3推进，不将手工文件I/O结果直接外推为DHCP策略CLI或租约全部通过。[dhcp_policy_block_ring3.py](../tools/network/dhcp_policy_block_ring3.py)实际开发r1正常/末payload/末flush七boot已退出0；独立policy_block_review.py重读原始UART/QMP/peer/journal后输出POLICY_BLOCK_RAW_REVIEW_OK boots=7 http=7 dns=14 formal=false。末payload恢复Previous OLD、末flush恢复Committed NEW但旧CLI仍78，三恢复均重写NEW并Clear后真实DORA/ARP/NSS/HTTP、路由322及本次ACK租约匹配。开发来源1199输入及47保护逐件核后单独归档，不能抵充当前正式工具闭包。复用原/data/netd.policy、原CLI、Journal/VirtIO及显式后端，不改生产权限。

旧值为0/4000/4/1000/10000/321，新值0/7000/3/2000/20000/322，先以手工42/321保持原联网，故障后同盘恢复和重写，最后Clear手工配置才检验实际新DHCP路由metric322及真实DORA/ARP/NSS/HTTP。show是next-boot文件观察，不冒充已生效策略；错误不得静默回默认。[冻结合同](network-policy-block-io-contract.md)、[formal](../tools/network/dhcp_policy_block_formal.py)与[verifier](../tools/network/dhcp_policy_block_verify.py)现已创建；policy_block_calibrate.py实际七boot/历史native叶审计和route见证摘除拒绝通过，三个工具编译通过。原NETD_POLICY只按代际打印一次，不能冒充Clear后的全字段通知；独立核160字节/六字段及实际生效route。下一步正式22boot、1434共享/30定向/四no_std、当前原生/默认回归及15门拒绝/完整往返，再main实测与双推。当前无正式回执，未提交/合main/双推；物理断电、真实长运行及其余类别继续待办，完整计划active。

## 2026-12-30：真实块I/O故障与同盘恢复正式r1通过

开发基线cca3848ff94ff292b23924fd6d11ca9548205466；本块开发分支codex/network-manual-block-io。实际运行[正式入口](../tools/network/manual_config_block_formal.py)和[独立入口](../tools/network/manual_config_block_verify.py)均退出0，输出MANUAL_BLOCK_RESULTS_OK及MANUAL_BLOCK_EVIDENCE_OK；[正式回执](network-manual-block-acceptance-2026-12-30.json)为milestone_passed。冻结1545项输入及[合同](network-manual-block-io-contract.md)，1434唯一共享Rust/30定向/四no_std/fmt/strict Clippy通过；共享栈显式16MiB，不声称默认栈通过。原生SDK I/O5286/5对照、reconcile77/7对照、request CLI2590/5对照、netd Apply1813/5对照均当前源码严格编译重跑，保持原ELF容量；syscall模型与实际来宾分开记账。

正式22启动由13故障/恢复、3默认无后端兼容、6原回归组成：实际重建当前默认发行/strict Clippy，seed一启动；正常控制及首payload/末payload/header/首flush/末flush六场景各两启动。实际QEMU11.1.0两工具版本与SHA另记emulator.json。CLI前精确73成功写/3成功flush/0错误，六场景CLI窗口成本分别(73,3,0,0)/(0,0,1,0)/(71,0,1,0)/(72,1,1,0)/(72,0,0,1)/(73,1,0,1)。五故障均有绑定原VirtIO后端的BLOCK_IO_ERROR，保存及随后desired读取78/error5、没有Saved，live42/321且原NSS/HTTP仍工作；同boot再次保存78且没有新增块写/flush，原netd20tick退避后新实例Ready前Failed105，没有风暴，最终原资源/DMA清退。

每次失败后的原盘直接重启，前后完整disk/kernel/非journal区域身份与journal字节连续，不复制回seed。首payload实际Committed42；末payload/header/首flush为Previous42并核实际丢弃bank；末flush为Committed43。所有恢复随后实际保存43并NSS/HTTP，13boot合计19私网HTTP及38 fixture.elara DNS。**末flush失败仍是未确认提交，不保证未写入；新boot成功选43不将旧boot改判Saved。** 独立读取原始UART/QMP回复/有序peer/双bank完整192字节desired字段及序号，不依赖development汇总。

默认兼容从真实seed原字节复制、不清空journal，实际执行原Apply/恢复Clear/tombstone三boot，原-drive命令无-blockdev/-qmp/-S；原max/qemu64冷暖四boot与network-config冷暖两boot的完整原场景及构建/Clippy重新通过。后端三项真实qemu-io与两项非Ring3采集生命周期控制通过；开发lifecycle-r1误复用exclusive目录失败仍保留，不改旧批/不拼批。13项独立语义破坏精确命中scope、共享身份、内核features/source、错误计数/提前错误/错误事件、实际graph、非journal盘身份、恢复连续性、live地址、恢复选择、默认命令门。完整588成员安全重导入后再次全语义复审；[归档](../target/network-manual-apply/block-roundtrip-r1/evidence.tar.gz)SHA及成员数以正式回执为准。冻结合同中的“尚未完成/无正式回执”为冻结时历史状态，由本段实际结果更新，不回写冻结原件。

本块精确10件提交文件（9归属加正式回执），47件保护输入不混入；AGENTS.md已在b1d4463提交，当前主线须核仍含worktree清理条款。实际Git交付只读[main核验助手](../target/network-manual-apply/block_verify_main.py)、[main实际五boot重建助手](../target/network-manual-apply/block_main_tests.py)、[分别双推助手](../target/network-manual-apply/block_deliver.py)、[交付回读清理助手](../target/network-manual-apply/block_finish_delivery.py)对应现场回执，不由正式通过推定已推送。本块只用主仓，没有独占旧worktree，主仓target、必要证据、共享缓存和其他四worktree保留；清理候选0。生产Rust/C/SDK/授权和Windows配置/时钟均未改。

本次是TCG真实来宾虚拟块I/O错误，不是物理硬盘故障或主机断电耐久；新增公网0。类别3.3其余必要配置/断电、Ring3 IPv6 sibling与真实长运行等仍按完整计划继续，complete_category_3_3=false、complete_network_plan=false。

## 历史开发：真实来宾块 I/O 故障观察（不抵充正式交付）

基线 main/HEAD 仍为 cca3848ff94ff292b23924fd6d11ca9548205466，前块 accepted stream 已交付，不重复提交。当前分支 codex/network-manual-block-io，范围和未完成出口见[本块合同](network-manual-block-io-contract.md)。新增 blkdebug 后端、Ring3 runner 和独立原始证据审计器；共享 default_boot 只新增显式 opt-in 参数，默认命令不变，生产 Rust/SDK/授权未改。

实际命令 python -X utf8 -B -u tools/network/manual_config_block_ring3.py --out-dir target/network-manual-apply/block-ring3-r4 --kinds none payload header flush1 flush2 退出0。当前默认发行实际重建/strict Clippy 后，seed 加五个相同复制盘场景共6次真实启动退出33；去规则保存成功切到43/322，四故障保存和随后文件读取均78/error5、未报告Saved，live仍42/321。原受管服务只发生一次20 tick退避，再启动于Ready前Failed105；控制台及原资源/DMA清退正常。独立实际命令 manual_config_block_audit.py --out-dir target/network-manual-apply/block-ring3-r4 --receipt target/network-manual-apply/block-r4-audit.json 输出 MANUAL_BLOCK_RAW_AUDIT_OK cases=5 formal=false，不信任开发汇总。

QMP在CLI前均严格为73成功写/3成功flush/0错误（init原service.epoch提交）；CLI窗口的成功写/成功flush/失败写/失败flush分别为none=(73,3,0,0)、payload=(0,0,1,0)、header=(72,1,1,0)、flush1=(72,0,0,1)、flush2=(73,1,0,1)。四故障均有绑定asyncblock实际VirtIO后端的一个BLOCK_IO_ERROR/report事件。前payload保留完整旧bank；header/首flush留下校验不完整的新payload并选旧42；末flush虽然旧boot未确认，盘面已有完整新43，不能误判为保证回滚。r4审计回执的旧字段remount仅表示离线盘面选择预测，尚无r4实际重启恢复，后续工具已改为disk_selection避免混淆。

此前block-backend-r1/r2/r3和block-ring3-r1/r2/r3仍失败，原因与修订见合同，不拼批。尤其r3注入提前命中启动epoch而退出35，不算CLI故障通过，不绕过持久服务身份。独立4KiB盘预检block-backend-r4通过3项，只证明后端，不抵充Ring3或正式验收。

全新block-ring3-r5现已退出0，输出MANUAL_BLOCK_RING3_DEVELOPMENT_OK cases=6 boots=13 formal=false；[开发记录](../target/network-manual-apply/block-ring3-r5/development.json)包括正常控制与五种故障各故障/同盘恢复，加seed共13启动。新增payload第72扇区失败精确成本=(71,0,1,0)，五故障后同boot再次保存均78且未再下发块写/flush；故障boot原NSS/HTTP仍使用42，重启实际挂载并成功重新保存43。payload首扇区恢复Committed42，late payload/header/首flush恢复Previous42，末flush恢复Committed43但旧boot仍未确认，无事后改判成功。

实际独立命令 python -X utf8 -B -u target/network-manual-apply/block_r5_review.py 退出0，输出MANUAL_BLOCK_R5_RAW_REVIEW_OK boots=13 http=19 dns=38 counterfactual_refusals=3 formal=false。[只读复审](../target/network-manual-apply/block-r5-independent-review.json)重新核原始UART/QMP/peer字节、实际DATA_RECOVERY类型与序号、失败后journal-after等于恢复前journal-before、同盘恢复/再写及清退；共19次私网HTTP、38次fixture.elara DNS，公网0。三项纯内存观察器反事实分别去掉错误计数/错误事件/把错误提前到CLI前，均命中指定拒绝门，不冒称摘除了生产内核门。所有构建输入在未变更时按sources.json逐件核对后归档，入口为target/network-manual-apply/block-r5-frozen-sources.tar.gz；不是完整正式证据包或已通过往返。

下一步仍须完整冻结正式矩阵、受影响回归、独立语义破坏与安全导出再导入，之后才单提交/main实测/双推与ls-remote/归属清理。本增量未提交，当前无活跃进程；不得重跑已通过开发批或把13boot冒称正式。47件外部保护输入已逐件核不变；AGENTS.md已在b1d4463提交；主仓target、共享缓存和其他worktree不删。真实物理断电、类别3.3、其余全计划仍未完成，Windows配置/时钟修改0。

## 2026-12-30：真实入站accepted stream及dup跨手工配置切换正式通过

本段取代下面开发阶段的当前判断；[冻结合同](network-manual-accepted-contract.md)与[正式回执](network-manual-accepted-acceptance-2026-12-30.json)只验收本增量，不等于类别3.4或[完整网络计划](network-completion-plan.md)完成。

- 实跑python -X utf8 -B -u tools/network/manual_config_live_accept_formal.py --out-dir target/network-manual-apply/accept-formal-r3，退出0，MANUAL_ACCEPT_RESULTS_OK rust_tests=1434 positive_boots=12 refusal_boots=6 accepted_tcp_streams=9 accepted_dns=9 complete_category_3_4=false。1434共享Rust唯一身份、30定向、四no_std、格式/严格Clippy通过；宿主沿用16MiB栈，不宣称默认栈。12正向为新accepted同盘3boot、旧live同盘3boot、原max/qemu64冷暖4boot和network-config冷暖2boot；另6拒绝boot单列，总18boot。
- [真实Ring3探针](../src/user_runtime/apps/net_manual_accept/README.md)实际ELF16240字节，严格freestanding/W^X/无依赖/无undefined，原16384门不变。共享helper抽取后旧live ELF仍14848字节、SHA逐字不变。生产Rust、SDK、Runtime和授权未改；默认CLI仍54000..54015，54001的lifetime历史关闭后仍Invalid。
- 私网peer从10.0.2.80:80主动SYN到来宾42:54001，真实SYN/ACK、ACK、Ring3 accept及peer地址/端口/reserved校验；accepted原引用第一轮双向payload，dup先精确TooManyFiles，再释放旧主动TCP一个引用但保留其dup，dup accepted并关闭accepted原引用，由accepted dup第二轮双向传输。每boot被动1流内2轮，不误计成2条连接。
- same仅metric321→322、address42→43/322、clear后全新DORA/ARP的15/100；每次原CLI实际前后读回。跨切换持有accepted dup、旧主动TCP dup及DNS-bound UDP；新Ready后旧accepted四操作BadHandle、旧listener accept BadHandle、旧ticket Stale、UDP收发Stale及首次Disabled/Closed。两旧描述符仍占原2对缓冲，新54002先TooManyFiles；释放旧主动dup但保持accepted dup后，新TCP/DNS及双向FIN/quiescence恢复，直到新流结束旧accepted仍不复活。新profile共9TCP流/9DNS，其中3被动流6轮payload；旧live兼容另6TCP/6DNS。新增公网/HTTPS为0。
- 六个严格编译的真实Ring3源码对照分别命中peer身份234、省略主动原引用close242、省略accepted原引用close240、用闭原引用替代dup237、省略旧主动dup释放231、错期望buffer errno243；全部原资源/DMA清退。这是观察器/操作必要性，不冒称内核权限摘除。负例专用RefusalFixture仅对精确tuple/payload拒绝单独记账，继续完整采集且不ACK/不计成功stage；正向peer从未放宽。非空内存控制证明拒绝后继续采集、无ACK且意外错误仍传播。
- 实跑python -X utf8 -B -u tools/network/manual_config_live_accept_verify.py --out-dir target/network-manual-apply/accept-formal-r3 --roundtrip target/network-manual-apply/accept-roundtrip-r3 --receipt docs/network-manual-accepted-acceptance-2026-12-30.json，退出0，MANUAL_ACCEPT_EVIDENCE_OK。独立核实际ELF/kernel/原25启动文件及两个0555目录、原始UART/peer有序逐帧、IPv4/TCP/UDP校验和、主动/被动握手、seq/ACK/精确无隙payload、FIN、DNS5e01/5e03/5e02、触发先于入站SYN、全部退出、双bank及最终盘。新peer2正例/12拒绝、wire21拒绝；旧peer10/wire13拒绝重跑；两profile均补合法SYN重传正例及相同完整拒绝门。独立verifier另34项语义破坏命中指定门。
- 完整199成员安全重导入后全部语义复审，归档SHA-256为0cade27f9d839fd3bc877292e974c8bceaa6db893cb2011c616508ccf4817bb5。selected-origin只保留前Apply formal-r4七件必要来源，不冒充旧完整包；源逐件仅记录CRLF/LF等价，重导入不依赖旧来源目录或native缓存。
- [r1失败修订](../target/network-manual-apply/accept-formal-r1-review.json)及[r2失败修订](../target/network-manual-apply/accept-formal-r2-review.json)保留failed。r1负例parser正确拒绝后退出采集造成见证不齐，期间修复也触发回归冻结守卫；r2的删末帧对照错误依赖随机最后方向。现明确选TX、摘全部旧主动重传SYN并验证对照含义不随合法重传改变；另回执重复Windows字段API错误已在新冻结前修正。没有降低生产阈值、改旧批或拼批。

本块精确20文件（含正式回执），47外部保护输入不混入。AGENTS.md已在b1d4463基线提交，需核main仍含原worktree清理规则，不为无变化重复提交。正式结果不自动证明Git交付：[主线核验助手](../target/network-manual-apply/accepted_verify_main.py)、[main实际重建/三boot助手](../target/network-manual-apply/accepted_main_tests.py)、[双远端交付助手](../target/network-manual-apply/accepted_deliver.py)及[交付回读/归属清理助手](../target/network-manual-apply/accepted_finish_delivery.py)各自对应现场回执才是证据。无本块旧worktree，清理0目录/0字节；主仓target、必要正式/失败证据、共享缓存及其他四worktree保留。

仍无新增Ring3 IPv6 sibling、真实磁盘I/O故障/断电耐久或真实长运行验收；完整计划继续active，Windows配置/时钟修改0。后续按原计划继续补配置关联对象及实际存储故障/长运行，不将本块扩张为整个类别或网络完成。

## 历史开发（2026-12-30）：真实入站与accepted stream跨切换开发通过，准备正式r3

当前分支codex/network-manual-accepted-streams，基线013de74f447a93c558b368d4e3eef8b1a10fba5f。前块真实持有句柄增量已main验证、双远端完整SHA核对，见[交付](../target/network-manual-apply/live-delivery-2026-12-30.json)；不重做旧增量。[新探针](../src/user_runtime/apps/net_manual_accept/README.md)和[冻结合同](network-manual-accepted-contract.md)只定义本块，尚未正式验收/提交。

实际开发命令manual_config_live_accept_ring3.py的accept-ring3-r6退出0，same/address/clear三次真实同盘启动均有实际入站握手、accept、peer字段校验、accepted原引用及dup两轮双向传输，跨配置变更后旧accepted四操作BadHandle，新流完成后仍不复活。独立manual_config_live_wire.audit(...,accepted=True)重核三份原始UART/peer均通过，旧live原三场景亦通过。每boot3TCP流/3DNS，accepted内两轮只计一流；旧runner固定2的统计已修正，正式必须以新冻结重跑，r6不作正式拼接。

原每进程8句柄、实际发行2对TCP缓冲先精确TooManyFiles，再按原引用生命周期释放，未扩大权限/容量、未清54001端口lifetime历史；accepted dup一直持有至新流结束。共享helper提取后旧ELF开发编译14848字节、逐字SHA不变，新ELF16240≤16384。生产Rust、SDK、Runtime未改。

实际命令manual_config_live_accept_controls.py的accept-controls-r2退出0：peer2正例/12拒绝、独立wire1正例/21指定门拒绝。accept-necessity-r2六个严格编译的真实Ring3源码变体分别命中234/242/240/237/231/243；是观察器/操作必要性，不冒称内核权限摘除。r1把“省略close导致stale测试串被peer拒绝”错当意外错误而failed，见[原始修订](../target/network-manual-apply/accept-necessity-r1-review.json)；r2仅该两个负例允许精确payload拒绝且必须有wire原因，正向绝不放宽。

下一条完整正式命令为python -X utf8 -B -u tools/network/manual_config_live_accept_formal.py --out-dir target/network-manual-apply/accept-formal-r3；1434共享/30定向/四no_std/strict、12正向boot+6拒绝boot，随后独立verify及完整安全往返。AGENTS.md已在b1d4463提交，47保护输入不混入；未进入本块main/双推步骤，无对应旧worktree，清理0。类别3.4、Ring3 IPv6 sibling、实盘I/O/断电、真实长运行和完整计划仍未完成，Windows配置/时钟修改0。

正式r1已failed，不抵充r2：负例peer拒绝后退出采集导致UART/backend TX不等；回归虽完成六boot，但并发观察器修复触发原源码冻结守卫。另发现回执API重复Windows字段，仅本地复现、未创建回执。已根修为负例专用精确拒绝记账后继续完整采集、不ACK/不计成功stage，新增非空采集控制；见[失败修订](../target/network-manual-apply/accept-formal-r1-review.json)。dev necessity-r3六变体已通过，r2须全新冻结并完整重跑，不拼批。

正式r2已failed：accepted三boot和原6boot回归通过，但删peer末帧对照依赖最后方向，实际RX却固定期望TX门，正确拒绝被判为错门。已改为明确选TX，并摘除全部旧主动重传SYN；新旧两profile均增加合法SYN重传正例及完整拒绝门不变控制。五份真实历史raw已重放验证，见[失败修订](../target/network-manual-apply/accept-formal-r2-review.json)。原件不改判；r3再次完整新冻结，后续不在活跃矩阵中编辑任何冻结源码。

## 2026-12-30：真实持有旧TCP/dup、UDP与监听的手工切换正式验收通过

本段取代下面开发阶段的当前状态判断；[冻结合同](network-manual-live-contract.md)与[正式回执](network-manual-live-acceptance-2026-12-30.json)定义本增量，不等于类别3.4或[完整网络计划](network-completion-plan.md)完成。

- 实际正式命令：python -X utf8 -B -u tools/network/manual_config_live_formal.py --out-dir target/network-manual-apply/live-formal-r2，退出0，输出 MANUAL_LIVE_RESULTS_OK rust_tests=1434 boots=9 private_tcp=6 private_dns=6 complete_category_3_4=false。1434共享Rust唯一身份、30定向、四no_std、格式/严格Clippy、原max/qemu64冷暖4boot和network-config冷暖2boot均通过；仍使用既有16MiB宿主测试栈，不宣称默认栈通过。
- [有界Ring3客户端](../src/user_runtime/apps/net_manual_live/README.md)实际ELF14848字节，严格freestanding、原16384门、W^X、无依赖/undefined；只写原期望文件，无op15，原受管netd/Runtime/权限不变。原默认CLI授权54000..54015；关闭监听不回收lifetime端口历史，54001再次connect明确Invalid，新流用原授权54002，未扩门。
- 本块同一真实磁盘3boot：same仅metric321→322、address42→43/322、clear42→完整新DORA/ARP的15/100；每次由原netcfg/ip前后实际读回地址及路由。每boot同进程先真实DNS与TCP双向，再持有旧TCP/dup、DNS-bound UDP及backlog1监听跨切换；旧ticket Stale，旧TCP原/dup四操作BadHandle，旧UDP收发Stale且首次Disabled原因/Closed，旧listener accept BadHandle。关闭原引用、新建流、关闭新流均不复活旧dup；新ticket DNS和新TCP双向/双向FIN/原quiescence通过，资源与DMA清退完整。共6 TCP双向传输、6 DNS往返，新增公网/HTTPS请求0。
- 独立命令：python -X utf8 -B -u tools/network/manual_config_live_verify.py --out-dir target/network-manual-apply/live-formal-r2 --roundtrip target/network-manual-apply/live-roundtrip-r2 --receipt docs/network-manual-live-acceptance-2026-12-30.json，退出0，输出 MANUAL_LIVE_EVIDENCE_OK rust_tests=1434 boots=9 private_tcp=6 private_dns=6 roundtrip=true complete_category_3_4=false。直接复核原始UART/peer逐帧、IPv4/TCP/UDP校验和、握手/seq/ACK/精确数据/FIN、DNS事务5e01/5e02、状态序列、全部CLI退出、同盘双bank及最终期望/磁盘。HELD前握手和数据完成；纯延迟ACK仅可在HELD至REVOKED间，REVOKED后无旧非reset报文，不将应用接收完成冒称ACK已flush。
- Peer内存控制2正例/10拒绝、独立wire1正例/13拒绝；独立verifier另拒绝22种语义破坏并核命中指定门，包括重算校验和的TCP seq/DNS破坏、保留其他绑定后才破坏kernel features及重算TAR校验和的信任目录mode。完整121成员安全重导入后全部语义复审，归档SHA-256为7e2b14adf9d5524997a9acdf877214d0d8c4da4bb98d9feea75827a2c85747aa。
- 自包含selected-origin只保留前块formal-r4七件必要来源，明确不是完整旧正式包；核原严格kernel/features/源逐件身份，仅记录CRLF/LF等价。原25普通启动文件及mode/内容、etc与etc/tls两个0555目录均保留，仅追加probe到新复制盘，重置/data也仅作用新复制盘。重新导入复审不依赖旧formal-r4目录或旧native依赖缓存。
- [r1拒绝记录](../target/network-manual-apply/live-formal-r1-audit-failure.json)保留：r1矩阵9boot通过，但旧新审计器把原boot_trust要求的两个只读目录误当普通文件而退出1；判据错，不改生产或阈值。修订后重新冻结并完整跑r2，不拿修改过的审计器回写r1通过。开发对照曾误选status=0x41子串，现只改完整status=0换行并验证指定语义门；开发诊断不作正式批拼接。

本块归属为12文件加正式回执，47保护输入逐件不变。AGENTS.md已在前基线提交b1d4463，含归属worktree清理规则，不重复造提交。正式验收不自动证明Git交付；[主线核验助手](../target/network-manual-apply/live_verify_main.py)、[实际main重建/三boot助手](../target/network-manual-apply/live_main_tests.py)、[分别push/ls-remote助手](../target/network-manual-apply/live_deliver.py)和[交付回读/清理助手](../target/network-manual-apply/live_finish_delivery.py)产生的现场回执才是交付证据。无对应旧worktree时清理0；主仓target、必要正式证据、共享缓存及其他四worktree保留。

范围仍明确不足：只证明持有backlog监听句柄，不是实际入站/accepted stream跨切换；没有新增Ring3 IPv6 sibling存活证据。真实磁盘I/O故障/断电耐久、真实长运行及完整计划其余类别继续推进，Windows配置/时钟修改0。下一可验收增量优先补真实入站及accepted stream，仍按实现/验收→单提交→main→双远端完整SHA→按归属清理闭环。


## 2026-12-30：Apply已双远端交付，真实持有句柄切换开发继续

前一增量已单提交并快进main：c0d61bd552345441885fa65dbf48a218f9028ef5，53文件，中文提交“实现手工IPv4期望配置应用与清除并通过1434项测试和15次启动”。[主线核验](../target/network-manual-apply/main-verification-2026-12-30.json)为main_verified；1518冻结输入中1515件与主线语义一致（1085件仅CRLF/LF等价），3件受保护外部输入明确不冒称已提交。47保护摘要不变；AGENTS.md在基线b1d4463中，主线blob保持相同。[交付回执](../target/network-manual-apply/delivery-2026-12-30.json)为delivered，两个远端各push0并各ls-remote核完整SHA一致，原始输出已回读。[清理回执](../target/network-manual-apply/cleanup-2026-12-30.json)无本块旧worktree，0目录/0字节；主仓target/共享缓存和其他4worktree保留。

main补测的[30项定向](../target/network-manual-apply/main-tests-2026-12-30.json)按原16MiB宿主测试栈通过；另一次漏设该合同的直接cargo调用栈溢出，[失败观察](../target/network-manual-apply/main-default-stack-observation-2026-12-30.json)保留，不改判默认栈通过或回写正式批。

当前新分支codex/network-manual-live-sockets，HEAD仍上述已交付提交；新增[Ring3持有句柄探针](../src/user_runtime/apps/net_manual_live/README.md)及build/peer/runner，尚未提交。它没有op15，只保存受保护期望，使用原受管netd和原Runtime/授权。实际命令 `python -X utf8 -B -u tools/network/manual_config_live_build.py --out-dir target/network-manual-apply/live-build-r7` 退出0：ELF14848字节，原16384门/严格编译/W^X/无依赖/无未定义符号通过。随后 `python -X utf8 -B -u tools/network/manual_config_live_ring3.py --source target/network-manual-apply/formal-r4 --binary target/network-manual-apply/live-build-r7/net-manual-live --out-dir target/network-manual-apply/live-ring3-r7` 退出0，输出 `MANUAL_LIVE_RING3_DEVELOPMENT_OK boots=3 formal=false`，[开发回执](../target/network-manual-apply/live-ring3-r7/development.json)不能抵充正式验收。

三次同盘默认20M/smp2：同址仅metric321→322、42→43、Clear→DHCP15；每boot6项原CLI实际地址/路由前后读回、TCP前后双向传输和DNS前后往返。切换时持有旧TCP/dup、DNS-bound UDP、backlog1监听；旧TCP四种操作BadHandle、UDP收发Stale/Closed、旧ticket查询Stale及监听accept BadHandle，新ticket/新TCP恢复、旧dup不复活、最终资源清退均实测。仅证明持有监听句柄，尚未证明该监听收到真实入站或accepted stream跨变更。原生产Rust/SDK/授权未改；复用上块实际kernel并核原冻结源码，只声明记录的CRLF/LF等价，追加探针和重置/data均仅在新复制盘。

开发失败就地留档：live-ring3-r1只在复用源逐字摘要门失败（合main换行变更）；r2/r3是新判据错误，原DNS绑定在PendingManual锁存Unavailable/Disabled/Closed，不应强行改成最终Stale，r3已取到精确原始状态及收发Stale。r4遇原端口lifetime非复用；现先断言监听旧54001即使关闭仍Invalid，再使用原默认54000..54015授权中的54002，未扩大权限。更早本块文档的“有限54000..54001”只准确对应DHCP配置Shell profile，不能当默认发行实际授权；此处按源常量及真实54002传输纠正。r5开发三boot通过但初始metric读回不足；尝试补全op7 SDK的live-build-r6实际17152字节被容量门拒绝。r7不删校验、不扩门，复用原ip独立ELF对PREPARE/LIVE地址和路由读回后完整重跑三boot通过。所有失败不计通过、不覆盖原件。

下一步：给本增量补正式冻结合同、peer/观察器非空正反控制、共享/受影响兼容回归、独立原始UART/peer/TCP/DNS/实际ELF与启动卷审计及证据导出再导入，才按同样单提交/main/双远端/归属清理交付。类别3.4、实盘I/O故障/断电、真实长运行和完整计划仍未完成；Windows配置/时钟修改0，清理范围没有扩张。

## 2026-12-30：手工期望文件、受管Apply/Clear及真实应用恢复正式通过

本段取代下列开发及失败记录中的当前状态判断，历史失败批不改判。范围和全部必要门见[冻结合同](network-manual-apply-contract.md)，[正式回执](network-manual-apply-acceptance-2026-12-30.json)为milestone_passed；类别3.4和[完整计划](network-completion-plan.md)仍未完成。

- 真实命令 `python -X utf8 -B -u tools/network/manual_config_apply_formal.py --out-dir target/network-manual-apply/formal-r4` 退出0，输出 `MANUAL_APPLY_RESULTS_OK rust_tests=1434 boots=15 public_https=4 complete_category_3_4=false`。1518输入、16顶层步骤，1434共享Rust/30定向、四no_std、格式、严格Clippy和实际默认发行内核构建均通过。首次手工TCP附着和Clear退休证明分别有编译成功后指定业务断言失败的摘门对照；保留原Runtime、授权、缓冲及IPv6连接。
- 默认发行CLI仅写受保护192字节期望文件，Saved不冒称Applied；原受管netd通过原op15协调。netcfg15144字节，netd主14768/同进程eager库5688字节，各守原16384门。原生I/O5286、协调77、CLI2590、netd1813检查及各自对照，原CLI1545、只读netd317和DHCP-only4793兼容矩阵重跑通过，不把累计fixture检查重复相加。
- 同盘私网3boot：42/DNS3→同址DNS5→43/NoDNS→43/DNS5，重启恢复43再Clear回新DORA/ARP的15，第三boot的tombstone不复活43。6个正向NSS阶段、5次HTTP200/body及NoDNS拒绝；实际op7地址/稀疏route7/metric321、两bank、UART与独立peer有序字节相符。另同盘公网2boot，Apply42及重启恢复42各向百度/Chinaz请求/robots.txt，共4次HTTPS200，保留原SNI、生产根与固定公钥认证时间验证。
- 自有复制盘4boot：checksum、未知版本、长度191均拒绝后重新DHCP/NSS/HTTP；codec有效但拓扑非法为Ready前单实例Failed105，TX/RX/IRQ全0，控制台及资源/DMA清退正常。不是实盘I/O错误或硬件断电试验。原默认max/qemu64冷暖4boot和network-config冷暖2boot通过；合计15boot、8私网HTTP、4公网HTTPS。
- 独立命令 `python -X utf8 -B -u tools/network/manual_config_apply_verify.py --out-dir target/network-manual-apply/formal-r4 --roundtrip target/network-manual-apply/roundtrip-r4 --receipt docs/network-manual-apply-acceptance-2026-12-30.json` 退出0，输出 `MANUAL_APPLY_EVIDENCE_OK rust_tests=1434 boots=15 public_https=4 roundtrip=true complete_category_3_4=false`。核冻结源码/依赖、实际ELF/kernel/卷、原始串口/逐帧peer/TCP流、双bank及全部回归；13项语义破坏拒绝，693成员安全重新导入后全部复审。归档SHA-256为6ef82dd2eac065672b85d82806b60af30a26c96507277438df59945ff2db0581。
- 同根因观察通道已统一根修：完整MANUAL/HTTPS单参数框定、完整唯一行末Shell提示符及Ethernet逐帧。正式phase-controls重放3正例/9拒绝、真实capture_vm内存transport的提示符必要性与4拒绝、HTTPS3正例/6拒绝；模型不冒称Ring3。r1/r2/r3仍failed，不拼批或改原件。

交付识别：本增量精确52件归属文件加正式回执，单中文提交后快进main；[main只读核验助手](../target/network-manual-apply/verify_main.py)核提交blob/冻结/保护字节及原件和重导入证据，再由[交付助手](../target/network-manual-apply/deliver.py)分别push与ls-remote。是否已交付只认target/network-manual-apply下main-verification-2026-12-30.json和delivery-2026-12-30.json的实测内容，缺失不得从正式通过推定。AGENTS.md已在基线b1d4463d830585b9ec88ff5507fb60c697e18e0f，不重复提交；47件保护输入不混入。

本增量无对应旧worktree，清理为0目录/0字节；主仓target、共享缓存和其他4个worktree保留。仍缺真实应用持有旧TCP/UDP/监听对象时的配置切换/撤销整链路验收、真实磁盘I/O故障/断电耐久及真实长运行，其余类别继续按完整计划推进。有限源端口、BSP网络业务和16MiB宿主测试栈边界不变；Windows配置及宿主时钟修改0。

## 历史（2026-12-30）：共享UART根修后准备完整正式r4

formal-r3已退出1：16步骤中15退出0，NSS第一boot通过，第二boot的提示符被拼为NETWORK_BOOT_TIME_RETRY reason=shell>，原共享UART只认独占一行而漏发后续命令。411.39秒时按精确disk/kernel命令行身份仅停止自有QEMU（4294967295），不是成功退出或自然超时；[修订](../target/network-manual-apply/formal-r3-scope-review.json)和原串口保留failed。

已读Shell echo原门（参数与换行分别写）和共享capture_vm原门。此次根修覆盖本块所有同类通道：完整MANUAL框定、完整Ethernet逐帧、共享提示符消费、新公网HTTPS单参数框定；DEFAULT_CONSOLE响应本就按完整子串核验，内核status单次写不改。共享UART允许完整唯一行末prompt前的init半行；不接受缺失/截断/重复/非终结prompt。生产Shell和网络未因观察器修复改变。

实际命令python -X utf8 -B -u tools/network/manual_config_phase_controls.py --out-dir target/network-manual-apply/phase-controls-r5退出0：MANUAL_PHASE_CONTROLS_OK positive=3 rejected=9 independent_readers=2 uart_dispatch=1 uart_removed=1 uart_refusals=4 https_positive=3 https_refusals=6 original_boot_reclassified=false。UART调用真实capture_vm配纯内存transport模型；摘回原门必须漏命令并失败，不冒称该模型为Ring3。新formal-r4仍按1434共享/15boot/4公网HTTPS/原合同完整重跑，独立verify与往返随后执行。

本增量未提交/合main/双推；HEAD/main仍b1d4463d830585b9ec88ff5507fb60c697e18e0f，AGENTS.md已在基线提交。47保护文件继续隔离，清理0，主仓target/共享缓存和其他4worktree不删。类别3.4与完整计划active。

## 2026-12-30：正式r2观察器失败，框定阶段标记后准备r3

formal-r2已退出1：15个顶层步骤中14退出0，guest失败，原6boot回归完整通过。第二次NSS启动退出33，但echo参数与换行之间插入init日志，RESTORED标记后没有立即换行，旧观察器拒绝。原始日志、状态和[修订](../target/network-manual-apply/formal-r2-scope-review.json)保留，不拼批、不回写通过。

根修在本块测试协议：smoke/NSS/公网/故障的MANUAL标记统一为单参数完整@@MANUAL_NAME_BEGIN@@/@@MANUAL_NAME_END@@；完整token唯一、有序、匹配、不嵌套，不能恢复截断/拆开token。实际帧、Clear前DHCP和独立复验窗口同步改用同一明确边界语义，不依赖换行、不丢弃init日志。Shell/生产网络源码未因本次修复改变。

命令python -X utf8 -B -u tools/network/manual_config_phase_controls.py --out-dir target/network-manual-apply/phase-controls-r2已退出0，实际输出MANUAL_PHASE_CONTROLS_OK positive=3 rejected=9 independent_readers=2 original_boot_reclassified=false。只读r2的native/volume/原6boot回归叶审计亦通过，不等于正式通过。下一条为全新formal-r3，16步骤；共享1434/15boot/4公网HTTPS等原合同保持，不借r2结果抵充。独立verify/往返仍待执行。

本块仍在codex/network-manual-apply，HEAD/main为b1d4463d830585b9ec88ff5507fb60c697e18e0f；AGENTS.md已在该基线提交。当前未提交/合main/双推，完整计划active。47件保护输入本轮再核不变，主仓target/共享缓存及其他4个worktree保留，清理0。

## 2026-12-30：手工配置首次TCP/Clear根修与公网应用观察（开发，未交付）

实际首个NSS/HTTP来宾暴露：原默认权限已包含TCP80；SDK的error=8是EL_NET_IO，不是EL_NET_PERMISSION（10）。先前会话把8解释成权限拒绝的说法撤回，nss-guest-r1/r2均为失败批；r2的checked.json中旧负例解释不抵充应用通过，见两批的[修订1](../target/network-manual-apply/nss-guest-r1/scope-review.json)、[修订2](../target/network-manual-apply/nss-guest-r2/scope-review.json)。生产授权未扩。

根因是external首次附着原deferred TCP pool只等DHCP lease，冷启动手工Apply不会生成租约，pool一直停在epoch0。新增共享类型TcpInitialConfiguration::{Waiting,Dhcp,Manual}，仅原Service已提交Applied允许Manual；无DNS也可，Retiring仍Waiting。不伪造DHCP、不授新权、不新建池或Runtime；baremetal仍只在原Suspended{epoch:0}门内调用原resume。cargo test --offline --locked --lib initial_tcp_configuration -- --nocapture实测1通过；[必要性对照](../target/network-manual-apply/initial-tcp-control-r1/controls.json)正例严格编译/测试0，只摘Manual就绪返回后严格编译0、指定业务断言101（Waiting≠Manual）。共享正式测试预期从1432变1433，尚未跑本增量正式矩阵。

nss-guest-r3第一启动实际出现42与43源地址的两次HTTP200、独立peer收到GET、原资源清退通过，但整批在逐帧观察器处退出1，第二/第三启动未运行，不认整批通过。只读比对确认：UART行首锚漏掉紧接DEFAULT_CONSOLE_READY的完整ARP，旧提取TX26、peer27；按完整marker提取TX27/27、RX22/22逐字节有序相等。不是生产丢帧。新提取器要求每个marker完整换行、偶数hex和原Ethernet长度，继续精确有序相等；[8项拒绝控制](../target/network-manual-apply/traffic-controls-r1/controls.json)覆盖删/改/重/乱序/截断/奇数hex/超长/非法hex，另有前缀粘接正例。r3仍failed，旧原件不覆盖。

nss-r4第一boot全部通过，但第二boot Clear后DORA/ARP已有线包，op7仍无IPv4，整批failed。[独立复制盘诊断](../target/network-manual-apply/clear-diagnose-r1/boot.json)追加1000tick仍无地址，不是等待不足。根因在原手工核心Clear完成后清掉tcp_ipv4_lost/retired，提前消费了原pool退休证明，后续DHCP提交持续TransportInUse。现仅在真正Apply地址时消费；Clear保留已由原pool证明的退休，等新DORA/ARP后真正DHCP提交才消费。新增真实双栈wire测试，原代码指定业务红、根修后1通过；[摘门控制](../target/network-manual-apply/clear-tcp-control-r1/controls.json)正例严格编译/测试0，单改回提前消费后严格编译0/指定业务101。正例验证原buffer/epoch、旧IPv4 stale、IPv6连接不中断，以及Clear后新DORA/ARP和双向TCP数据，不重建池、不缩短ARP或放宽权限。此前guest-r2在TCP从未附着的路径通过，不能覆盖这条新真实应用路径。r4原件见[失败修订](../target/network-manual-apply/nss-guest-r4/scope-review.json)。共享正式计数现在预期1434。

新同源完整命令 python -X utf8 -B -u tools/network/manual_config_apply_nss_ring3.py --image target/network-manual-apply/nss-image-r5 --out-dir target/network-manual-apply/nss-guest-r5 已退出0：[NSS开发回执](../target/network-manual-apply/nss-guest-r5/development.json)为3次同盘启动、6正向NSS阶段、5次私网HTTP与NoDNS负例通过。恢复43后Clear回15，第三boot保持tombstone重新DHCP；各阶段实际op7、精确UART/peer及原资源门通过，私网不伪造认证时间。

随后 python -X utf8 -B -u tools/network/manual_config_apply_public_ring3.py --image target/network-manual-apply/nss-image-r5 --out-dir target/network-manual-apply/public-guest-r1 已退出0：[公网开发回执](../target/network-manual-apply/public-guest-r1/development.json)为2boot/4次真实百度与Chinaz的robots.txt HTTPS200。实际手工42及同盘恢复42，全部TCP443线包使用42，原SNI、生产根、pinned认证时间和清退门通过。仍formal=false，不将这4次结果冒称当前最终源码冻结或整块正式通过。

failure-guest-r1前三坏记录回退DHCP/NSS/HTTP通过，但有效codec/非法拓扑分支零流量退出时触发旧探针EXTERNAL_NETWORK_REAL_WIRE断言，整批failed，见[原失败修订](../target/network-manual-apply/failure-guest-r1/scope-review.json)。原Manager::released门明确Ready前失败只启动一次后Failed(Launch(Io)=105)，不会用Ready服务的20/40/80重启退避；此前预期撤回，未改服务管理器迎合测试。默认发行声明acceptance_probes=false且允许离线控制台，却错误复用必须联网成功的验收断言。现新增显式WireExpectation::{NoWireControl,NetworkProbe,OfflineConsole}：control仍断言TX/RX/dropped全零；probe保留原流量及IRQ门；仅默认发行允许静默清退，实际有任何TX/RX仍核IRQ。原引用/服务资源/设备shutdown及DMA回收断言不变。[策略正反控制](../target/network-manual-apply/wire-controls-r1/controls.json)实测3测试通过、4摘门均严格编译0/指定101；完整默认内核及新4故障boot尚待新r6矩阵验证。

当前新源码的[nss-r6](../target/network-manual-apply/nss-guest-r6/development.json)完整3boot/5HTTP、[failure-r2](../target/network-manual-apply/failure-guest-r2/development.json)完整4故障boot/3HTTP及零流量拓扑拒绝清退均已退出0。共享[native-r1](../target/network-manual-apply/native-r1/native.json)的1434、四no_std、格式、strict Clippy全部退出0。新增审计器已用真实开发证据检查NSS/HTTP线流、DORA、双bank、默认内核/25文件启动卷及旧公网TLS/认证时间叶函数，不能把叶函数测试称为完整正式审计。

formal-r1已退出1，[状态](../target/network-manual-apply/formal-r1/formal.json)为failed，[修订](../target/network-manual-apply/formal-r1-scope-review.json)记录：已执行14个步骤中13个退出0，其中guest步骤包含9次本块boot/4公网HTTPS；原DHCP-only netd的notify-required定位错误，netd-compat退出1、原六boot回归未启动。原文存在inactive Apply与实际DHCP两处通知门，不能把源码文本重复判为生产通知退化。3项notify摘门已限定到原DHCP授权Ready分支，仍要求唯一门、严格编译与同一指定业务断言；小控制3项、完整兼容预检4793/37普通+5监督均退出0，生产通知逻辑未改。新增C源归档使用原UTF-8字节，避免Windows换行造成记录摘要与保存文件不同。

全新正式命令 python -X utf8 -B -u tools/network/manual_config_apply_formal.py --out-dir target/network-manual-apply/formal-r2 正在运行；[新批目录](../target/network-manual-apply/formal-r2/)1517输入、49件本增量文件、47保护文件、15步骤，完整重跑9次本块启动及原6次回归。新增实际smoltcp rlib归档与独立依赖/编译参数/锁定版本核对。正式矩阵与[独立审计器](../tools/network/manual_config_apply_verify.py)导出再导入仍待终态；见[冻结合同](network-manual-apply-contract.md)。不拼r1成功片段、不预报通过。本增量未提交/合main/双推，类别3.4和完整计划均未完成。主仓target与其他worktree保留，Windows配置/时钟修改0。

## 2026-12-30：基础增量已主线交付，继续真实手工配置应用

手工IPv4基础增量、正式回执和用户追加授权的AGENTS.md共84件，已以单个中文提交 b1d4463d830585b9ec88ff5507fb60c697e18e0f 快进合入main。实际执行main核验通过：1482件blob/工作区/冻结内容仅允许CRLF/LF等价（1028件），47件原保护文件字节不变；正式原件和556成员重新导入证据完整复审通过。Gitee/GitHub分别push退出0、分别ls-remote返回同一完整SHA，已读取[双远端原始输出与汇总](../target/network-manual-config/foundation-delivery-2026-12-30.json)及[main核验](../target/network-manual-config/foundation-main-verification-2026-12-30.json)，status=delivered，不是后台退出码推定。AGENTS.md已提交，其他46件外部文件未混入。

[清理回执](../target/network-manual-config/foundation-cleanup-2026-12-30.json)为not_applicable_no_increment_worktree：本次只使用主仓库，没有对应旧worktree；删除0、释放0字节。主仓target、共享缓存和其他4个旧worktree不在范围内，42个主仓target目录删除申请保持撤回，不执行全局prune/cargo clean。

接下来在codex/network-manual-apply继续CLI→受保护期望记录→受管netd Apply/Clear→真实NSS/应用观察及重启恢复。当前新分支已加入实际SDK文件I/O、期望协调、CLI保存与netd应用profile，并接入默认发行构建；开发验收和完整交付分开，实测见下节。netd现16200字节接近原16384门，新增能力须真实拆职责/复用原有限依赖装载并核实际页预算，不扩容量、不删门或新建Runtime。此前合同中“不提交AGENTS.md”的旧交付条款由用户2026-12-30明确追加授权覆盖；冻结原件不改写。类别3.4与完整网络计划继续active。

## 2026-12-30：真实期望文件与受管Apply链路开发中（尚未提交）

新实现入口：[文件I/O](../src/user_runtime/sdk/net/manual_config/request/io/mod.h)、[期望协调](../src/user_runtime/sdk/net/manual_config/request/reconcile/mod.h)、[CLI保存](../src/user_runtime/apps/net_dhcp/manual_request/mod.h)、[netd应用库](../src/user_runtime/apps/net_service/manual_apply/mod.c)。默认构建安装/bin/netcfg、/lib/net-manual.so和原只读/bin/ip。CLI只用控制台继承的文件写权；op15仍仅受管netd根持有，没有新增Runtime、控制权或放宽装载门。实际netcfg15144字节；netd主14768、独立原eager库5688字节，各自小于16384，同进程执行而非新daemon/exec转接。81920在原服务定义中是I/O字节桶，不是内存预算。

已实跑开发命令（须新输出目录，原件不覆盖）：

- python -X utf8 -B -u tools/network/manual_config_io_acceptance.py --out-dir target/network-manual-apply/io-r3：5286检查、5项指定拒绝、ELF5776字节；文件syscall仍为模型。
- python -X utf8 -B -u tools/network/manual_config_reconcile_acceptance.py --out-dir target/network-manual-apply/reconcile-r2：先完整重跑I/O正例，再77协调检查、7项指定拒绝、ELF6432字节；io_checks5364包含协调fixture调用，不是5364项独立文件测试。
- python -X utf8 -B -u tools/network/manual_config_request_cli_acceptance.py --out-dir target/network-manual-apply/cli-r5：2590 CLI检查、5项指定拒绝、实际ELF15144字节。file_checks6734包括原5286和CLI fixture调用，不重复相加当独立业务数量。
- python -X utf8 -B -u tools/network/manual_config_apply_acceptance.py --out-dir target/network-manual-apply/netd-r5：实际daemon/helper/SDK1813检查、5项指定拒绝，覆盖幂等Clear保留原DHCP排队动作、手工状态禁止DHCP、文件Wait不得降级、Clear后fresh Read、文件I/O后原绝对截止。主/库链接14768/5688字节。
- 原CLI兼容manual_config_cli_controls.py --out-dir target/network-manual-apply/cli-compat-r1：1545检查、4原摘门；原只读netd兼容manual_config_netd_acceptance.py --out-dir target/network-manual-apply/netd-read-compat-r1：317检查、4原摘门、ELF16200。均退出0。

[CLI回执](../target/network-manual-apply/cli-r5/cli.json)、[netd回执](../target/network-manual-apply/netd-r5/netd.json)明确ring3=false/formal=false。CLI的Saved只确认完整192字节写入、sync和close；sync Again保留同writer/fd/字节，原绝对截止、早醒/倒退/中断不延期。输出失败不重写；未确认明确可能已可见，不宣称回滚。status只显示desired，不伪造live status。

netd每轮原Read→完整期望文件→至多一次原Apply/Clear。Missing/Corrupt不隐式Clear；WAIT不Ready/不DHCP；I/O终止交原监督清退。完成Clear当轮不启动DHCP，下轮重读状态和文件；已inactive的幂等Clear保留原DHCP排队Start/Poll。pending被替代时先以原payload完成原事务，下轮读最新完整文件，不认新期望Applied。REJECTED含SDK对畸形成功回复的EINVAL映射，故fail-closed退出78交原有界监督，绝不拿变更前状态启动DHCP或每tick重复无效记录。

首次真实默认发行manual_config_apply_ring3.py --image target/network-manual-apply/image-r1 --out-dir target/network-manual-apply/guest-r1退出0，3次启动、期望保存/同盘重读、Clear后重新DORA/ARP和资源清退已有日志；但该观察器只查desired文字，ip未安装返回error=2，**不能据此认领实际地址/路由或手工重启恢复验收**。[原观察回执](../target/network-manual-apply/guest-r1/development.json)保持development_observed，不回写正式通过。随后补入原ip并强化实际inet/route/metric和全量生产源码身份。真实命令 python -X utf8 -B -u tools/network/manual_config_apply_ring3.py --image target/network-manual-apply/image-r2 --out-dir target/network-manual-apply/guest-r2 已退出0，[新回执](../target/network-manual-apply/guest-r2/development.json)为development_observed、boots=3/ring3=true/formal=false。实际op7读取：首次Apply和同盘冷启动均为inet 10.0.2.42/24、default via 10.0.2.2 dev net1 metric 321；持久手工启动到Clear前无任何TX报文。保存Clear后重新DORA/原ARP，op7为10.0.2.15/24且原metric321路由消失；第三次同盘启动仍是Clear并重新DHCP，不复活42。3次均20M/smp2默认profile、原生命周期/服务资源清退通过，实际默认内核build/strict Clippy通过。未做NSS/应用观察、坏盘恢复或正式证据往返，因此仍不是完整类别3.4交付。

失败修订：io-r1/r2与reconcile-r1是摘门定位/首断言问题；cli-r1是聚合fixture静态record同名，r2早醒摘门导致模型死循环（按精确进程身份终止），r3把“早醒立即结束”断言前移第二次sleep前通过；netd-r1是无用旧Ready函数严格告警，r2暴露幂等Clear每tick覆盖原DHCP排队动作，生产根因已修且新增摘门；r3仅控制表达式触发严格告警，r4直接摘门通过。后续抽取共享build函数后，cli-r4正例/5对照均成功，但尾部因局部dict变量遮蔽build函数而TypeError；r5改正命名，完整重跑正例、5对照及原ELF审计通过。netd-r5亦完整复跑通过。guest-r2仍绑定修名前的观察工具快照，C生产实现与ELF未变，不宣称所有后续工具与其冻结逐字相同。所有原件保留、不拼批、不降低生产门。

本块无正式冻结、独立语义复验/导出往返、NSS/应用/故障完整矩阵，未提交/未合main/未推送。类别3.4与完整计划未完成，Windows配置/时钟修改0、无子代理、清理0。

## 2026-12-30：手工IPv4配置基础增量正式通过（类别3.4继续）

正式批次修订：foundation-formal-r1的20个子步骤全部退出0（1432共享/28定向、4 no_std、格式/Clippy、全部指定摘门、默认Read来宾及原六次启动），但父runner最终输入核对退出1，正式状态为failed，不认领本增量验收通过。1483项冻结输入中仅AGENTS.md在运行期间被外部改写（2777→3372字节，2026-12-30 04:56），[差异回执](../target/network-manual-config/foundation-r1-input-drift.json)保留。本会话未写/还原该文件，曾暂停提交等待归属确认；用户随后明确要求“连AGENTS.md这个一块交了”，现按该授权将其原字节纳入本增量提交。新条款明确主仓库target不在清理范围，因此撤回本会话刚提出的42个target目录删除申请，实际删除0；[612件旧批次归档及逐目录清单](../target/network-manual-config/old-batches-2026-12-30-r1.json)保留，不改变其未获删除授权事实。全新foundation-formal-r2已退出0，formal.json=results_passed，不覆盖r1、不拼接其成功片段。AGENTS.md列为第47件受保护文件但仍参加输入冻结；正式runner/独立复验器与合同补齐默认内核自身build/Clippy、精确features、冻结source/实际artifact及原guest门，独立正例和3项指定拒绝通过，见[守卫测试](../target/network-manual-config/foundation-default-kernel-guard-tests-r1.json)。交付范围修订见[用户授权记录](../target/network-manual-config/foundation-delivery-scope-r2.json)：AGENTS.md内容不改，但纳入提交；其余46件外部文件仍不提交。冻结合同与ownership保留当时原文，合同中“不提交AGENTS.md”的交付条款由此次用户明确授权覆盖；测试冻结和摘要检查不变。

本增量正式结果：实际命令 python -X utf8 -B -u tools/network/manual_config_foundation_acceptance.py --out-dir target/network-manual-config/foundation-formal-r2 退出0，输出 MANUAL_FOUNDATION_RESULTS_OK rust_tests=1432 complete_category_3_4=false。1483输入、20步骤；1432共享Rust/28定向、4 no_std、格式/strict Clippy、17项Rust与71项C指定必要性对照全部通过。C控制SDK1339检查/58调用、CLI1545、netd317与原兼容4793、期望记录codec2077；实际netcfg ELF14584字节、netd ELF16200字节，未扩16KiB门。7次来宾=默认Read协调1次、原max/SSE冷暖4次、原配置冷暖2次；默认内核自身build/Clippy、精确features、冻结source与实际artifact及原guest门独立核验通过。

独立命令 python -X utf8 -B -u tools/network/manual_config_foundation_verify.py --out-dir target/network-manual-config/foundation-formal-r2 --roundtrip target/network-manual-config/foundation-roundtrip-r2 --receipt docs/network-manual-config-foundation-acceptance-2026-12-30.json 退出0，输出 MANUAL_FOUNDATION_EVIDENCE_OK rust_tests=1432 roundtrip=true complete_category_3_4=false。[正式回执](network-manual-config-foundation-acceptance-2026-12-30.json)为milestone_passed；9项语义破坏拒绝、556成员完整重新导入并再次审核通过，归档242334596字节，SHA-256 60c8c3d8d0720faa4dbae6b188ca4dae519ca4d64e5963a4cfb4f3096807d244。沿用16MiB宿主测试栈，不宣称默认栈全量通过。r1仍为输入漂移失败，无拼批或改判。

交付集合为82件原ownership文件、正式回执及用户追加授权的AGENTS.md，共84件；其余46件外部文件继续隔离，全部47件原保护文件字节不变。快进main后的实际blob/正式原件/重新导入证据核验读 target/network-manual-config/foundation-main-verification-2026-12-30.json，两个远端实际push/ls-remote读同目录 foundation-delivery-2026-12-30.json；仅其status=delivered且两远端完整SHA等于本地main才代表交付，本文不预报成功。本次无新增worktree，既有4个worktree均非本增量；按AGENTS规则主仓target不删，42目录删除申请已撤回，实际删除0。

明确边界：默认来宾仅执行Read；CLI直连op15只作宿主/ELF验收。CLI写期望文件、netd读取后Apply/Clear、真实NSS/应用切换、重启应用和实际磁盘故障/断电/长期服务均未交付。类别3.4和整份网络计划仍未完成。下一增量继续CLI→受保护记录→受管netd→原op15，复用原预算与授权，不新增旁路Runtime。

该基础增量开发时留在 `codex/network-manual-config`，当时基线/main 为 `8fc0e980f23ef7286d7c58c47a8f7887d72e78ec`；现已由顶部所列提交正式交付。核心入口见 [manual_config](../src/network/engine/manual_config/mod.rs)：DHCP、已应用手工配置和等待原池退休的请求共用互斥枚举，208字节，不增加原DHCP状态存储；路由内容只在原全局表保存，手工状态仅保存归属槽位与原请求顺序。实测 Network=170904字节、Interface=27320字节；旧未提交原型为172632字节。参数/冲突/容量校验先于时钟推进；只更新本次涉及的路由槽位，不恢复其他接口在本次推进中已到期的路由。

有活动TCP时返回显式 `ManualConfigProgress::RetiringTcp`：先撤销旧IPv4地址、DHCP/手工自有路由和UDP对象，保留完整待应用请求；重复相同请求不轮换代际，不准DHCP或新共享TCP实例覆盖此状态。原Pool的零工作poll清退旧TCP/监听及暂存帧，消费原私有IPv4退休证明后，重试原请求才同时发布新地址、路由和所保存的DNS参数并返回Applied。已有IPv6连接继续使用原共享TCP epoch、池和缓冲。后续Service增量已将参数接入原DNS publication/只读op9/DNS-bound UDP，详见下段；仍不能称为用户态手工配置或实际NSS解析已验收。

[可信Service入口](../src/network_runtime/sockets/manual_config/mod.rs)先调用核心预检，再推进原Service时钟并立即刷新publication、DNS UDP和Echo；非法请求即使携带旧租约到期时刻，也不失租、不推进Service时钟。DNS来源为显式 `DnsSource::Dhcp(Lease)` / `Manual{address,prefix,dns,configuration_generation}`，手工来源不伪造租约、服务器或期限。原op9的128字节布局在byte94增加source-kind（DHCP0/manual1），手工来源要求stable且96..127期限全零；SDK仍验证完整原身份、授权及保留字段。手工路由单独变化也轮换原发布身份，无DNS时明确NoServers，不回退旧DHCP。Echo额外绑定原IPv4配置代际，同地址切换也立即撤销旧对象；不消费用户引用。

用户配置控制已增加开发态syscall49 op15，[逐字段合同](../src/user_runtime/sockets/manual_config/README.md)说明160字节输入与256字节输出。权限独立授予精确Pid/完整接口、不接收用户接口号或时钟、不随fork/spawn继承；退出撤销权限但保留系统配置。复用原Runtime完整输出写校验/全部页pin、Service身份和256字节I/O预算。Applied、等待应用和等待清除分别观察；待应用请求不能当成活动配置。[C控制SDK](../src/user_runtime/sdk/net/manual_config/manual_config.h)和[netcfg入口](../src/user_runtime/apps/net_dhcp/README.md)已实现并完成原生模型及真实ELF构建；默认发行现仅向精确受管 netd 根进程显式授予此权限（见下段）；普通Shell及同名spawn没有该权限，仍不能直接执行手工配置。

实际命令 `cargo test --lib manual_config --offline --locked -- --nocapture` 最新退出0，22项通过；其中[同址/换址双栈报文测试](../src/network/tcp/channels/lifecycle/ipv4_retirement/manual_config/mod.rs)均完成旧TCP/监听拒绝、原IPv6双向传输及新TCP4握手和双向数据，新增Service与真实Runtime syscall模型验证权限、写pin、预算、完整Service身份、非继承及稀疏路由字节往返。复用既有tls_provider_acceptance.native入口的[当前开发回归r6](../target/network-manual-config/native-r6/native.json)为1426共享测试、4 no_std、格式与strict Clippy全部退出0，沿用原验收合同16MiB测试栈。早期[r2](../target/network-manual-config/native-r2/native.json)的1417项仅属核心阶段；Service阶段[r4](../target/network-manual-config/native-r4/native.json)为1422项，不能替代r6。r3虽1421测试通过，但network no_std因新只读getter的crate可见性触发dead_code退出，已修正为对外只读API，不计完整通过。r5因测试误把未映射USER_BASE当成RX页而失败；已回读原ELF并明确断言实际RX在USER_BASE+PAGE_SIZE，保留Fault/Invalid各自严格判据，未改生产门。

`python -X utf8 -B -u tools/network/manual_config_service_acceptance.py --out-dir target/network-manual-config/service-sdk-r1` 退出0；[DNS SDK回执](../target/network-manual-config/service-sdk-r1/sdk.json)为原357项/22调用与新增293项手工来源检查通过。`python -X utf8 -B -u tools/network/manual_config_service_controls.py --out-dir target/network-manual-config/service-controls-r1` 退出0；[四项Service摘门](../target/network-manual-config/service-controls-r1/controls.json)逐项严格编译0、指定业务断言101，分别证明预检先于时钟、立即撤销而非惰性观察、Echo配置代际及路由单独变化后的DNS代际必要性；其冻结点早于op15增量，不冒充当前完整正式冻结。`python -X utf8 -B -u tools/network/manual_config_controls.py --out-dir target/network-manual-config/retirement-control-r2` 的[原退休等待门对照](../target/network-manual-config/retirement-control-r2/control.json)保留核心阶段严格编译0、Applied/RetiringTcp指定断言101。

栈诊断修订：原HEAD与未修宿主fixture的工作版本均在默认栈的DHCP实报文测试溢出，不能归因为本增量。该fixture改为传递Box所有者后，工作版通过；只摘此所有者又溢出，[三方对照r4](../target/network-manual-config/stack-control-r4/probe.json)已记录；r4已实际执行显式UTF-8字节冻结/编译版本，r3仅为历史。默认Cargo网络全量随后仍在另一原有IPv6 fixture溢出；[原HEAD/工作版对照r4](../target/network-manual-config/stack-control-r4/ipv6-default-stack-baseline.json)均为0xc00000fd。没有把16MiB原合同结果改称默认栈全量通过，也未逐项修改其余旧fixture。

op15四项内核摘门已收齐：[ABI对照](../target/network-manual-config/abi-controls-r1/controls.json)均严格编译0、指定业务断言101，覆盖借用DHCP权限、隐式继承、输出写pin和完整256字节预算；不再挂为运行中。[C控制SDK开发回执](../target/network-manual-config/control-sdk-r2/sdk.json)为1339检查/58调用和无未定义符号的freestanding链接通过；[四项SDK摘门](../target/network-manual-config/control-sdk-controls-r1/controls.json)严格编译0、指定C断言exit1，覆盖opcode、输入快照/别名、返回请求一致性和状态校验。首轮SDK测试误用不存在的errno常量，失败原件保留，不计通过。

netcfg新增manual status/clear/apply，支持完整地址/前缀、两个DNS槽和八个稀疏路由槽；整条命令解析结束才调用一次op15，不借DHCP权限、不传用户时钟/接口号。退休中的Apply/Clear和status均返回75，配置行标requested，不冒充active；不自动重试或启动DHCP。[CLI开发r3](../target/network-manual-config/cli-r3/dhcp-control-acceptance.json)实际1545检查（原1010加手工535）及原三项DHCP摘门通过。[四项CLI摘门](../target/network-manual-config/cli-controls-r1/controls.json)严格编译0、指定C断言exit1，覆盖pending退出、requested标记、地址尾部拒绝、重复DNS拒绝；[原截止时间四项](../target/network-manual-config/cli-deadline-r1/dhcp-deadline-acceptance.json)及[ip/netcfg输出六项](../target/network-manual-config/cli-output-r1/output-record-acceptance.json)全部通过，不抵充Ring3。

CLI容量修订：开发r1的ELF为16464字节，超过原16KiB门80字节，整批失败；r2链接剔除原非装载.comment后为16184字节，但误套原net_cli_dhcp固定九个allocated节的比较器（本ELF有14节）而失败。保留原比较器和容量门不变，新增本ELF专用逐节/完整program header/装载字节比较后r3通过，实际只去掉280字节非装载元数据。使用真实镜像compiler_memory.flags重新构建的[独立构建r2](../target/network-manual-config/cli-build-r2/build.json)为14584字节，W^X、入口、无外部依赖和无未定义符号通过；12个file-backed allocated节逐一破坏字节均被元数据比较拒绝。真实构建链和原专项构建都已接入同一SDK与现有discard脚本，不提高装载容量；尚未执行新ELF的Ring3手工配置。

### 2026-12-30 接线与基础增量收口（正式通过，主线交付按回执核实）

按用户最新要求，改为完成一个可独立验收的增量即合 main、双推核对，再列明清理对象；不再等待类别3.4整体完成才提交。当前收口范围是手工IPv4事务、原TCP退休、Service/op15/SDK/CLI及受管权限基础、受保护期望记录格式。真实CLI文件写入、netd读取/应用、手工Apply后的真实NSS/Ring3切换与故障回滚留作明确后续增量，不冒称类别3.4完成。

受管授权：Runtime 重新核对真实控制器、根进程 parent、完整 service_domain、Manager代际、Pid/TaskKey、存活和原I/O owner；固定 netd、/bin/netd、Daemon/Notify、两个精确参数及空环境，再独立授予op15。没有给控制器或普通同名后代授权，也不授query/UDP/TCP。默认发行显式接线，其他旧profile保留DHCP-only；日志据实标 dhcp_only=false。三项监督授权测试按原16MiB测试栈通过；默认栈首跑溢出，不能称修复默认栈。[四项受管摘门](../target/network-manual-config/supervised-controls-r1/controls.json)均严格编译0、指定权限拒绝断言101。

netd 每轮DHCP动作前先Read op15；Applied及两种Retiring状态只保持存活/原Ready及休眠，不调用DHCP、持久化租约或自动重试Apply；Again、拒绝、Service时钟回退及控制后原tick截止时间分别处理。[netd开发r4](../target/network-manual-config/netd-r4/netd.json)317检查/4项指定摘门及ELF16200字节通过，未提高16KiB门。r1的deadline摘门先命中sleep判据不计成功；r2为16864字节超限，r3试LTO为19456字节超限，r4复用原仅导出_start脚本通过且不用LTO。[原netd兼容](../target/network-manual-config/netd-compat-r1/net-service-acceptance.json)4793检查、37普通及5监督对照全部通过。

[默认镜像构建](../target/network-manual-config/default-image-r1/build-only.json)完成；[实际来宾smoke](../target/network-manual-config/default-smoke-r3/smoke.json)使用该镜像及原盘再次启动，核实际内核/启动卷/netd ELF身份、受限QEMU backend、精确grant、Ready、控制台7→0重启和最终资源清退。命令为 python -X utf8 -B -u tools/network/manual_config_default_smoke.py --image target/network-manual-config/default-image-r1 --out-dir target/network-manual-config/default-smoke-r3（重跑须新目录）。它仅证明Read协调，不是手工Apply；该镜像早于下面文件ACL，不能替代后续新源码来宾验证。smoke-r1真实来宾退出33并清退，但观察器仍要求未发送的重启标记而失败，保留原件；r2/r3完整重启通过。

独立 /data/netd.manual 写权已在原BootArchive与可信控制台启动处接线，不借用 /data 或 netd.policy 权限；统一保留路径门同时覆盖mkdir/remove/rename两端。三项宿主文件测试验证授权继承/退出清除、两个写权互不借用、别名拒绝、文件跨重挂载保留而权限不保留；[四项文件摘门](../target/network-manual-config/file-controls-r1/controls.json)严格编译0、指定权限断言101。[期望记录合同](../src/user_runtime/sdk/net/manual_config/request/README.md)是192字节EMAN0001、Apply/Clear及完整160字节配置、FNV损坏校验，不保存PID/接口/租约/期限或假生效回执。[codec开发](../target/network-manual-config/request-r1/request.json)2077检查、4项严格编译/指定C断言exit1及真实freestanding链接通过，含逐bit损坏、重算校验后的语义拒绝、别名和往返；尚无文件I/O或来宾应用。

当前共享回归[结果r8](../target/network-manual-config/native-r8/native.json)已全部退出0：1432测试、4 no_std、格式、strict Clippy；原16MiB栈。实际 cargo test --offline --locked --lib manual_config -- --nocapture 在同一16MiB栈下28通过、0失败；Network=170904、Interface=27320、互斥状态208字节未变。文件ACL后的[默认内核构建r3](../target/network-manual-config/default-kernel-r3/build-only.json)通过真实原构建器的build/Clippy，不是来宾执行。此前default-kernel-check-r2手工调用遗漏ELARA_USER_ELF而失败，未改生产源码或放宽检查，改回原构建器后通过。

下一步和复现入口见[当前接续](network-resume.md)。[独立基础增量合同](network-manual-config-foundation-contract.md)的正式矩阵与独立复验/证据往返已通过，主线及双远端交付按本段顶部回执核实；清理仅限本增量实际使用的合入且干净worktree，不清主仓target。后续继续CLI→受保护记录→受管netd→原op15的真实配置应用闭环、真实NSS和Ring3切换及必要持久化/失败回滚。类别3.4和完整网络计划均未完成；本轮无手工Apply、公网或长期运行验收。Windows配置修改0、清理0。

## 2026-12-13：可配置 DHCP 策略持久化（本块正式通过）

在同一真实发行盘新增独立 `/data/netd.policy`（160字节 ENDP0001、6个 LE64 参数、保留区和 FNV64，写入沿用双快照事务）。控制台及其后代只有该精确文件的独立写权；受管 netd 的策略能力为非继承的精确 PID 授权，通过 syscall 49 op14 读取/应用，复用原完整输出 pin、接口代际和 I/O 预算。首次冷启动读取缺失策略时应用默认值 `0/4000/4/1000/10000/100`；修改仅影响下次冷启动，活动重启保留活动配置；checksum、版本和字段边界损坏回退默认值。6次真实启动含完整DORA/ARP与同盘租约续写，串口回读和独立查询路由表证明路由 metric 从100变为321并跨重启保留；三种损坏和reset均回到100。

正式命令 `python -X utf8 -B -u tools/network/dhcp_policy_acceptance.py --out-dir target/network-dhcp-policy/formal-r1` 退出0：策略矩阵6启动，原max/SSE及netcfg回归6启动，共12；共享 Rust 1404、4 no_std、strict Clippy/格式通过。4项 Rust 机制摘门、netd 4793 native 检查及37控制+5监督摘门、SDK/netcfg 1010检查及3摘门通过。`python -X utf8 -B -u tools/network/dhcp_policy_verify.py --out-dir target/network-dhcp-policy/formal-r1 --roundtrip target/network-dhcp-policy/roundtrip-r1 --receipt docs/network-dhcp-policy-acceptance-2026-12-13.json` 退出0；1674成员原件重新导入复核，14项伪造/篡改均拒绝。证据边界是私有loopback DHCP、无公网 HTTPS、无真实断电和长期常驻主张；I/O失败仅由native合同摘门覆盖。主线和Gitee/GitHub交付以本块 main-verification 与 delivery 回执为准。完整计划仍未完成，类别3.4及3.3其余必要配置、故障回滚和长运行仍待续。Windows配置变更0；未授权清理，删除0。

## 2026-12-13：默认联网控制台启动（本块正式通过，P3闭环已验收）

基线为已交付的6b89cdfdeab5461756a8029bae29ca9532215fc0，开发分支codex/network-default-boot。显式network-default-boot发行profile从真实受管init直接启动netd与Shell，无租约时立即提供离线控制台；复用原DHCP/NSS、生产根库、固定公钥认证时间、Runtime和设备资源门。时间收发为有界非阻塞状态机，成功30000tick刷新，失败500/2000/6000tick退避，不延长旧60000tick授权。原Cargo默认验收profile保留；发行profile实际启动卷不含boot-probe。

Shell及spawn/fork/exec后代绑定独立控制台服务域。ABI63 op15启动、op16非阻塞收集仅允许原controller完整Pid/TaskKey；根退出先SIGKILL域内残留后代，待原Collection/off-CPU/CR3/device drain完成才报告退出，否则Again。controller丢失由原poll清退。普通Shell保留原诊断/网络继承与显式句柄；受限服务diagnostics清零，DHCP-only权限不扩张。exit0停机，非零清退后100tick重启。service_console_launch禁止内联以限制常用trap帧。

正式命令：`python -X utf8 -B -u tools/network/default_boot_acceptance.py --out-dir target/network-default-boot/formal-r1`退出0，输出`DEFAULT_BOOT_FORMAL_RESULTS_OK boots=12 public_https=7 native=1400 pending_independent=true`。同盘首次与重启均全新DORA/ARP/NSS/签名时间、百度与Chinaz HTTPS200；首次等待后自动刷新并第三次HTTPS。真实link down离线启动→QMP恢复→普通getent/HTTP/两站HTTPS、实际CLI stdin、exec残留60000tick后台作业清退、自SIGKILL/权限拒绝，共6默认启动；另原默认max/SSE冷暖4次、network-config冷暖2次。七次HTTPS均curl0、verify_flags0、live_bytes0，TLS峰值55980或63874字节，小于原131072上限。每次最终tasks/fd/ipc/device/timers0、actors/sockets/references0、DMA3页回收。

同冻结共享Rust1400项、4no_std、格式/strict Clippy，6协议/16时间及authenticated-time no_std/strict Clippy通过；C策略697检查、close失败显式fatal2、7个策略摘门、4个控制台摘门均命中指定断言。控制台对照分别摘后代终止、收集等待、controller授权、controller丢失清退，严格构建成功后原测试exit101；不以编译失败代替必要性。

独立命令`python -X utf8 -B -u tools/network/default_boot_verify.py --out-dir target/network-default-boot/formal-r1 --roundtrip target/network-default-boot/roundtrip-r1 --receipt docs/network-default-boot-acceptance-2026-12-13.json`在原件审核/10类篡改拒绝后，因Python3.12流式gzip收到WindowsPath退出1，留下0字节不完整包，未产生回执。保留冻结复验器不变；实际成功命令`python -X utf8 -B -u target/network-default-boot/finalize_r1.py`只对tarfile文件名施加os.fspath适配，完整重跑原audit/tamper/run，退出0，输出`DEFAULT_BOOT_EVIDENCE_OK boots=12 public_https=7 roundtrip=true complete_p3=true network_plan_complete=false`。[正式回执](network-default-boot-acceptance-2026-12-13.json)为milestone_passed；修订溯源见target/network-default-boot/independent-failure-r1.json与适配脚本。

独立核对真实kernel、22文件启动卷及helper/根/权限probe实际字节，双bank日志全部租约字段/epoch、每次新DORA与ARP、4份签名及nonce/RTT/漂移误差、完整原回归。冻结1282输入；1561成员、统计输入339807811字节（不含formal.json本身），65560606字节归档重新导入后再次全语义审核/篡改拒绝。包target/network-default-boot/roundtrip-r2/evidence.tar.gz，SHA256 d2f3878737e057aa8ff8835a871cdca5a5500442642d10143e2bd4082e79af5e。正式原件与失败/开发批均保留，不拼接。

实际终端命令`python -X utf8 -B -u tools/network/default_boot.py --console target/network-default-boot/formal-r1/image`复用已构建镜像，校验kernel/QEMU/只读启动卷，允许/data日志变化，通过loopback UART接终端。production_time=true、lease_persistence_verified=true、default_network_startup=true；本块及既交付证据补齐P3必需闭环，主线及双远端交付身份以target/network-default-boot/main-verification-2026-12-13.json和delivery-2026-12-13.json真实内容为准，无delivered不认领推送。complete_network_plan=false；类别3.3通用DHCP策略持久化已由后续独立里程碑补齐，必要配置其余项、类别3.4手工配置优先级及长期常驻仍待办。业务在BSP，AP在线不代表双核网络业务；单pin信任和16个HTTPS源端口累计上限仍是边界。Windows配置与宿主时钟修改0。本块尚无具体删除授权，实际删除0。

## 2026-12-13：固定 Roughtime 公钥认证时间与公网 HTTPS（本块正式通过，P3 继续）

受管 init 经原 DHCP/NSS 解析 time.txryan.com:2002，内核持有固定 Ed25519 公钥、批准熵 nonce、原 PIT 单调采样及策略；DNS 响应不能选择信任公钥。独立无分配 no_std Roughtime crate 严格验证委托与响应两层 Ed25519、nonce/Merkle、整个签名区间的委托有效期、最大半径及往返上限。ABI53/54 复用原 Runtime、读写句柄、用户页权限/pin 和 I/O 预算，验签失败同样计费；独立 Protocol::UdpTime/UDP2002 授权不扩大 DNS UDP53 权限。成功时原子安装 UTC、误差及有期 TLS 授权；失败不发布半份锚点或续期旧授权。普通时钟质量仍为 ExternalUnverified，TLS 信任单独表达。认证 profile 不读写 RTC，不批准 fixture 时间。

信任边界：单一固定服务，不代表多源共识或服务诚实性证明。公钥为 881563c60ff58fbcb5fa44144c161d4da6f10a9a5eb14ff4ec3e0f303264d960；[官方资料与固定摘要](network-authenticated-time-sources-2026-12-13.json)保存注册表和 draft-11 来源。实现是有界 Draft08/11 子集：最大响应4096字节，当前 ABI 单包1472字节；策略最大半径5秒，包含两个量化边沿和慢钟漂移的往返上限10秒，漂移假设1000ppm，授权60000个原PIT tick（约600秒）。draft-11规定半径至少3秒，当前实现未强制此下限，真实正式响应均为3秒，因此不宣称完整规范合规。nonce只检测相邻重复，任意历史新鲜性依赖批准熵；本地振荡器漂移和固定服务是显式假设。尚未实现自动刷新或默认发行常驻启动。

正式命令：python -X utf8 -B -u tools/network/authenticated_time_acceptance.py --out-dir target/network-authenticated-time/formal-r6 --formal，退出0，输出 AUTHENTICATED_TIME_FORMAL_RESULTS_OK boots=7 public_https=4 controls=12 native=1398 complete_p3=false。同一磁盘百度/Chinaz/百度/Chinaz共4次真实Ring3启动，每次重新DORA/ARP/NSS、两份真实签名时间响应、HTTPS200/curl0/verify_flags0及全部服务/DMA回收；无公网超时。另有无批准熵、3次有界接收超时、实际成功授权后过期3个拒绝profile，均在TCP443前拒绝。超时fixture抑制TX，只证明真实receive/close超时，不能称公网丢包实验。另6次默认max/SSE及network-config冷暖回归通过，总计13次启动。共享Rust1398、4项no_std、6项协议、16项timekeeping、authenticated-time no_std/strict Clippy、12项指定业务断言摘门均通过；预期exit101仅用于摘门必要性。

独立导出命令 tools/network/authenticated_time_verify.py 对formal-r6完成报文双签名、nonce、误差、DNS/SNI、真实内核/卷/ELF、同盘日志、原回归和重新导入审计，但最终JSON读回比较因Python timeout tuple转JSON数组退出1。原[退出1回执](network-authenticated-time-acceptance-2026-12-13.json)保留溯源，虽含milestone_passed字段也不具权威性。正式补充命令 python -X utf8 -B -u target/network-authenticated-time/finalize_r6.py 退出0，输出 AUTHENTICATED_TIME_EVIDENCE_OK boots=7 public_https=4 roundtrip=true serialization_reconciled=true complete_p3=false；使用原固定复验器重审原件与重新导入副本，逐件重算归档摘要，核对完整结果JSON语义，未改生产或冻结判据。权威[正式回执r2](network-authenticated-time-acceptance-2026-12-13-r2.json)明确记录上述错误与修正。冻结1273件输入；正式原件1628件、487636819字节（不含formal.json），归档1629成员，SHA-256 88c8b45c16dc7ace451f1eaaa398ea769b5e7c6c7c8b1cff6bc86628ce8503a0；10类篡改和238种ClientHello逐长度截断拒绝。formal-r1～r5保留各自失败/开发边界，不拼接。

production_time=true仅指上述固定公钥及漂移假设下的生产来源路径；lease_persistence_verified=true、configurable_policy_persistence=false、complete_p3=false。默认发行联网启动策略仍缺，随后继续完整计划第5节11类。单提交、main冻结内容核验、双远端交付结果以本块target/network-authenticated-time下实际回执为准；未见delivered不能推定已双推。本块尚无删除授权，不删除旧批、共享缓存或worktree。Windows配置及宿主时钟修改0。

## 2026-12-12：真实 /data 租约持久化与同盘重启重新确认（本块正式通过）

受管 netd 在原真实裸机 /data 写入固定160字节 /data/netd.lease，复用原双快照日志、Runtime预算与文件授权。记录带格式版本、序号、显示接口索引、固定重新确认策略版本、历史租约和损坏校验；校验不是认证，显示索引不是跨启动设备身份或授权。旧地址仅作为新 DISCOVER option50 偏好，绝不直接恢复旧地址、路由、DNS或旧单调时钟有效期。必须获得全新 OFFER/REQUEST/ACK、实际提交并完成原ARP冲突探测；服务器可另选地址。失租写空记录，不变快照不重复写；sync等待保留原句柄及显式待同步阶段，避免每tick重写日志，先完成待同步记录再提交最新空记录。I/O、权限、容量、短读写、sync或序号失败退出78，由原服务管理器有界监督。失败注入和失租空记录在原生模型验收，未冒称真实硬件断电故障验收。

正式命令：python -X utf8 -B -u tools/network/lease_persistence_acceptance.py --out-dir target/network-lease-persistence/formal-r3。输出 LEASE_PERSISTENCE_FORMAL_RESULTS_OK boots=11 private_https=5 rust_tests=1392 complete_p3=false。同一真实磁盘依次完成首次、保留记录重启、损坏校验、未知策略但有效校验、长度17共5次Ring3启动，每次均重新完整DORA、ARP、系统DNS和HTTPS200；后3次拒绝旧记录后重新获取并修复落盘。另通过默认max/SSE冷暖4次及network-config冷暖2次，共11次启动。共享Rust1392项、4项no_std、严格Clippy、netd3841检查/36摘门、netcfg1010检查/3摘门和6个Rust权限/预算/输出/保留字段/报文必要性对照均通过。

独立命令：python -X utf8 -B -u tools/network/lease_persistence_verify.py --out-dir target/network-lease-persistence/formal-r3 --roundtrip target/network-lease-persistence/roundtrip-r3 --receipt docs/network-lease-persistence-acceptance-2026-12-12.json。输出 LEASE_PERSISTENCE_EVIDENCE_OK boots=11 private_https=5 roundtrip=true complete_p3=false。[正式回执](network-lease-persistence-acceptance-2026-12-12.json)为milestone_passed。独立核对两bank实际字节、每个保存租约字段与本次ACK/来宾时钟、实际执行内核/启动卷/三个ELF及全部原回归场景；10类篡改均被拒绝。冻结1261项输入，正式原件1631件、统计输入443610154字节，流式归档重新导入后再次完整语义审计通过；归档SHA-256 600cad0e6d3cb9d786b0529c90e9e97c2b7ede983b2df3185d1736d35b0a3286。不展开第二份大磁盘副本。

formal-r1在旧netcfg测试误将已交付link-down loss5/progress8列为非法值处停止；修正判据为未知6/9并新增合法值渲染正例，没有放宽生产ABI。formal-r2的预算摘门只改准入未改结算，命中旧计费不变量而非业务断言，拒绝计通过；新对照一致摘掉准入/结算费用，命中原Permission断言。另补可读不可写输出页的状态无副作用断言。旧批保留溯源并完整归档，不拼接到新冻结formal-r3。

本块5次HTTPS全部为隔离loopback私网TLS fixture，未新增百度/Chinaz公网结果；RTC仍为fixture_operator_assertion，production_time=false、lease_persistence_verified=true、configurable_policy_persistence=false、complete_p3=false。没有扩大8条目/每文件4096字节VFS或增加执行权限。生产可信时间、默认发行启动策略、通用可配置策略及长期服务等仍按计划待办，整个网络未完成。提交、main内容核验、双远端结果和已批准15项清理实绩见target/network-lease-persistence下对应回执；未获得执行回执不认领清理已完成。此前链路恢复16项仍为工具策略阻止、实际删除0，不重试。Windows配置变更0。

## 2026-12-12：真实 VirtIO 链路 down/up 后重新 DHCP 与 HTTPS（本块正式通过）

本块复用原设备 Stack::link(0)、网络 Service、DHCP 状态机及受管 netd；只通过 loopback QMP 控制 QEMU 的 guestnic。真实 Ring3 从无配置启动，首次 DORA→系统 DNS→HTTPS 200 后，VirtIO link down 触发旧租约、地址、路由、DNS publication 与旧 IPv4 连接撤销；link up 后执行新 xid 的完整 DORA，原 Shell 再次完成 HTTPS 200、正文验证和 provider 清退。前后 netd 保持同一 PID、TaskKey、服务代际与重启计数，DNS publication 换代；没有重建 Runtime 或 TCP 缓冲。两次 HTTPS 均为隔离私网 TLS fixture，未新增公网结果。

DHCP 控制 ABI 用 loss=5 表示物理链路丢失，progress=8 表示可恢复 Poll；SDK 严格拒绝未知编码。netd 保持实例，以原 Runtime 单 tick 有界等待继续 Poll。物理 down 期间仍推进原服务时钟，停止 TCP poll 与硬件 I/O；诊断只忽略精确 down 接口已退休的 UDP，live 接口意外 stale 仍失败。核心必要性对照分别只摘租约撤销和可恢复 Poll，严格编译后在原指定测试真实变红，不以编译失败充抵。

正式命令：python -X utf8 -B -u tools/network/https_link_recovery_acceptance.py --out-dir target/network-https-link-recovery/formal-r5，实际输出 HTTPS_LINK_RECOVERY_FORMAL_RESULTS_OK private_https=2 fresh_dora=2 public_https=false windows_network_configuration_changes=0。同冻结内含 DNS 查询 18 项、共享 Rust 1381 项、DNS SDK 357 项、13 个 Rust 和 4 个 SDK 必要性对照；netd SDK/策略 2042 项、20 个策略及 5 个监督对照；13 件 Rust 格式、no_std、freestanding ELF 与严格 Clippy 均通过。DNS 回放控制台仍打印历史聚合标签 controls=16，实际正式回执为 13+4=17，本节以逐项清单为准。

独立命令：python -X utf8 -B -u tools/network/https_link_recovery_verify.py --out-dir target/network-https-link-recovery/formal-r5 --roundtrip target/network-https-link-recovery/roundtrip-r5 --receipt docs/network-https-link-recovery-acceptance-2026-12-12.json，实际输出 HTTPS_LINK_RECOVERY_EVIDENCE_OK private_https=2 roundtrip=true complete_p3=false。[正式回执](network-https-link-recovery-acceptance-2026-12-12.json) 为 milestone_passed；原始串口、QMP 命令、两轮 DORA、TLS 请求/响应、身份代际及资源终态独立核对通过。缺 link-down 命令、缺来宾 link-up、缺恢复 ACK、缺第二 HTTPS、provider 泄漏五类篡改全部拒绝。正式证据共 1512 件，导出 1766 个成员后逐件重新导入并再次独立审计；归档 SHA-256 8783af69603df0b7d2f63361cdfc1402f8e7247d1f64766eb816999996489b9a。

影响面另用同一 1256 项冻结通过共享 large-exec 1388 项、4 项 no_std、默认 max/SSE 冷暖四次与 network-config 冷暖两次，共 6 次回归启动；连同本块 1 次真实链路启动，总计 7 次。python -X utf8 -B -u target/network-https-link-recovery/verify_supplement_r1.py 独立核对实际内核、启动盘配置与执行 ELF、完整场景清单、6 次回归和两项核心摘门，再以流式逐文件 SHA-256 与 JSON 重新读入核验完成往返，避免额外展开副本。[影响面回执](network-https-link-recovery-impact-acceptance-2026-12-12.json) 为 milestone_passed，归档 80 件、45037291 字节，SHA-256 e152de5842285a1cda6ef20cece31813b8aa2992c0f5aa15deb31b5741fc29d5。正式原件、归档及可复验脚本保留于 target/network-https-link-recovery。

修订记录：旧 formal-r1～r3 的工具门定位失败、formal-r4 的格式门补齐前停止均不计本块正式通过。DNS 摘门现只作用于查询 execute 的实际 writable/provider 门，保留绑定入口门；原始失败批次已按清单完整归档且逐件重新读入。额外 core-controls-r1 是观察器误抄了测试 fixture 地址，原断言实际已变红；core-controls-r2 读取真实 fixture 后以两个新严格编译副本完成独立必要性验证，没有改原断言或引擎阈值。

当前边界：fixture_time=true、production_time=false、lease_persistence_verified=false、link_recovery_verified=true、complete_p3=false。Windows 网络配置变更为 0。生产可信时间、真实持久租约与默认发行启动策略仍待交付，P3 和网络全计划继续；此前各节的 false 只描述各自交付时范围。主线身份与双远端结果以 target/network-https-link-recovery/delivery-2026-12-12.json 为准。2026-12-12 清理记录订正：16 项共 3300112682 字节虽已获批且 1350 件完整归档往返通过，Remove-Item 被工具策略拦截，实际删除 0 件、释放 0 字节；见同目录 cleanup-blocked-2026-12-12-r1.json、cleanup-ready-2026-12-12-r1.json。此前引用的 cleanup-execution-2026-12-12-r1.json 不存在，撤回已执行含义，不改手段绕过拦截。


## 2026-12-12：DHCP 续租、失租恢复后的 Ring3 HTTPS（本块正式通过，P3 未闭环）

本块将受控 DHCP 生命周期与原 Ring3 TLS/HTTPS 客户端接在同次运行中。六种私网场景分别为 T1、T2、NAK 同址、NAK 改址、到期同址、到期改址；每种用同一启动盘完成冷/暖两次启动，共 12 次启动、24 次真实 Ring3 HTTPS。T1/T2 续租后再次 HTTPS；NAK/到期场景实际撤销旧配置与旧连接，再执行完整 DORA 并再次 HTTPS。T2 wire 中 DHCP DNS 从 `10.0.2.3` 切到 `10.0.2.5`；改址恢复从 `10.0.2.15` 切到 `10.0.2.16`。每个 TLS 请求的正文、TLS 及证书验证状态、旧 DNS/TCP 句柄撤销或同址续接、provider 清退和资源终态均由独立 `boot_check` 核验。

这 24 次是隔离 raw-Ethernet loopback 的真实私网 TLS fixture：客户端在 Ring3，TLS 服务端在本机 `127.0.0.1`，DNS 真实发包，不用 hosts 覆盖。fixture CA 和 RTC 均为测试输入，不是生产可信时间或公网证据。另有 1 次 DNS 授权反事实：首次 HTTPS 成功，候选内核只收窄 DNS peer/prefix 后，在 DHCP 切换 DNS 时第二次查询被拒绝，wire 无第二个 DNS、TCP SYN 或 TLS。query/DHCP 权限拒绝各 1 次；百度与 `ping.chinaz.com` 公网矩阵计 4 次启动、8 次 HTTPS；原默认/配置回归 6 次启动。总计 25 次正式启动。

正式命令：`python -X utf8 -B -u tools/network/https_dhcp_recovery.py --out-dir target/network-https-dhcp-recovery/formal-r2 --formal`，输出 `HTTPS_DHCP_RECOVERY_FORMAL_RESULTS_OK boots=25 private_https=24 public_https=8 dns_control_https=1 complete_p3=false`。共享原生 1386 项、4 项 no_std、SDK 57 项、helper 91 项及其严格构建/Clippy检查通过。首轮 formal-r1 在 5 次启动后因观察器把 IRQ 日志行插入的分段输出误认作业务快照而停止；该批保留且不拼接正例。修正只统一分离业务流和 NIC 记录后，以全新冻结完整运行 formal-r2。

独立命令：`python -X utf8 -B -u tools/network/https_dhcp_recovery_verify.py --out-dir target/network-https-dhcp-recovery/formal-r2 --roundtrip target/network-https-dhcp-recovery/roundtrip-r2 --receipt docs/network-https-dhcp-recovery-acceptance-2026-12-12.json`，输出 `HTTPS_DHCP_RECOVERY_EVIDENCE_OK boots=25 roundtrip=true complete_p3=false`。[正式回执](network-https-dhcp-recovery-acceptance-2026-12-12.json) 为 `milestone_passed`；完整正式原件在 `target/network-https-dhcp-recovery/formal-r2`。4,755 个成员、117,236,989 字节的归档重新导入后再次完整审计通过，SHA-256 `95baea8d81f028eeb7d4365e182fb8f028261b9ca300d73b5a457f0ceb6d9a4e`；7 类篡改（epoch、旧 DNS、旧 TCP、withdrawal、TLS、资源、backend wire）均被拒绝。

边界：`fixture_time=true`、`production_time=false`、`lease_persistence_verified=false`、`link_recovery_verified=false`、`complete_p3=false`，Windows 网络配置变更为 0。该块未验证真实链路 down/up，也未验证生产可信时钟或租约持久化；私网 fixture TLS、8 次公网 HTTPS 与系统真实断网恢复分别记账。它补上 T1/T2、NAK/到期、地址/DNS 变化后的再次 HTTPS，不代表完整用户所需 P3 或全部网络计划完成。

## 2026-12-12：受管 netd 故障退避重启前后公网 HTTPS 与同盘重启（本块正式通过）

真实 Ring3 专用 network-https-lifecycle-probe 从无 IPv4 地址和默认路由启动，受管 netd 完成 DORA，原系统发布 DNS，原 Shell 请求百度或 Chinaz 的 /robots.txt。第一次 HTTPS 成功后，init 对真实 netd PID 发送 SIGKILL；原服务管理器进入 20 tick Backoff，再创建独立 PID、TaskKey 新代际和 DHCP-only domain，随后第二个原 Shell 再次通过系统 DNS 完成 HTTPS。两站各首次启动及同盘重启，4 次启动中共 8 次公网 HTTPS 均 HTTP/1.1 200、curl 0、QEMU 33。生产根库保持固定 113 根 NSS ServerAuth，未加入私网测试根。专用配置仍不代表默认发行镜像策略。

开发对照先使用已交付 752c1d2355584a7cc56816557e7fbdfac519b238 的原内核和原 helper：首次百度 200，netd 重启后原固定源端口 54000 返回 connect error2/system=-22；源码明确将 PortUsed 映射为 Invalid。修复在原 HTTPS 状态机增加 el_net_https_get_ports，复用 syscall49 op12、原 Service/Pool/缓冲和完整 tuple 授权。内核 grant 与 helper 构建共同引用唯一可信 CLI_TCP_PORTS=[54000,54015]，wire 独立确认前后请求分别使用 54000/54001。原显式单端口 SDK 入口不变；释放和服务重启均不清空端口历史，16 个候选累计耗尽返回 EL_NET_HTTPS_PORT_EXHAUSTED=17、system=-99，不回退、不刷新 deadline。这里没有交付长期 TIME_WAIT/端口安全回收。

正式必要性镜像只把 helper 请求区间缩为 [54000,54000]，首次仍 200，第二次真实 typed Exhausted，且无新 SYN、无 ClientHello、无响应正文。443 权限摘除镜像两次均 Permission=12/system=-13，DNS 保留但无 TCP SYN/TLS；query 和 DHCP 权限拒绝仍无 NIC 报文或静态回退。init 无 DHCP control，两个 netd 实例各自的真实 query/UDP/TCP443 调用均被拒绝。只有最初一次 TCP pool 附着，原 provider、socket、引用、服务与 DMA 回收门全部通过。

注意：netd 退出本来就保留共享 DHCP lease。本轮两个实例观察到相同 xid/obtained，地址、DNS 和 publication_generation 保持相同；这是真实服务故障恢复证据，不能改称 NAK、租约到期、链路中断或地址/DNS 变化恢复。2026-12-12 修订前块“需要恢复后重新附着”的猜测：已读到现有活动 TCP pool 的 IPv4 家族退休和原缓冲复用机制；后续按真实集成失败修复，不重复开发整体 suspend/resume，也不放宽已 suspended 旧 pool 的 ConfigurationLost 拒绝。

第一正式批次 formal-r1 在 443 拒绝组合镜像终态触发旧 NO_WIRE_CONTROL：两次请求均 Permission、清退通过，但旧静态拒绝配置要求整个来宾零报文，与本块真实 DHCP/DNS 不兼容。原内核、串口 panic 与冻结原件保留，不计正式通过。修复将零报文断言限定到原静态拒绝配置；受管 DHCP/DNS 组合另在实际 NIC 发布前逐帧断言禁止 TCP，并由独立观察器检查拒绝窗口无 SYN/ClientHello。修订后新冻结完整重跑 formal-r2，没有拼接旧正例。dev-denied-r2 来宾已退出33，但期间新增 helper error17 编排测试使完整源码摘要改变，仅用作开发诊断，不算正式验收。

正式命令为 python -X utf8 -B -u tools/network/https_recovery.py --out-dir target/network-https-recovery/formal-r2 --formal。冻结 1250 项输入，完成 27 次启动：公网恢复/同盘重启 4、单端口及 443 拒绝 2、query/DHCP 拒绝 2、真实 TLS 私网安全矩阵 9、原默认 max/SSE 与网络配置首次/重启 6、原 netd 监督 max/SSE 首次/重启 4。含单端口反例的首次成功在内共 9 次公网成功连接；TLS 私网 9 项单独记账，不算公网。共享原生 1386 项、4 个 no_std、SDK 57 项、helper 91 项、rustfmt 和严格 Clippy 均通过。HTTPS 峰值与原 131072 字节上限保持，结束 live_bytes=0。

独立命令为 python -X utf8 -B -u tools/network/https_recovery_verify.py --out-dir target/network-https-recovery/formal-r2 --roundtrip target/network-https-recovery/roundtrip-r2 --receipt docs/network-https-service-recovery-acceptance-2026-12-12.json。独立核对实际源码、工具、依赖、执行镜像/启动卷、串口、源端口、DNS/SNI、服务身份/退避、租约及完整资源终态，7 类篡改全部拒绝。[正式回执](network-https-service-recovery-acceptance-2026-12-12.json) 为 milestone_passed。导出 5024 个成员、141305502 字节，SHA-256 e04bd50fe9deeaef7b6ee8506cda0e478af2adb83780a25fbaf2d972a355dec1；逐文件重新导入后再次完整独立审计通过。

边界为 fixture_time=true、production_time=false、complete_p3=false、dhcp_loss_recovery=false、lease_persistence_verified=false、Windows 网络配置变更 0。RTC 仍为 fixture_operator_assertion。完整 P3 还缺续租 T1/T2、NAK/到期、链路恢复、地址/DNS 变化后的再次 HTTPS，以及生产可信时间；持久租约未验收，重启使用重新获取。网络整体尚未完成。Git main 身份、双远端 ls-remote 和提交后清理结果以 target/network-https-recovery 下交付/清理回执为准；共享缓存、旧 worktree 和 15 件其他会话文件保留。

## 2026-12-12：受管 netd 冷启动 DHCP、系统 DNS、公网 HTTPS 与同盘重启（本块正式通过）

专用真实 Ring3 启动配置 network-https-lifecycle-probe 从无 IPv4 地址、无默认路由开始，由已有服务管理器启动独立 netd；netd 完成实际 DHCP DORA，原网络服务发布 DNS，init 再通过普通 spawn 启动原 Shell。百度和 Chinaz 的 /robots.txt 均完成首次启动及同盘重启，四次均 HTTP/1.1 200、curl 0、QEMU 33。启动卷只提供 dhcp 1 0、hosts: dns 和空 hosts，没有 resolv.conf 或预置来宾地址。使用普通启动卷固定的 113 根生产 NSS ServerAuth 根库。专用配置验收不表示默认发行镜像已经采用该策略。

init 只有 query 与受限 socket 权限，没有 DHCP control；netd 的 PID、TaskKey 和服务代际独立，只获 DHCP control，真实 query/UDP/TCP443 调用全部返回 Permission。受限服务装载现在只继承文件授权，不再隐式继承管理者网络域；普通子进程保持原继承规则。仅摘掉隔离门的严格编译副本，在指定权限断言真实变红（exit 101）。原两组 TCP 缓冲在首次租约后附着 epoch 1，没有重建缓冲；恢复后的再次附着仍待下一块。

正式入口是 tools/network/https_lifecycle.py 的 --formal 模式，证据为 target/network-https-lifecycle/formal-r5。首轮 Chinaz 的 TLS 握手通过，但 HTTP 响应不完整，生产路径以 EL_NET_HTTPS_TRUNCATED=15 拒绝，未计通过；原日志和构建完整保留于 formal-r5/failed-chinaz-attempt-1。已归档的 formal-r5/resume-driver.py 核对同一 1248 项冻结输入后继续未完成阶段，先前通过项不重写、不放宽门。最终输出 HTTPS_DHCP_BOOT_FORMAL_RESULTS_OK positive=4 controls=2 regression=6 supervision=4 failed_public_attempts=1 production_time=false complete_p3=false。

正式矩阵有 16 次通过启动：公网首次/重启 4 次、query 与 DHCP 权限拒绝 2 次、原默认 max/SSE 与网络配置首次/重启 6 次、原 netd 监督 max/SSE 首次/重启 4 次；另保留 1 次公网失败尝试。原生共享 1386 项、4 项 no_std、rustfmt 和严格 Clippy 通过。两个拒绝对照无网络报文、无静态回退；四次公网均完成原 Shell/终端场景，结束 actors/sockets/references 与 provider live_bytes 全为 0，DMA 回收 3 页。百度/Chinaz TLS 峰值分别为 55,980/63,874 字节，原 131,072 字节上限不变。

监督验收工具改为只打包明确 17 个必需 ELF，启动卷保持 22 个普通文件，避免共享缓存累积的旧程序误入卷；原 32 文件容量不扩大。污染卷触发 TooManyFiles；同一失败内核只换明确清单启动卷后，原监督场景全部通过。本轮正式回归再次逐 ELF、卷摘要和文件清单核对。串口观察器只剥离插入统计行的完整 NIC 报文记录；把 live_bytes=0 改成 1 的真实日志仍被拒绝。

独立命令为 python -X utf8 -B -u tools/network/https_lifecycle_verify.py --out-dir target/network-https-lifecycle/formal-r5 --roundtrip target/network-https-lifecycle/roundtrip-r5 --receipt docs/network-https-dhcp-boot-acceptance-2026-12-12.json。输出 HTTPS_DHCP_BOOT_EVIDENCE_AUDIT_OK；[正式回执](network-https-dhcp-boot-acceptance-2026-12-12.json) 为 milestone_passed。源码、工具、锁定依赖、原始串口、DORA/wire、服务归属、内核/启动卷和同盘代际独立核对通过，6 类篡改全部拒绝。导出 4079 个成员、118,590,258 字节，SHA-256 377a255944d938d2e52bd4aa912c32770db5182b602a0cb5b4bd3358adca9260；重新导入后再次完整审计通过。

边界保持 fixture_time=true、production_time=false、complete_p3=false、renewal_recovery_verified=false、Windows 网络配置变更 0。RTC 仍是显式 fixture_operator_assertion；未认证生产时间，未验收同次运行中的 T1/T2、NAK/到期、链路恢复、地址/DNS 变化或服务重启后的再次 HTTPS。重启走真实重新 DHCP 获取，没有宣称持久租约恢复。下一块按 P3 补恢复路径，网络整体尚未完成。

本次交付后执行已授权清理：211 个旧目录共 10,446,616,011 字节已归档为 2,064,177,716 字节，40,926 件逐文件重新读入核验通过；formal-r4 另 220,150,163 字节已归档为 49,660,038 字节，2,423 件核验通过。入口为 target/network-https-lifecycle 下 cleanup-inventory-2026-12-12.json、两个归档 manifest 和两个 cleanup apply 脚本。保留最终正式证据、归档、清单、共享缓存、全部旧 worktree 与其他会话文件；实际清理结果和 Git 交付身份读取该目录对应回执，双远端分别 ls-remote 核对。

## 2026-12-11：百度与 Chinaz 公网 HTTPS（正式验收与影响面复核通过）

2026-12-12 修订：本节保留 12-11 静态公网探针的历史边界，新增受管 DHCP 与同盘重启证据见本账本顶部。用户将第二个公网目标改为 `ping.chinaz.com`。当前真实 Ring3 Shell 已分别执行 `run /bin/curl -i https://www.baidu.com/robots.txt` 和 `run /bin/curl -i https://ping.chinaz.com/robots.txt`，两站均返回 HTTP/1.1 200、curl 状态 0、QEMU 退出 33，并完成原 Shell 场景与 DMA 回收。DNS wire 查询和 TLS ClientHello SNI 均为实际目标名；使用普通启动归档中的固定 113 根 NSS ServerAuth 根库，证书验证标志为 0。两站 provider 峰值分别为 55,980/63,874 字节，结束 live_bytes=0，槽位/字节额度耗尽和分配失败均为 0；TLS live-byte 上限保持 131,072，分配槽位上限为 192。

正式命令：`python -X utf8 -B -u tools/network/https_public_acceptance.py --out-dir target/network-https-public/formal-baidu-chinaz-r23`，输出 `HTTPS_PUBLIC_FORMAL_RESULTS_OK cases=2 public_connections=2 production_time=false`。独立命令：`python -X utf8 -B -u tools/network/https_public_verify.py --out-dir target/network-https-public/formal-baidu-chinaz-r23 --roundtrip target/network-https-public/roundtrip-baidu-chinaz-r23 --receipt docs/network-https-public-acceptance-2026-12-11.json`，输出 `HTTPS_PUBLIC_EVIDENCE_AUDIT_OK`；[正式回执](network-https-public-acceptance-2026-12-11.json) 为 milestone_passed。归档 65,245,897 字节、1,221 个成员，SHA-256 `f45e9b9c930e29b6e7de465ed4808f09730b48fe1907cd4f5ec9d30267157cbb`；源码、工具、生产根库、实际启动卷/helper 与原始串口记录重新导入后再次独立审计通过，6 类回执篡改全部拒绝。

实现把根库完整摘要校验和有界 subject 摘要索引准备提前到 TCP 建连前；名称索引只筛选候选，Mbed TLS 继续执行主机名、签名及链约束验证。未命中索引时重新验证整库并兼容完整名称扫描；每条索引最多 80 字节。TLS 分配复用一次有界会话工作区，覆盖重复分配、碎片、重叠拒绝、清零及释放失败，不按每次临时分配消耗额外来宾 VMA。HTTP 请求使用固定 User-Agent，并保持精确请求和原有正文容量限制。

当前证据严格为 `public_https=true`、生产根库已使用、`fixture_time=true`、`production_time=false`、Windows 网络配置变更 0。来宾此探针仍预置 `10.0.2.15/24`、网关及 DNS；QEMU 命令中的 dhcpstart 不等于来宾已执行 DHCP。尚未证明 netd 冷启动 DHCP→DNS→HTTPS、续租/断网恢复后的再次 HTTPS 或同盘重启联网；P1 生产可信时间和 P3 闭环继续待办。旧 YouTube 离线证书 fixture 及 r19—r22 失败现场保留。r22 已观测两站 200，但 Chinaz 无尾部换行使 UART 观察器停住，不能抵充正式结果；r23 使用 Shell 既有 run 状态输出后完整退出。

最终源码的真实 TLS fixture 9/9 及独立往返通过，见 [r7 回执](network-https-ring3-acceptance-2026-12-11-r7.json)。共享影响面正式矩阵完成 33 次 QEMU 启动：根库 9、时间 10、provider 8、原回归 6；原生共享测试 1,385 项、4 项 no_std、严格 Clippy，以及 21 项平台边界和 6 项生产摘门均通过。HTTP/NSS/EDNS 的 16 套正例和 42 项摘门对照、HTTPS CLI 的 56 案例/758 检查、SDK 47 案例、helper 90 案例也通过；原生 modeled 结果不替代真实 TLS。完整记录见 [影响面回执](network-https-public-impact-acceptance-2026-12-11.json)。

根库独立审计与重新导入通过，36 类篡改被拒绝，归档 141,511,671 字节、1,987 成员，摘要 74981f675d565c41ffd848a27168418ae92585732bf1063b657dfe1023fe5823。issuer-fallback 对照实际在百度验证后的扫描计数断言退出，尚未执行下一条 YouTube 离线链；旧观察器错误要求后者失败结果，已按探针顺序订正，仍严格要求 error16、exit35、零泄漏和无 ClientHello。原冻结及原回执未改写；独立审计用 --source-root 指向原快照，只允许两个审计脚本与 TLS README 资源说明不同，额外 3 项守卫确认生产源码变化或缺少原快照均拒绝。观察器修订另有 4 成员小归档并逐文件再导入核验，摘要及新旧源码身份均在影响面回执中，不能把修订后的工具源码冒充原运行冻结。

本块 Git 交付身份、main 内容核对及双远端 ls-remote 结果以 target/network-https-public/delivery-2026-12-11.json 为准。下一块按 P3 接通已有服务管理器/netd 与 DHCP、DNS、HTTPS 的同次运行及同盘重启证据；P1 生产可信时间和其余网络类别继续待办。以下既有里程碑保持其历史证据边界。

## 2026-12-11：Shell HTTPS 的真实 Ring3 TLS fixture（正式验收与往返复核通过）

Shell `curl https://…` 现在可以通过现有 NSS/hosts 解析与用户网络 ABI 启动有界 `net-https` ELF；helper 使用固定 TCP/443 授权、显式熵和 TLS 时间 capability，并在响应发布前要求证书验证、TLS 关闭、TCP FIN ACK、句柄关闭及 provider 内存清退全部成功。单映像仍受 1 MiB 启动归档上限约束。

正式命令：`python -X utf8 -B -u tools/network/https_ring3_acceptance.py --out-dir target/network-https-helper/formal-r2`。真实 QEMU/Ring3 的 9 项矩阵通过：TLS 1.3 与 TLS 1.2 各完成一轮 HTTP 200/正文读取；错误主机名、过期证书、不可信根、TCP/443 拒绝、时间 capability 缺失、熵 capability 缺失及损坏握手均在不发布 HTTP 正文的情况下失败。矩阵退出 `HTTPS_RING3_FORMAL_RESULTS_OK cases=9 public_https=false`。

独立审计与证据再导入命令：`python -X utf8 -B -u tools/network/https_ring3_verify.py --out-dir target/network-https-helper/formal-r2 --roundtrip target/network-https-helper/roundtrip-r2 --receipt docs/network-https-ring3-acceptance-2026-12-11.json`。结果为 `HTTPS_RING3_EVIDENCE_AUDIT_OK`，正式 JSON 状态 `milestone_passed`，9/9 案例逐项复核通过；导出包含 2,526 个成员、89,543,186 字节，SHA-256 为 `62e341afcc79916ccc161c8fe63faeb3fd4ab992f9acf91eab952c6bdc25e126`。

本块是受限 loopback/guestfwd TLS fixture：`fixture_only=true`、`public_https=false`、`production_time=false`、`production_roots=false`、公网连接 0、Windows 网络配置变更 0。它验证了真实 Ring3 TLS/HTTP 路径与失败门，不证明公网连接或必需联网闭环。下一步要让标准启动卷的生产根库和已授权时间能力实际参与非夹具 TLS 请求，再验证指定公网目标及 DHCP/DNS、续租或断网恢复、再次 HTTPS 和重启恢复。

## 2026-12-10：HTTPS TCP/443 独立能力槽（原生正式回归通过，未宣称 HTTPS）

网络 Socket Service 现在把 HTTPS 所需的远端 `443` 授权表示为独立的 `Protocol::Tcp443` policy 槽。普通 `Protocol::Tcp` 仍保持原有 HTTP 远端端口边界；即使普通 TCP policy 的远端区间意外覆盖 `443`，也不能替代显式的 `tcp_443` 授权。一个进程可以同时持有 UDP、HTTP TCP 和 HTTPS TCP 三个独立 policy，范围不会合并。

原生回归命令：

`$env:CARGO_TARGET_DIR='target/network-guest-build-cache/rust'; $env:RUST_MIN_STACK='16777216'; cargo test --lib socket_tests`

结果：`251 passed; 0 failed`。新增正反向场景确认：显式 `443` grant 可打开 TCP/443；`80`、`81`、`442`、`444` 及未获显式 `443` grant 的进程均不能借用该能力。严格 Clippy（`cargo clippy --lib --tests -- -D warnings`）和裸机 `network-shell-probe` release 检查也通过。

本块只完成授权模型前置，不代表 Shell 已接受 `https://`、大型 HTTPS helper 已安装、真实 TLS 握手、Ring3 私有 TLS endpoint、公网 HTTPS 或 DHCP 生命周期闭环。

## 2026-12-10：HTTPS SDK 外层传输边界（范围正式验收通过，未宣称真实 HTTPS）

新增 `src/user_runtime/sdk/net/https/`，把 HTTPS GET 的外层状态机接到现有
TLS provider、根库验证配置、TCP transport 和生产 HTTP/1.1 解码器。它固定
TCP 443、SNI/hostname、单一绝对 deadline、熵/时间 capability 输入，并覆盖
短读写、`WANT_READ`/`WANT_WRITE`、取消、超时、证书/根库/时间/权限错误、
`Content-Length`/chunked/EOF/截断响应、TLS `close_notify`、TCP 半关闭、
FIN ACK、关闭失败时句柄保留以及 provider 资源清退。根库 CA callback 的失败
路径也保留 `failure_stage=4`，让根库读取、摘要或解析失败不会被误报成成功。

同源原生命令：

`python -X utf8 -B -u tools/network/https_client.py --output target/network-https-client/dev-r5`

实际结果为 `HTTPS_NATIVE_OK cases=46 tls=scripted http=production transport=production`，
并通过 `HTTPS_CLIENT_FORMAL_OK scope=sdk-orchestration cases=46 actual_tls_handshake=false`
及 freestanding 客户端对象编译。结果回执
位于 `target/network-https-client/dev-r5/development.json`，往返读取通过。
独立复核命令为 `python -X utf8 -B -u tools/network/https_client_verify.py --receipt target/network-https-client/dev-r4/development.json`，
输出 `HTTPS_CLIENT_RECEIPT_OK scope=sdk-orchestration cases=46 actual_tls_handshake=false`。

这块的证据等级是客户端外层开发验收：`actual_tls_handshake=false`、
`ring3=false`、`public_https=false`。它没有接入 Shell 的 URL 解析、TCP 443
policy、时间 handle 继承、真实 TLS endpoint、DHCP/DNS 生命周期或公网
`www.baidu.com`/`www.youtube.com`；这些仍是后续 P2/P3 工作。

## 2026-12-09：固定生产根库接入普通启动归档（正式验收通过）

本块把固定的 Mozilla NSS ServerAuth 根库接入普通 Ring3 启动归档，路径为 etc/tls/server-auth-roots.bin。归档目录 etc、etc/tls 为 0555，根库为 0444，内容为固定的 124718 字节、SHA-256 76096577343d7bdc6ea6d7476e207a70e04a5a14bddcf54079a30014804e9f8d；构建器拒绝重复路径、可写父目录、符号链接、缺失或未审查来源，并拒绝把测试 CA 放入普通归档。

正式入口为 tools/network/default_trust_acceptance.py，独立复核入口为 tools/network/default_trust_verify.py，正式回执为 docs/network-default-trust-acceptance-2026-12-09.json。正式结果在真实 Ring3/QEMU 中完成普通启动与同盘重启各 1 次（均退出 33，完整 19 个用户运行场景），并对 unified IRQ、Shell、配置和 netd 四种归档包装逐字节检查；缺失根库与单字节元数据篡改均失败关闭，不发布候选、不产生 ClientHello，live bytes 清零。13 项归档单元测试、5 次根库相关启动和 1352 个导出成员往返复核通过。

这块只证明生产根库已经进入普通启动归档并且 Ring3 能稳定读取；authenticated_tls=false、https=false、public_network=false、生产可信时间仍未成立。它不能认领 DHCP→DNS→HTTPS、续租/断网恢复后的再次 HTTPS 或重启后自动联网闭环。

## 2026-12-09：固定NSS根库与Ring3证书验证（正式验收通过）

当前分支 codex/network-tls-ca-store；本块在 f6b5eb96a454dc1109807f4370d4133f88d08636 基线上完成开发，随后由本提交交付。
本块已通过 formal-r2 正式矩阵、独立证据审计与导出再导入往返核验；正式回执为 [根库正式JSON](network-tls-root-store-acceptance-2026-12-09.json)。

根库8次（正例4次、失败关闭2次、摘门必要性2次）、时间场景10次、provider场景8次、既有回归6次启动均完成；独立核验确认113张根证书、33类篡改拒绝、1916个归档成员往返一致。证据目录为 target/network-tls-root-store/formal-r2/ 与 target/network-tls-root-store/roundtrip-r2/。

开发批次dev-r44/r45/r46已在真实Ring3读取并解析113根，固定百度及YouTube服务器链直接
使用生产NSS候选返回result=0 flags=0 candidates=1；错误签名的生产候选被拒绝。
隔离合成链覆盖主机名、有效期、ServerAuth EKU、坏签名、不可信根和distrust-after拒绝。
SDK存活分配128槽、TLS live bytes上限128KiB，实际峰值116槽、27982字节，退出live_bytes=0；
SDK探针覆盖128槽成功、第129次拒绝、内容保持、逆序释放及复用清零。普通进程页额度不变；
SDK/TLS容量探针局部额度512页，裸机VMA元数据容量256。

实际命令 `python -X utf8 -B -u tools/network/tls_root_store.py --output target/network-tls-root-store/dev-r48 --case controls`
退出0，缺失及篡改两次QEMU均exit33：缺失errno2；仅翻转首条distrust元数据的篡改在第113条
整库摘要核验返回errno22；均发布0候选、ClientHello0、live_bytes0，物理页回到1126并通过完整Shell回归。
`python -X utf8 -B -u tools/network/tls_root_store.py --output target/network-tls-root-store/dev-r49 --case necessity`
退出0；仅摘除整库摘要比较命中error10，仅摘除失败候选计数清零命中error17。两者严格编译成功，
用户态退出133触发内核预期83断言，QEMU exit35，未把编译失败、页故障或超时当成必要性通过。

最新日期修正避免12月越界读取，并加入12月31日、合法闰日及非法闰日检查；旧批次不能抵充
修改后正式结果。正式命令为 `python -X utf8 -B -u tools/network/tls_root_store_acceptance.py --out-dir target/network-tls-root-store/formal-r2`；
独立复核入口 tls_root_store_verify.py 覆盖逐证据身份、拒绝篡改及导出再导入；formal-r2 已完成。

所有上述证书结果均为-net none离线fixture，时间标签fixture_operator_assertion，RTC原始质量Unverified。
本段历史验收时根库仅进入专用探针启动归档；普通启动归档接入已由上方新里程碑验收。生产可信时间、认证TLS握手、HTTPS、公网
www.baidu.com / www.youtube.com及必需联网闭环仍待办，不能认领P1出口。本块正式通过只证明受限根库读取、摘要失败关闭、Ring3 CA callback及时间用途门在离线 fixture 中的边界行为。
修订记录：dev-r33仅证明合成链和错误签名NSS候选拒绝；dev-r44起才直接验证固定有效服务器链。
r45时间观察器、r46缺失回调断言、r47夹具重复释放及此前失败现场全部保留，不抵充通过。

## 历史开发记录（dev-r33，后续修订以上节为准）

更新：真实 Ring3 `dev-r33` 的证书链callback fixture通过正链及拒绝对照。输出
`TLS_ROOT_CHAIN_VALID status=0 flags=0`；错误主机名 `flags=4`、过期 `flags=1`、未来
`flags=512`、客户端用途通过密码学链验证但 ServerAuth 用途门拒绝 (`usage=10240`)、坏签名
`flags=8`、不受信任根 `flags=8`、distrust-after `flags=8`。汇总
`TLS_ROOT_CHAIN_FIXTURES_OK valid=1 host=1 expired=1 future=1 eku=1 signature=1 untrusted=1 distrust=1`；
其余结果为113根解析、CA callback 正反例、时间 callback 四场景通过，provider `error=0`、
`live_bytes=0`、峰值27,982字节。批次命令：`python -X utf8 -B -u tools/network/tls_root_store.py
--output target/network-tls-root-store/dev-r33 --repeats 1`；证据保存在对应目录的
`development.json`、`boot.json`、`kernel-build.json`、`kernel.bin`、`probe.elf` 与
`unified-irq.raw`。这是合成测试 CA/证书链的 `-net none` 开发fixture，测试根与113张生产候选根分开。
`mbedtls_x509_crt_verify_with_ca_cb` 实际调用生产 `el_tls_root_ca_callback` 搜索 NSS 根库；测试包装器释放
生产候选，然后仅向该次合成链注入隔离的 fixture root，并用 fixture root fingerprint/cutoff 驱动时间回调。
因此它证明 Mbed TLS callback 入口、NSS 根库扫描/issuer候选读取、合成链签名、主机名、有效期、ServerAuth EKU、
不可信根与 distrust-after 的组合可运行。新增 production-candidate 对照让真实 NSS 候选直接进入验证器，并以 `flags=8` 拒绝错误签名；这不证明任何有效 NSS 生产根已验证服务器链，也没有使用真实公网证书链。
验证上下文对至多8个、序列化长度不超过512字节的无匹配 issuer 记忆精确规范化后的名称；超出范围的名称仍完整
扫描根库，正匹配不缓存候选。provider 退出时 `live_bytes=0`。本结果不证明生产时间可信、真实 TLS 握手、HTTPS、
默认镜像根库集成或公网连接。

基于当前开发分支 `codex/network-tls-ca-store`，HEAD 与本地 `main` 为
`f6b5eb96a454dc1109807f4370d4133f88d08636`，Gitee `main` 现场核对相同；本次 GitHub `ls-remote`
以 `SSL_ERROR_SYSCALL` 失败，故当前 GitHub 状态未核实。本节记录未提交开发结果，不改变已交付能力状态。
固定 Mozilla NSS `NSS_3_135_RTM` 根库为113张 ServerAuth Trusted Delegator，4张含
`server distrust-after`，完整根库SHA256 `76096577343d7bdc6ea6d7476e207a70e04a5a14bddcf54079a30014804e9f8d`。
真实Ring3 `dev-r17`从只读boot VFS读取全库并逐张以Mbed TLS解析，哈希检查和解析均通过；CA callback
真实正例将根证书subject作为child issuer并命中相同DER候选，虚构CN issuer的负例返回空候选；时间callback
验证有效期、未来证书、过期证书和distrust-after拒绝四种情形。
probe结束provider `error=0`、`live_bytes=0`、峰值27,982字节。固定根DER最大2007字节，工作缓冲上限
2048字节；256字节单次VFS读取保持不变，根库有限扫描期限为1800 tick。证书解析可用PSA SHA-1
解码三张SHA-1自签根，但TLS配置使用Mbed TLS默认X.509 profile（SHA-256及以上）、AEAD套件白名单及
不含SHA-1的握手签名白名单。

`dev-r17`输出 `TLS_ROOT_TIME_VALID status=0 flags=0`、`FUTURE flags=512`、`EXPIRED flags=1`、
`DISTRUST flags=8`，provider `error=0`、`live_bytes=0`、峰值27,982字节、ClientHello 223字节；
时间服务读取5次，QEMU以预期exit 33结束。此前`dev-r15/r16`暴露10秒fixture租期在全库扫描期间过期；
验证器现保留时间服务实际错误码，根库专用fixture租期为60秒，过期控制仍单独保留。此修订只改善fixture
覆盖和故障诊断，不构成生产授时能力。

上述结果仍属于单次 `-net none` 开发fixture，时间标签为 `fixture_operator_assertion`。根库仍只打入专用probe，
尚未进入默认发行镜像；合成链不是 `www.baidu.com` 或 `www.youtube.com` 的真实服务器链。没有执行认证TLS
握手、HTTPS或公网连接。正式验收、独立冷核和往返核验尚未运行，因此不能标记P1 TLS出口、HTTPS或完整联网闭环。
此前解析失败r1-r7、callback栈保护页失败r10、编译失败r12、时间fixture租期失败r14-r16、证书链读取/顺序
失败r18-r21、callback错误信任中间证书的r23、超时r24、缓存头编译错误r25、根证书缓存触发栈保护页的r26、
根缓存超过provider分配槽导致清退失败的r29均保留原件，不抵充通过；r27编译失败、r28同一编译错误也保留。
下一步按P1继续接通生产所需根库分发与可信时间来源，再验证真实服务器链并进入TLS握手；测试 CA 必须持续与
生产信任源隔离。

## 2026-12-08：P1 TLS时间用途门（r5正式验收与独立复核通过）

基于已交付的provider提交e329a709290c1e37af6f9fc94a0bffc29e1a8383，开发分支为codex/network-tls-time。
前置provider的本地main/Gitee/GitHub main已分别ls-remote核对一致，main额外两次同盘冷暖
与独立重核通过；实际交付记录为target/network-tls-provider/delivery-r5.json。

本块复用TimeService、ClockControl和原有理数单调时钟域，增加独立的、需显式批准的
时间用途门。批准包含误差、漂移、相对tick期限和32字节来源标识；同值校时也撤销批准，
失败或无权校时不撤销，改变显示偏移不影响批准。普通RTC/Manual/External质量标签保持，
来源标识只是审计ID，不是签名。没有自动批准RTC或宣称已实现网络认证授时。

Ring3只读syscall52复用原handle权限、用户页校验/pin与I/O预算，160字节ETM1包只允许
完整成功发布；不开放批准、校时或RTC写入。SDK要求整个不确定时间区间落在证书有效期内。
真实来宾组合只在BSP启动时读现有CMOS驱动，明确标记fixture_operator_assertion；
无授权、未批准、期限届满、校时撤销、未初始化或误差过大时不得初始化密码库/读取熵。
生产可信时间来源及证书链实际时间验证继续待办，本块不能替代P1完整出口。

修订记录：formal-r2的正式执行产物曾报告矩阵完成，但独立SDK审查发现公开的
`el_tls_time` 可被构造为不一致的字段组合，且有效期计算存在未验证的快照字段与
舍入边界。因此r2不构成正式验收，原始结果保留，不覆盖、不抵充后续批次。

当前修订在 `el_tls_time_validity()` 重验ETM1自描述区间、最长86400秒期限及漂移上限，
并用分离的秒/纳秒向外取整，避免构造绝对纳秒时间。完整正式批次r5退出0：同一源码快照
覆盖1,384项共享测试、15项native provider检查及5项生产门必要性对照、4项no_std、
10次时间门Ring3启动、8次provider启动、6次兼容回归、76项C SDK检查、10项Rust时钟测试
及16项生产门控制。正式结果见 [`formal-r5/full.json`](../target/network-tls-time/formal-r5/full.json)。
独立核验及证据往返也退出0，20种篡改均被拒绝；导出包1,686个成员、123,207,180字节，
SHA256为`4f0dfa3a33bef63a664cf9d54b48634070252294ee0e6c1519471a5681484372`。
汇总回执见[网络TLS时间门正式回执](network-tls-time-acceptance-2026-12-08.json)，
完整独立结果见[`roundtrip-r5/verification.json`](../target/network-tls-time/roundtrip-r5/verification.json)。

这只验收显式标记为 `fixture_operator_assertion` 的时间用途授权与失效门，不是生产可信授时；
正式清单仍明确 `production_time_source=false`、`certificate_callback=false`、
`authenticated_tls=false`、`https=false`、公网连接0、Windows网络配置变更0。真实证书链
的时间验证、根证书来源、认证TLS握手和HTTPS仍未完成。

## 2026-12-08：P1 freestanding TLS provider（r5有限正式验收通过）

当前开发分支 codex/network-tls-provider，基线为已交付的 b7c2ab0。
本块按完整计划 P1 接入未修改的 Mbed TLS 4.1.2 / TF-PSA-Crypto 1.1.2，
来源、许可证、同步单owner、64槽/128 KiB堆、四次熵调用和deadline边界见
[TLS SDK说明](../src/user_runtime/sdk/tls/README.md)。真实Ring3 probe只运行DRBG、
417字节随机生成/擦除和ClientHello计数回调；没有网络对端、可信墙钟、根证书或成功握手。
这不构成P1出口或HTTPS交付。现有TLS/证书覆盖矩阵的未交付状态保持。

provider装载暴露固定64 KiB trap栈上大型plan/Stack临时副本与journal事务快照的叠加。
修订直接填充调用者Stack、借用LinkPlan/事务快照、将原large页额度校验合入同一构造帧，
并隔离大栈帧调用；原参数、页额度、W^X、I/O预算与装载失败回滚门保留。
独立probe只显式提高父进程I/O burst以覆盖真实ELF字节，不改变原准入机制。
底部4096字节哨兵只证明已执行路径未侵入保留余量，不宣称完整静态栈上界。

冻结前契约：严格freestanding provider构建及静态ELF/来源核对；15项同源宿主C边界及
5项严格编译后指定业务失败的摘门；1375项共享large-exec Rust、4项no_std与格式/Clippy；
approved AVX/SSE各真实同盘冷暖、无grant/未批准源/无RDSEED/部分源各一次，共8次provider启动；
受装载器/journal修改影响的原默认AVX/SSE冷暖及原网络Shell冷暖共6次兼容启动。
所有本块结果须属于同一源码冻结；独立进程重算源码、实际kernel.bin、ELF、boot archive和
完整原场景，并拒绝12项观察篡改；导出包逐成员重导入后再次审计。
旧开发目录不能抵充冻结正式结果，尤其不能把kernel.bin摘要与其ELF摘要混比。

正式入口为 tools/network/tls_provider_acceptance.py --out-dir 后接全新target目录；
独立入口为 tools/network/tls_provider_verify.py --out-dir，并可显式--roundtrip选择新目录。
[正式回执](network-tls-provider-mainline-acceptance-2026-12-08.json)记录r5同源8次provider与
6次兼容启动、1375项共享、4 no_std、15项C和5摘门全部通过；独立进程重核及12种篡改拒绝通过。
导出包1,447成员、105,972,787字节，SHA256为c2720e39f9aec99c458760209e925060bfd5685a3a8b644c414e0baebf84683a，
已逐件导入后再次审计。冻结源码为4655c90fb1c71e2bab29c24b05794d9d8ec6236edbc160461aab900b1c8dc414。
r1因UART观察误判主动停止；r2汇总往返失败；r3为规范Git输入LF前历史通过。
r4在approved-avx暖启动原SDK的/data/scratch写入遭遇ATA超时（status=0xd0、Complete、5秒），
provider未执行。同内核和失败盘副本5次诊断通过，但根因仍未确定，没有改ATA阈值或实现。
r4/stopped.json和recovered-console-failure-r3.json保留真实失败，两个较早检索文件标invalid。
r5补充失败原始输出留存，重新冻结完整矩阵；历史批次不抵充r5。
Git提交、main复验及双远端交付事实另记target/network-tls-provider/delivery-r5.json，
正式回执中的git_delivery仅记录回执创建时点，当前发布事实须读取独立交付回执。
本块不修改Windows网络配置，provider网络传输为none，公网验收连接为0；P1可信时间/根证书和P2 HTTPS继续。

## 2026-12-08：P1 netd 接入现有服务监督（有限正式验收通过）

本块基于 main `7b1a6523b90f416d8005edffd7019a045b7c71a0`，开发分支 `codex/network-netd-supervision`。M1 已结束，继续执行 [完整计划 P1](network-completion-plan.md#p1把-https-所需系统依赖接通)。真实 Ring3 `netd --supervised` 通过原 syscall63 获取服务代际、经原 DHCP SDK 成功验证状态后通知同代就绪；原 Manager 负责依赖、退出收集、停止、20/40/80 tick 退避和三次重启上限。就绪表示授权循环已开始，不代表已 Bound。

独立组合启动 profile `network-netd-supervision` 在完整统一内核/OOM 检查后自动进入 `/bin/init`。可信接线只接受 `/bin/netd`、daemon/notify、固定参数和空环境，并核对实际 PID/TaskKey；只授该实例 DHCP 控制能力。init 持有原 NIC worker 的 IoOwner 预算，不能控制 DHCP；其他服务和污染环境定义均不得获得 grant。退出不 Stop，共享租约在五个真实实例之间保留，最终清退全部资源并经原 reset/drain 回收三页 DMA。它不是默认发行启动形态或长期常驻验收。

集成曾暴露大型启动临时副本超过固定 8 MiB boot 栈，以及为16个进程槽错误预留16份CPU trap栈导致原20 MiB OOM工作集不足。修订将 Runtime/Kernel 直接初始化到最终静态位置，完整初始化后 Release 发布、Guard Acquire 检查；CPU trap 栈按现有两核运行域预留两份，每份仍64 KiB，释放896 KiB静态冗余，并在拓扑与指针运算前拒绝超容量CPU。原16个进程槽、boot栈、20 MiB来宾、506页工作集和OOM判据保留。此改动影响统一内核，必须重跑默认 AVX/SSE 和真实网络 Shell 兼容路径。另补齐 network_runtime no_std 根入口对已合入 diagnostics/service_manager 的注册，不修改这两个模块的策略。

本块正式契约：原生2037项、原17项加5项服务就绪摘门、1368项完整共享Rust测试、三项no_std、严格格式/Clippy；允许AVX/SSE各冷暖、同镜像污染服务定义冷暖、无DHCP授权镜像冷暖，共8次监督启动；原默认AVX/SSE各冷暖及原ip/netcfg/compiler-memory网络Shell冷暖，共6次兼容启动。独立检查需重算源码、实际ELF与boot archive、全部原始日志和完整场景，并拒绝6种有效证据篡改；导出包须逐成员再导入、重新审计。所有层属于同一冻结，失败批次保留且不抵充新批。

实际入口：`python -X utf8 -B -u tools/network/netd_supervision_acceptance.py --out-dir target/network-netd-supervision/formal-r5 --stage full`。独立入口为 `tools/network/netd_supervision_verify.py`，只读验收原件，显式 `--roundtrip` 才写新导出目录。[正式回执](network-netd-supervision-mainline-acceptance-2026-12-08.json)记录同源8次监督/6次回归、独立审计、6项篡改拒绝及1,321成员导出再导入通过。源码冻结SHA256为 `aa20378e3fd2f0df9b4feb4ca1853a93bfa257233ce9f2fbca567e81941fb605`，共1,183项；证据包13,304,535字节，SHA256为 `9f9fdb290806fd65b48f2c84cc9127e9d5800adb599d2cdf6504dd5a1f765f6f`。Git交付事实单独记录于 `target/network-netd-supervision/delivery-r5.json`，以实际提交、main复验及双远端ls-remote为准；正式回执不提前认领推送。Windows网络配置修改与公网验收连接均为0；TLS/HTTPS、可信时间/根证书、租约持久化和真实长期运行继续按计划分别推进。

## 2026-12-08：M1 历史交付核对与主线接续

M1 功能提交为 `5fe0ff407e427e32961f0d0b4ddd1c33a344e0b7`，本轮现场核对的本地、Gitee、GitHub `main` 均为 `c32e1782a3a8dda2227f7c408fc23eba1e47b5f8`，并包含该提交。当前权威记录为 [M1 历史交付核对回执](network-large-exec-m1-delivery-reconciliation-2026-12-08.json)；[核对工具](../tools/network/m1_delivery_reconciliation.py)逐件比对原冻结清单和已提交的 46 件文件，并重新导入原证据 ZIP 的全部成员校验字节数与 SHA-256。41 件 Git blob 与冻结字节完全一致，另 5 件 Markdown 仅有当时 Git CRLF→LF 转换，逐件哈希及转换类型保存在回执。该回执核对历史证据和发布事实，不构成当前主线重新编译或新一轮 Ring3 验收。

原 `target/m1/execution-r15/` 封印保持原字节：`acceptance.json` 是待独立复核的聚合阶段，`verification.json` 是独立冷核阶段，两者按原工具契约保持 `formal_acceptance=false`；随后 `milestone.json` 汇总才写 `formal_acceptance=true`。本轮在切换主线前只读重放原 `verify.results`，重算对象与封存 `verification.json` 完全一致。原 milestone 的 `committed/merged_main/both_remotes_verified=false` 表示生成时尚未发布，不能拿它当当前 Git 状态。

原计划要求精确 47 件、包含 `docs/network-large-exec-m1-mainline-acceptance-2026-12-06.json` 的专用交付事务实际未执行；已发布提交只有 46 件，原路径回执和 execution 的 `delivery.json` 均不存在。当前主线已推进，旧交付器要求 HEAD、main、双远端都等于前置提交的条件已经不成立。本轮不补造该事务、不更改旧封印、不改写历史；以上偏差由新增的历史核对回执明确保留，后续状态以本节和该回执为准。

复验命令：`python -X utf8 -B -u tools/network/m1_delivery_reconciliation.py --verify-receipt`。它读取历史包及 Git blob，重新查询两个远端并要求当前远端 main 与本地 main 一致；允许 main 在原观察点后继续前进，但必须保留原观察点及 M1 祖先关系。证据包和原封印须继续保留，缺失或篡改不能降级为成功。

服务管理提交 `2d79ce9030d4356c3f7b74ea51ecf951030f8ec3` 与系统诊断提交 `722446c656a03df69441521b8e79c41e3b2e28ee` 均已包含于上述主线；集成范围分别见 [服务管理账本](service-manager.md) 和 [系统诊断账本](diagnostics.md)。P1 必须基于这些现有能力继续，不能另造通用监督器，也不能将“netd 尚未接入监督”表述为系统没有服务管理器。当前现场仅列出原项目工作区及 system-lifecycle worktree；没有执行任何旧 worktree 清理。

以上P1接续盘点记录的是M1交付时的状态。之后netd监督和freestanding provider均已有各自正式交付；时间用途门也已通过r4有限正式验收。仍未满足的P1前置包括生产可信时间来源、根证书的可信来源及其更新权限、认证TLS实际验证。`/data` 单文件4 KiB且不可执行，不能作为根证书或大型可执行文件持久化能力的替代证明。

M1仍只证明受限的大型boot ELF快照读取和装载。当前provider只通过DRBG/ClientHello探针，时间门也只使用明确标记的fixture断言；认证TLS、HTTPS、用户指定`www.baidu.com` / `www.youtube.com`的公网HTTPS闭环及完整网络子系统均未完成。上述P1时间门批次使用QEMU `-net none`，公网验收连接和Windows网络配置修改均为0。

<!-- large-exec-M1-revision5-pending-contract -->
## 2026-12-06：ping6 交付与 large-exec M1 冻结前验收契约

ping6 的真实前置提交为 `02e4f8ed36fae2c25926dd76c067bb3f38571a2d`；正式验收、main 合入和 Gitee/GitHub 双远端核对已由该前置交付回执确认。以下旧记录中的 ping6 待验或失败描述属于历史状态，当前交付身份以本节绑定的原始回执及其完整封印为准。

前置交付原件：`target/network-ping6-mainline-2026-12-06-r7/delivery.json`；SHA256 `53b31359b8bf84821bec46704415c5427b60f10607ac0ec64e9c8e65a826f7cd`。

本节保留 large-exec M1 冻结前验收契约及当时的待验边界：runtime canonical18、guest21、双 no_std、六项原业务机制摘除、large/expanded 各 1997 扇区失败位置、六次 20M/smp2 Ring3 和全部原九阶段回归均须在同一新冻结下完成，并经独立冷核及证据导出再导入。原约定的精确 47 件专用交付事务没有执行；当前正式封印、实际 46 件功能提交及后续双远端发布事实，统一见顶部 2026-12-08 历史交付核对节，不再以缺失的原计划回执推断当前 Git 状态。

M1 是原用户装载器的有界前置能力；固定 probe 故意 read(handle0,4096) 失败并 exit1，不证明 TLS/provider/HTTPS 或网络模块全部完成。Windows 网络配置修改数必须为 0。

### revision6：本地测试 allocator 的 TLS 初始化修订

revision5 的默认 native 测试已有 1228 项通过；large 测试程序在执行任何业务测试前，仅运行 --list 即以 3221225725（stack overflow）退出，因而该批 M1 仍未通过正式验收。根因是 Windows GNU 的 COUNTERS 使用堆分配初始化 Rust TLS，而本地全局测试 allocator 在计费时再次访问同一 COUNTERS，形成初始化递归。

revision6 仅对本地测试 allocator 增加原生 TLS bootstrap，区分初始化递归与 TLS 销毁，并在业务计数 closure 执行前释放 bootstrap guard；业务计费、分配失败注入和六项机制摘除门保留。该修改是显式源码覆盖层，随后对 canonical18 重新计算完整 rustfmt 层。旧 revision5 源码、回执和失败记录保留，不能抵充 revision6 验收。revision6 必须在新冻结下重新执行同源的全部本地测试、必要性对照、来宾场景、原九阶段回归及独立复验；当前仍未正式交付。

### revision7：独立 TEST2 集成测试通道观察修订

revision6 的正式 native 在 fd_cli 集成验收以 1 项通过、4 项失败停止，旧失败原件完整保留。原 P 的 fd_cli 与 execution_cli 测试存在 stdout/stderr 观察失配；本修订将两个测试列为独立integration_test_overlay，绑定实际 P 原像、最小修复候选、开发验证和独立审查原件。这两项不能混入未改支持源码，也不增加 runtime canonical18 或 guest21 的数量。TEST2 必须通过同源格式、Clippy 与原集成验收；全部原生、六对照、六来宾、九阶段回归、独立冷核和证据往返仍须在新的 revision7 冻结下完成，失败的 r5/r6 不构成通过证据。

### revision8：Rust 摘门对照的线程编号格式修订

revision7 的 default1228、large1247、expanded1247 以及 fd_cli5、execution_cli26、task_runtime6 正例均通过；首个 no-execute 对照真实退出101并在原断言得到 Err(Permission)，但日志含新版 Rust 的十进制线程编号，旧解析器在 designated-business-panic-location 拒绝，因此 r7 仍失败，原件保留。revision8 仅修正共用 panic 行解析并补齐两种真实格式及错误编号、重复 panic 等拒绝对照；测试身份、源码断言行范围、预期错误、退出101和无超时门保留。runtime18、guest21和TEST2原字节不变。新冻结必须重新完成全部正式验收、独立复验和证据往返，旧 r7 正例不抵充本批通过。

### 2026-12-07 revision9：真实 owner 基线与用户授权计划

revision8 在 leak-owner 摘门实际退出101，原断言为 left2/right1；旧工具把 right 错写成0而拒绝。计数器初值为0，但 probe() 的 std::fs::read 持有1022328字节 Vec，故观察点 owners 为1；prime 仅稳定 managed-parent，缺失路径早返，不遗留 large snapshot。摘掉 mod.rs 中 drop(snapshot)并替为 forget 后多持有一块，故必须严格 left2/right1，错误左右值均拒绝。此处修正观察契约，不改源码断言、计费机制或运行时。r8失败原件保留，新冻结重跑全部正式验收。

用户已授权网络完整收尾计划与根 README 唯一入口一并交付；文档域为DOC4，候选46件，正式回执后精确47件。runtime18、guest21、TEST2原字节；Windows网络配置修改数为0。M1完整交付后先停并读取该计划，再选择后续增量；此处不宣称TLS/HTTPS已完成。

### 2026-12-07 revision10：真实来宾构建与控制器窗口修订

r9正式native全部通过，首个Zig控制器编译因合并-Tscript参数失败，旧原件保留。真实小编译证明必须分离-T与脚本参数；执行和冷核共用固定命令，POSIX路径单独转换不足以修复。原kernel off/on/probe及严格Clippy六命令全过，故不增加LLD线程参数。单次开发VM另暴露历史controller把info0后的256页误认合法；真实P早已保留DSO窗口，0x40720000到stack guard仅219页。显式控制器覆盖保留257页拒绝、新增256及220页拒绝，并精确验证完整219页合法map/unmap；runtime18、TEST2、512/511页授权及六机制门不改。修订后的开发allowed/max来宾已执行两spawn、失败exec与提交exec，三图像及原池/堆回收均通过，仅作开发实证，不抵充新冻结正式验收。候选46、交付47；r10仍须全部正式验收与独立复验。

### 2026-12-07 revision11：Windows长命令原生包装器修订

r10-r2正式native与六次Ring3均通过，原九阶段回归在Linux测试构建时因cmd.exe的8191字符限制停止，依赖smoltcp的rustc参数未完整到达编译器。旧freeze和command44失败原件保留，不能抵充本批通过。本修订将Linux的cc、ar与rustc三条包装命令改为同字节原生PE别名，以OsString逐项传递原始argv；rustc仍调用未修改的原Python业务wrapper，保留elara-os的guest环境改写。编译命令和PE身份进入正式记录，冷核仅消费已记录编译并只读核对源码及三份PE，不运行编译器，不创建目录。真实开发预检已证明旧cmd失败、新PE两种package环境与长argv通过、退出码保持、只读重放及Linux严格Clippy和测试ELF构建通过；实际Linux运行仍须在正式九阶段完成。runtime18、TEST2、根README与用户计划22件原字节不变；DOC4、候选46、交付47。九阶段业务、全部原生和六来宾、独立复验及证据往返须在新的r11冻结完整执行，当前仍未正式交付。

### 2026-12-07 revision12：正式证据目录Windows路径长度修订

r11正式native、六次Ring3和真实Linux398项已通过，原九阶段在completion-negative的原复制逻辑出现WinError206。旧正式freeze、原失败及Linux398 checkpoint保留为历史，不抵充r12通过。本修订将正式证据根缩短至target/m1，新执行为execution-r12，产物仍位于output/artifacts/stage；target/m1只存本次验收证据，唯一构建缓存仍为既有network-guest-build-cache，未新建构建缓存根。regression.py保持r11原字节；原12项completion-negative已在短根开发预检通过，11项Rust摘门和2次硬件VM均实跑。原复制、原内核生成、九阶段、冷核和证据往返判据保持，fresh_output另按20位时间戳及完整支持文件与生成尾路径在冻结前执行UTF16不超过239的早检。runtime18、TEST2、根README与用户计划共22件保护字节不变；DOC4、候选46、交付47。新r12冻结仍须完整正式验收与独立复验，当前没有正式交付回执。

### 2026-12-07 revision13：冻结工具身份与宿主原始输出修订

r12正式native与六次Ring3通过后，独立冷读发现producer按PATHEXT生成大写EXE路径，与freeze真实exe精确字符串不一致；fd_cli和task_runtime的nocapture日志又将test名称与最终ok分行，原严格逐项ok门拒绝。回归已主动停止，原freeze、日志和停止记录保留，r12未正式通过。本修订在冻结时规范真实工具路径并将精确工具表封入完整子环境；所有入口共用冻结身份，原SSH三工具及qemu-img一并冻结，拒绝未知裸命令。三项宿主集成测试改用show-output，保留完整成功日志；原严格逐项ok及零失败零忽略门前移到producer并由reader独立重算，判据不放宽。实际已有打印测试已证明nocapture必要拒绝与show-output通过；完整既有native和guest冷读只作显式开发回放，不抵充r13正式验收。runtime18、TEST2、根README和用户计划22件字节保持；短证据根target/m1和唯一既有D盘缓存保持。新r13冻结须重跑完整正式矩阵、独立复验和证据往返。

## 2026-12-06：ping6 r6 定位跨写调用日志交错，修后待同源重验

r6 首次 allowed-intx-cold 真实启动中，四次 Echo6 请求和回复及四次 DNS
基线均完成，QEMU 退出33；但严格 wire 门 ping6-wire-real-DAD-lifecycle
失败，不能认领正式通过。原始记录保留于
target/network-ping6-mainline-2026-12-06-r6/guest/ping6/。

Preferred 记录存在，却被插入用户错误输出的“ping6: ”与正文之间，失去独立
行首。根因是命令把完整行拆成多次用户写，内核在写调用返回调度前 poll DAD，
不是缺少 DAD、回包失败或 UART 丢字。修订将 ping6 的错误及成功输出逐行
在有界栈缓冲区拼好后提交，每条正常完整 UART 写不再跨多个调用；保留
原短写错误路径，不宣称异常 partial/Again 情况下无条件原子。SDK、内核
DAD 日志、原时序门和 wire 行锚均不放宽。原生断言同时检查每次输出边界，
旧分片实现须在该断言失败，修后实现及原两项业务摘门须分别符合原预期。

r6 的 native 结果即使生成也只属于 r6；修后须新冻结，完整重跑 native、
三十次来宾、聚合和独立复验。本节是失败与待验记录，不是正式回执；
仅 QEMU 私有 fixture，Windows 网络配置未改，公网 IPv6、TLS/HTTPS
和整个网络子系统仍未完成。

## 2026-12-06：ping6 r5 三十次来宾达到预期，汇总失败，修后待完整重验

r5 同源 native 全通过：共享 Rust1228、no_std3、严格 Clippy、格式与 diff、
原 C20组/87项摘门、SDK，以及 ping6 parser46/CLI53和两项摘门。
三十次来宾达到各自预期，其中四次为必要性失败对照，不是三十次业务成功。
原件保留 target/network-ping6-mainline-2026-12-06-r5/；聚合退出1，
未生成正式 acceptance、独立 verification 或交付记录，不能认领正式通过。

具体失败为 echo6-fresh-stage-evidence-closure:ping6-native：
本批原生记录的 baseline.execution_delivery 指向已交付构建配置历史身份，
汇总误把这一引用当作本批新产物。修订仅在 ping6 层先校完整 baseline、
freeze及精确历史引用，再从扫描副本移除这一个字段；原件不变，完整 native
audit及通用新产物闭包门保留。同一历史引用混入 SDK、测试或命令产物仍拒绝，
不白名单历史 target 或缓存目录。修后须重新冻结并完整执行 native、三十次
同源来宾、聚合和独立复验；r5结果不抵充新批次。Windows网络配置未改，
仅QEMU私有fixture，公网IPv6、TLS/HTTPS及整个网络子系统仍未完成。

## 2026-12-06：ping6 r4 来宾业务通过，状态反例定位无效，修后待完整重验

r4 同源 native 全通过并独立读回；首个 allowed INTx cold 来宾退出33，4次
ping6和4次EDNS DNS回归、原内核及raw观察门均通过，fixture无错误。随后
wire.controls因 ping6-wire-effective-control:status 退出1：旧反例假定状态码
紧挨结束标记，未匹配真实UART中的shell>提示符。这不是正式验收通过。
原件保留 target/network-ping6-mainline-2026-12-06-r4/guest/ping6/。

只修状态反例的定位：按唯一命令区间内唯一数字状态行修改，保留提示符及
周围字节；退出状态业务判据不变。模型同时覆盖带提示符和紧凑输出，拒绝
缺失或重复状态及缺失区间。修后须新冻结、完整同源native、30次来宾、聚合
和独立复验，不复用r4测试结果。Windows网络配置未改，公网IPv6及HTTPS未验收。



## 2026-12-06：ping6 r2 首次来宾发现 EDNS 夹具不匹配，修后待重新验收

r2 同源 native 全通过（Rust1228、no_std3、C20/87、parser46/CLI53及两项摘门）。
首个 allowed INTx cold 来宾严格 Clippy 通过，4 次 ping6 均成功且启动退出33；
随后4次原 getent DNS 兼容回归全部超时，夹具报 baseline-exact-A-query。
完整原件保留 target/network-ping6-mainline-2026-12-06-r2/guest/ping6/；
本轮来宾阶段退出1，没有正式回执，不认领通过或交付。

根因为夹具、独立逐帧判据和模型仍写旧31字节普通查询，而已交付 CLI 默认
发送42字节 EDNS 查询（1232、DO=0、ARCOUNT=1、空 OPT）。修订三处只精确
接受实际已交付格式，保持原授权、Runtime、熵ID及无OPT的合法A响应；不关闭
EDNS、不接受普通查询降级。四组DNS完整TX应为396字节，RX仍为416字节。
新增普通查询降级、OPT类型/容量/版本/DO/RDLENGTH的校验和有效拒绝对照。

修后必须重新冻结并完整重跑 native、30次真实来宾、聚合和独立复验；
r2原生结果及4次成功Echo不抵充新批次。Windows网络配置未改，仅QEMU私有
fixture，公网IPv6、TLS/HTTPS及整个网络子系统仍未完成。


## 2026-12-06：ping6 r1 严格 Clippy 失败，r2 修订待完整验收

r1 的同源 native 已通过：共享 Rust 1228、no_std 3、C 正例20组及87项摘门，
新增解析46、CLI 53及两项摘门。来宾入口在首个内核的严格 Clippy 处退出101：
external/mod.rs 的 PolicySet 导入在 network-ping6-probe 下未被直接使用；
尚未启动 QEMU 来宾，r1 不认领集成通过，失败原件保留于
target/network-ping6-mainline-2026-12-06-r1/ 及 network-nic/failures/。

r2 仅将 ping6::initial_policies 的局部结果显式标为 PolicySet，保持原授权、
返回类型和其他 feature 行为，不加 allow、不降低 Clippy 门。
修订后必须重新冻结，并从头执行同源 native、30 次来宾、聚合和独立复验；
不将 r1 native 抵充 r2，不宣称已合入或交付。Windows 网络配置未改，
构建继续复用既有 D 盘缓存根。


## 2026-12-06：有限用户态 ping6 接续，正式验收待执行

本批目标仅为 QEMU 私有静态 IPv6 字面量的 /bin/ping6 -c 1：
固定头、未分片单播、显式 Echo6 授权及真实 DAD、NS/NA；成功、拒权、
仅丢 Echo Reply、合法校验和但错误 payload 均须验收。不支持主机名 ping、
通用多播或公网 IPv6，不扩大已交付 Echo6 的能力边界。

协议前置为已交付 Echo6 r9 提交 E=33f6c780db7e35cb81864600cfe891d3dafa857e；
安装、冻结和执行以已交付 native profile 专项提交
C=45d372c608cc1ab199526581f3df7e4191e846ef 为精确基线。审批与冻结绑定
E 的 sealed 证据及 C 的 execution delivery；只允许唯一父为 E、精确六文件的
cache 后继，不接受任意后代。缓存专项不代替本批协议或来宾验收。

当前尚未完成本批正式 native、30 次来宾、聚合和独立复验，不认领通过或交付。
同一冻结源码须完整执行原 native 门（含 1228 个共享 Rust identities、3 个
no_std、严格 C20/87 及 SDK），新增 ping6 10 次和 retained 20 次来宾全部
重新构建、执行。历史 E 的 20 次启动只作前置，不抵充本批。全部原门通过后，
再逐文件终审、中文单提交、合 main、分别推送并以 git ls-remote 核对双远端。

只复用既有 D 盘 network-guest-build-cache，不新增缓存根或 worktree。
私有 fixture 不代表公网；Windows 网络配置不改。公网 IPv6、TLS/HTTPS、
证书库、DNSSEC、NAT/转发、网桥/VLAN、VPN、多队列/SMP 等仍按覆盖矩阵
保留缺项，整个网络子系统继续 in_progress。

## 2026-12-06：Echo6 r9 已交付，native 构建关闭调试信息

Echo6 r9 已由 `33f6c780db7e35cb81864600cfe891d3dafa857e` 单提交合入 main，
Gitee、GitHub 分别推送并经两轮 `git ls-remote` 核对一致。正式原件为
[Echo6 回执](network-echo6-rx-mainline-acceptance-2026-12-05.json)，独立复验位于
`target/network-echo6-rx-mainline-2026-12-05-r9/verification.json`，状态
`independent_replay_passed`，十项指定回执篡改均被原门拒绝。共享 Rust 实跑
1228 项、3 个 no_std、严格 Clippy、格式及原业务门通过；20 次来宾包括
16 次成功和 4 次指定失败。仅 QEMU 私有 fixture，Windows 网络配置修改和
新增公网验收连接均为 0，不证明公网 IPv6、交互 ping6 或整个网络完成。
下方 r7/r8 失败记录保留原判，不能与 r9 拼接为一次验收。

为限制后续 native 构建体积，`build_cache.native_environment()` 统一设置
`CARGO_PROFILE_DEV_DEBUG=0`、`CARGO_PROFILE_TEST_DEBUG=0`，DNS/NSS/EDNS 入口
经该 helper 构造环境。原唯一 D 盘缓存根、incremental=0、TEMP/TMP/TMPDIR、
Zig 字段与目录边界保持。专项[验收器](../tools/network/build_cache_profile_acceptance.py)
真实离线构建无依赖小程序的 dev/test 两种 profile，原始 Cargo JSON 均确认
debuginfo=0，测试程序 1/0；3 项摘门和 3 个根外路径拒绝成立，固定根 rlib
前后字节不变。[专项回执](network-native-cache-profile-acceptance-2026-12-06.json)
与独立复验通过。原件位于 `target/network-native-cache-profile-2026-12-06-r1/run-r3/`。
复核命令：`python -X utf8 -B -u tools/network/build_cache_profile_acceptance.py --stage verify --output target/network-native-cache-profile-2026-12-06-r1/run-r3`。

开发修订：首次工具启动把 Cargo 链接解析为 rustup，现保留 Cargo 启动名并
继续核对实际文件字节；r2 独立复验错误要求跨进程的整个父环境哈希相同，
现每次调用各自证明父环境不变，并跨进程比较全部九个实际构建字段、摘门
与拒绝根。失败原件保留 run/、run-r2/，r2 对外回执原字节移存于其
`receipt-before-verify-failure.json`。未修改 Windows 网络配置，未启动来宾；
本专项不清理旧产物，不承诺已释放 GiB，也不认领新的网络协议能力。

## 2026-12-06：Echo6 r8 来宾全通过，汇总环境键误判修复后重新冻结

r8 的共享 Rust 1228/0、3 个 no_std、严格 Clippy、格式及 216 条 C 编译/执行
均符合预期；20 次来宾全部执行，16 次成功与 4 次指定失败均经原门接受。
最终 aggregate exit1，失败门为 echo6-fresh-stage-evidence-closure:native；
没有正式回执、独立复验或交付，r8 原件不改判成功。

首个误判位于 native/dependency-build-request.json 的 behavior_environment
字典键 TARGET，其值为 null。Windows 上该名称被路径解析为项目 target 目录，
原闭包遍历因此把环境元数据键误作阶段外文件引用。修复只区分明确的环境
标识映射与文件路径映射；真实证据路径、传递引用、重解析点和原环境身份
核对保持严格，不将共享缓存加入证据白名单，不修改网络生产语义。

候选及 107 项正反对照见接续根 stage-env-key-repair-r15/；早期角色过宽及弱身份
候选均已撤销，不作为安装或验收依据。安装前使用 r8 全部
原始证据完成内存候选聚合预检及十项回执篡改对照，仅为开发诊断，未写正式
回执。原 r8 frozen、源码 ZIP、native/guest/aggregate 日志保持原字节。
修后 r9 必须重新冻结并完整执行 native、20 次来宾、聚合、独立复验和终审，
再中文单提交、合 main、分别推送并核对两远端。59 候选/60 交付、Shell11、
既有 D 盘缓存根和资源规格保持；Windows 网络配置修改 0，公网新增连接 0。
整个网络子系统仍 in_progress，不将有限 Echo6 外推为公网 IPv6 或完整网络。

## 2026-12-06：Echo6 r7 停在旧 TCP6 FIN 判据，当前语义修复待验收

r7 的完整 native 已通过：共享 Rust 1228/0、3 个 no_std、严格 Clippy、格式及
216 条 C 编译/执行。前 18 次来宾符合预期（14 次成功、4 次指定失败）；第 19 次
TCP6 冷启动收到合法空 FIN+ACK 后在 TCP6_RX_ESTABLISHED_RAW_STAGE 失败，
暖启动、聚合、独立复验和交付均未执行，不能认领本批正式通过或合入。

失败原件保留 target/network-echo6-rx-mainline-2026-12-05-r7/ 及接续根的
formal-execution-r7/guest-result.json。独立解码确认 74 字节完整校验和有效、
flags=0x011、无 payload，实际 Established reader 已正确承担整帧费用。旧
观察器只识别 data/ACK，FIN 被当成范围外；旧 wire 同时仍要求 FIN 走 worker。
这不支持回退已交付引擎行为或延长 barrier。修前 7 源和失败状态保存在接续根
retained-tcp6-repair-r13/。

修复候选分开报文统计容量和必需 Wait 集合；原 256/15 字节、32 轮同步、
data/ACK 各一次 Wait、冷暖启动和完整原始报文保持。新执行明确记录
phase_exact_v2，逐帧核实际 Pool 状态、原始 FIFO 和完整实际 IoOwner；历史
无版本回执仍按原 v1 审计，v2 不允许降级。须先真实 TCP6 开发冷暖复验，再
重新冻结运行完整 native、20 次来宾、独立复验和交付，不拼接 r7 为正式成功。
Windows 网络配置修改 0，构建仍用原 D 盘缓存；Shell11 原字节保持。


## 2026-12-06：Echo6 r6 主动停止于重复源码扫描，审核去重后完整重跑 r7

r6 已实跑共享 Rust 1228/0、3 个 no_std、严格 Clippy、格式和差异门；216 条 C
编译/执行均符合各自预期。native 总回执尚未生成，正式来宾 0 次。本批为主动
停止的性能修复前批，不改判成功，不用于认领正式验收或交付。原件及真实非零
退出记录保留于 target/network-echo6-rx-mainline-2026-12-05-r6/ 和接续阶段日志。

根因是只读 C 回执审核对同一冻结源码重复执行 432 次全树快照；修复仅将单次
审核内重复扫描改为入口快照与 finally 出口逐字节一致门。216 条记录仍逐条核对
完整 source map、raw 字典、命令、stdin、环境、引用、退出及超时。Rust 审核和
所有命令执行前的 fresh 快照不减；不跨审核复用旧快照。前提为审核期间源码
稳定，不宣称可发现两次边界读取之间改写后又原样恢复的外部修改。

独立 Python 诊断使用真实 216 条原件：原 15 项比较反例、逐条 source 篡改、
入口/出口漂移及摘门对照均须通过；这些不代替新批正式执行。修复源码、证明及
三源原件见 target/next-echo6-c-audit-snapshot-r1/ 和接续根的 c-audit-repair-r12/。
r7 须完整 native、20 次真实来宾、聚合及独立复验，再逐文件终审、中文单提交、
合 main、分别推送和 git ls-remote 双远端核对。Shell11 原字节、Windows 网络
配置和原 D 盘缓存根保持不变；整个网络子系统仍 in_progress。


## 2026-12-06：Echo6 r5 在 C 编译输入归属回执门失败，须重跑 r6

r5 自 2026-12-05 启动，正式 native 最终 exit1，失败门为
echo6-C-environment-receipts-bind-exact-aggregate-commands-and-stdin-source。
共享 Rust 1228/0、3 个 no_std、严格 Clippy、格式和差异门已实跑；
216 条 C 记录为 108 次编译、108 次执行，129 条预期 0、87 条预期 1 均符合。
native 总回执未生成，正式来宾 0 次；本轮不能认领验收、合入或双远端交付。

按原 CLI 编译门及实际原件逐条复核，216 份 raw 字典完全一致，唯一差异为
entropy-sdk 的编译输入：原命令直接编译具名 entropy-sdk-input/entropy/tests.c，
没有 stdin，执行请求正确记录 None；本轮汇总适配器却无条件期待生成源的 stdin
SHA256。修复边界仅为原 cli_suites/entropy-sdk 路由保留 None，其余 stdin
编译、所有 raw 字段及原具名文件的内容和命令核对均保持严格；须先做旧错新对
及 stdin/字典篡改反例，再新冻结完整重跑，不借 r5 单项结果冒充 r6 正式通过。

r5 原件保留于 ../target/network-echo6-rx-mainline-2026-12-05-r5/，修前三源
备份位于 next-echo6-plan/integration-root-r1/stdin-route-repair-r11/；
接续根仍为 ../target/network-nss-edns-integration-r1/next-cli-edns/。
下一正式批 r6 仍须完整 native、20 次真实来宾、聚合、独立复验、逐文件终审、
中文单提交、合 main、分别推送和 git ls-remote 双远端核对。Shell11 原字节、
Windows 网络配置及原 D 盘缓存根保持不变；整个网络子系统仍 in_progress。

## 2026-12-05：Echo6 r4 主动停止于已复现的自回执源码闭包缺陷

r4 已实跑共享 Rust 1228/0、3 个 no_std、严格 Clippy、格式和差异门；
Echo6 SDK 与原 C20/87 共 216 条编译/执行记录均符合指定退出值。native 总回执
尚未生成，未启动正式来宾，不能将这些单项结果认领为本批正式通过。

独立诊断复用真实 shared-build 和 C 环境记录：原审计先通过，仅虚拟枚举未来
自身权威回执后，内部 nss.snapshot 多出该 JSON，触发原源码身份门，而外层
Echo6 冻结闭包保持不变。根因是本轮 adapter 的请求、通用审计及 C 环境审计
三处直接使用含自身输出的上游扫描；不是网络业务失败或 Windows 网络配置问题。

本次仅在 Echo6 native adapter 集中排除精确自身回执路径并重算闭包，三处调用
共同使用该入口；保留上游原覆盖范围内其余源码和历史 JSON 的逐字节身份门。自身回执存在与否的
正例、无关 JSON/历史内容变化反例和漏修第三处的指定反例均须独立验证。
保留 r4 全部原件及 source-closure-receipt-r10/stop.json，不改判为成功。

接续根为 target/network-nss-edns-integration-r1/next-cli-edns/next-echo6-plan/。
修复后以新 r5 冻结重跑完整 native、20 次真实来宾、聚合及独立复验，再逐文件
终审、中文单提交、合 main 和双远端核对。Shell11 原字节不变，不修改 Windows
网络配置，不增加公网验收连接；整个网络子系统仍 in_progress。

## 2026-12-05：Echo6 r3 在 SDK 断言构建处停止，修复后重跑 r4

r3 已实跑共享 Rust 1228/0、3 个 no_std、严格 Clippy、完整 rustfmt 和差异门；
独立 src/lib 仅执行测试身份列表，不算全库运行。随后 Echo6 SDK 的 Zig -O1
严格编译因 assert 内变量未使用 exit1，尚未执行 C20/87 或正式 20 次来宾。
原件保留 target/network-echo6-rx-mainline-2026-12-05-r3/native/ 及对应阶段日志。

真实预处理证明该命令定义 NDEBUG，导致标准 assert 连同其中 SDK 调用消失。
仅在新增 Echo6 native_tests.c 的 assert.h 之前沿用原 entropy-sdk 的 undef
NDEBUG 保护，不改 SDK 实现、优化参数、严格告警或业务预期。修复后的实际源
已严格编译并执行成功；真实协议号 10→9 摘门也先编译成功，再命中指定断言。
原 C20/87 的 107 份生成源已另做同根审查，结果由独立审查原件记录。

修复及三源原字节 ZIP 位于 next-echo6-plan/integration-root-r1/sdk-assert-repair-r9/；
完整前缀为 target/network-nss-edns-integration-r1/next-cli-edns/。须用新 r4 冻结
重跑完整 native、20 次来宾及独立复验，再终审、单提交、合 main 和双远端核对。
r1/r2/r3 均保留各自失败，不认领正式通过。Shell11 和 Windows 网络配置不变。

## 2026-12-05：Echo6 r2 正式 native 在格式门停止，修复后重跑 r3

r2 的 1181 文件源码冻结、共享 Rust 1228/0、3 个 no_std 和严格 Clippy 均实跑
通过；随后 rustfmt --check 在 5 份 Rust 文件的排版或 use 次序处 exit1。
未执行后续 C20/87/SDK，也未进入正式 20 次来宾，不能认领本批正式通过。
原始失败位于 target/network-echo6-rx-mainline-2026-12-05-r2/native/failures/，
阶段结果位于 next-echo6-plan/integration-root-r1/formal-execution-r2/。

仅对报错的 5 文件运行同参数 rustfmt，保留旧 7 源字节 ZIP（含两账本）；
完整候选 Rust 文件列表的原 rustfmt --check 已重新实跑 exit0。正式验收仍须在
新的 r3 输出完整重跑 native 和 20 次来宾并独立复验；先前 r1/r2 均保留为失败
历史，不重写成成功。修复记录位于该 integration-root-r1/formatting-repair-r8/；
完整前缀为 target/network-nss-edns-integration-r1/next-cli-edns/。
保护其他会话 11 份 Shell 原字节，Windows 网络配置修改 0，公网验收连接 0。

## 2026-12-05：Echo6 首次正式冻结失败及索引比较修复

正式输出 target/network-echo6-rx-mainline-2026-12-05-r1 在 freeze 阶段 exit1，
失败门为 echo6-current-candidate-exact-index-blob:src/network/egress/mod.rs。
该源码保留 94 个 CRLF；独立 hash-object --path 的规范化结果与 Git add 实际
保留的历史 CRLF blob 不同，不能据此判业务源码漂移。本次未进入正式 native，
也未启动正式 VM；此前 1228 项和四启动仍仅为开发证据。

诊断过程中，Git diff 在原 r1 index 刷新 stat，即使 GIT_OPTIONAL_LOCKS=0
仍改变其字节 SHA；path/mode/blob 未变，但原封存字节完整性已不成立。r1 的
frozen.json、源码 ZIP、失败日志及 index 现状继续保留，不修补旧回执冒充通过。
索引原始预期和诊断记录见 next-echo6-plan/candidate-index-native-diff-independent-r1/
proof.json；入口位于 target/network-nss-edns-integration-r1/next-cli-edns/。

当前工具改为只向 target 内独占临时 index 副本运行 Git 原生内容比较，保留
完整 tree/path/mode/blob、当前源码原字节与 ZIP 往返、封存 index 前后 SHA 门；
失败时 finally 亦核原封存 index。副本允许 Git 更新 stat，不允许 stage 条目改变。
修复须通过真实内容篡改反例和独立复验，再以新的 r2 输出重冻结、执行完整 native
和 20 次来宾验收；此记录不认领正式通过、提交或交付。Windows 网络配置修改 0。

## Echo6 本批状态判定与冻结记录（2026-12-05）

本批唯一正式回执名为 network-echo6-rx-mainline-acceptance-2026-12-05.json。
仅当其实际存在、status=milestone_passed，且对应输出根独立 verification.json
为 independent_replay_passed 时，才认领有限 Echo6、1228 项共享测试及 20 次
真实来宾的完整同源验收。回执生成前，下面四启动与共享测试只算开发证据。
验收完成也不等于交付：还须逐文件终审、中文单提交、快进 main、分别推送两远端
并用 git ls-remote 核对；对应 delivery.json 只有全部成功才记录
merged_main_both_remotes_verified。开发期间不预填提交号或宣称这些步骤完成。

本节及下方带日期的开发失败、成功、未提交措辞均为本批源码冻结前历史快照；
本批最终验收和交付状态按上述真实回执与交付记录判定，历史原件不反填。
整个网络子系统仍 in_progress，覆盖矩阵中的其余缺项继续推进；有限 Echo6 不证明
ping6、公网 IPv6、完整 ICMPv6/PMTU、TLS/HTTPS、多队列或 SMP 网络分工。

## 2026-12-05：Echo6 开发四启动与 1228 项共享测试通过，正式验收尚未完成

本条更新下方失败恢复记录的当前结论，原失败原件和历史措辞保留。仅新 Echo6
验收使用 21MiB、两个 10752KiB NUMA 节点，真实开发 INTx/max 与块设备 MSI-X/
core2duo,+rdseed 各 cold/warm 四次均 exit33。每次低优先级可用页 1275、高优先级
260，victim=1、retry=1；原工作集、OOM、stop/off-CPU、ELF、Shell、磁盘冷暖与
DMA 清退门未放宽。每次 6 请求、18 回复、1700 字节实际收费，creator3、继承
reader2、worker13，Wait/retry1。来宾原件为
../target/network-echo6-rx-dev-four-r4/guest.json，状态 development_guest_passed。

另进程完整重放四份真实原件，以及注入封版 wire 后重放均通过，证据在接续根
resource-contract-independent-r1/guest-dev4-review.json 与
resource-contract-independent-r1/guest-dev4-sealed-wire-review.json。此处仅重放，
没有新增 VM，不能当作再次四启动或正式二十启动。

仅修正新增 Ethernet 反例的分层预期后，真实共享 Rust 1228 passed / 0 failed，
身份为保留 1169 加新增 59；子进程栈限定 4MiB，父环境不改。证据为接续根
native-candidate-r3/repaired-shared-stack4m-r1/shared-development.json，
状态 repaired_exact_and_shared_development_passed_not_formal。根库 2150 仅作
listing 与身份映射，不冒充全部执行。

完整 native 接续曾被跨进程完整环境 hash 门拒绝，尚未进入后续 no_std/Clippy/C
矩阵。原件 ../target/echo6-native-dev-r3/attempt-failure.json 保留。两个新独立
进程逐 key 哈希实测，仅 CODEX_TOOL_CALL_ID 变化，其余 103 key 相同；旧 request
未保存逐 key map，无法反推历史具体变化。修复要求执行时 request/result 全环境
证据自洽、同次父环境前后不变，跨进程复验明确比较编译/缓存/栈行为环境并保存
所有元数据留痕；必须通过独立进程正反例后才能正式封版，不删除原环境门证据。

接续根为 ../target/network-nss-edns-integration-r1/next-cli-edns/next-echo6-plan/。
正式 54 源码冻结、完整 native、20 次真实来宾、聚合及独立复验仍待完成；本批尚未
提交、合 main 或推送。Windows 网络配置/宿主代理修改 0、公网验收连接 0；仅用
既有 D 盘构建缓存，11 份其他会话 Shell 原字节保持，整个网络目标仍未完成。

## 2026-12-05：Echo6 堆预算修复与开发验收失败恢复（尚未交付）

真实开发来宾r2在Echo6执行前因单笔Service分配271424B超过原262144B堆退出35。
生产main.rs现按实际Service、TCP池metadata/对齐及16KiB工作余量计算统一网络堆，
为75页/307200B；无network-socket-probe的配置仍64页。未缩减网络队列；原
PhysicalMemory、OOM/stop/off-CPU/retry及DMA回收门保持。真实类型与原Heap独立
证明四次严格编译及四次执行通过、12种布局分配/释放通过，最坏305280B；旧64页
对实际Service精确Exhausted且统计不变。开发入口下strict-heap-repair-r3/repair.json
及../heap-resource-independent-r1/proof.json保留修复和证明，均不是来宾正式验收。

r3实际内核构建和严格Clippy通过，INTx cold越过原堆失败，但在原压力场景第三任务
装载时以Copy(Evict)退出35，仍未进入Echo6业务，不能算四启动通过。固定镜像增加
17页、堆增加11页；原lows1047变1019，而两个506页工作集、8页reserve及第三任务
3页装载至少需要1023页。20MiB失败原件在../target/network-echo6-rx-dev-four-r2/及
../target/network-echo6-rx-dev-four-r3/。仅新Echo6验收拟采用21MiB、两个10752KiB
NUMA节点；仍待实测，不改变原压力工作集和断言。兼容场景须明确实际profile，严格
核三个RAM字段后复用原完整命令及业务门；不改旧共享driver、不混用20MiB原件。

共享Rust实际listing为1169保留+59新增=1228。默认宿主测试线程栈在原DHCP测试溢出；
独立同binary实测2MiB失败、2162688B成功。后续仅对子进程限定4MiB并逐命令复验环境，
不改全局环境或来宾栈。4MiB实跑1227通过/1失败：新增源MAC反例被原Ethernet parser
更早以Packet(Ethernet)拒绝，却期待后层Worker(InvalidSource)。修复只强化真实分层
测试判据，不绕过/放宽原协议门。过期全根库开发任务实读存活后已明确取消，保留579项
通过、完整输出及取消记录；异常退出不是业务反例或正式通过，2150根库listing不混作1228。

正式同源native、20次来宾、聚合及独立复验仍未完成，本批未提交、未合main、未推送。
Windows网络配置及宿主代理修改0、公网验收连接0；复用既有D盘network-guest-build-cache，
11份其他会话Shell原字节受保护。旧目录策略拒绝仍保持，不换工具删除。

## 2026-12-05：CLI seeded EDNS 已交付；有限 Echo6 端到端增量开发中

公共 fixed CLI 的 seeded EDNS 已由单提交 99c75d89435c6c3543d6500781948d1c68be127f
合入 main，分别推送 Gitee/GitHub，并实际以 git ls-remote 核对两端 main 一致。
正式回执 network-cli-edns-mainline-acceptance-2026-12-05.json 为 milestone_passed；
独立进程复验通过20项指定回执篡改控制，16文件终审通过。实际同源 Rust1169、
3 no_std、原NSS/CLI共20套件及87指定控制、6次完整来宾均通过。交付终态见
../target/network-nss-edns-integration-r1/next-cli-edns/delivery.json。此条改判下方
旧CLI待验收措辞，保留原冻结契约和三轮失败原件；不认领DHCP自动NSS/EDNS。

下一批以该已交付提交为基线，补有限静态/loopback本地单播IPv6 Echo能力及RX reader
实际全帧计费。独立Echo6授权槽与syscall49/op0的protocol10复用原NetworkEcho对象
和原Runtime/IoShaper/usercopy/owned handle/dup/fork/exit链，原协议编号不变。
MTU1500下payload1452、4字节LE元数据；identifier不回绕复用、sequence严格递增，
短缓冲不消费，last-close/exit清退。完整接口身份与独立epoch保护link-down永久退休，
耗尽失败关闭；wire本身不含epoch，不把tuple匹配当作对端认证。

preview只读，逐项核固定IPv6头、local/filter、type129/code0、完整长度及伪首部
checksum；合法唯一Waiting可读description再选真实creator或inherited reader。
不匹配或不支持路径保留typed worker原因，extension case17沿原generic Control。
实际admission callback必须证明完整IoOwner及94/102字节全帧收费；真实Wait保持
同一帧/hash、协议状态、Budget/totals和callback/consume不变，恢复后各发生一次。
ND/RA/DAD控制路径保留，真实静态DAD等待和NS/NA为前置；filter仅屏蔽::4，
错peer ::3仍须穿过filter后由tuple门拒绝。不会自动响应收到的Echo Request。

正式计划20次完整启动：新Echo6四正例、两项真实源码摘门；原Echo4完整十启动；
原UDP6与TCP6 Established各同盘cold/warm两次。两项摘门必须严格构建/Clippy通过
后撞原callback指定业务断言，不能用编译失败或超时替代。全部保留原Shell、pipeline、
IRQ/内存/ELF/磁盘冷暖链/归档容量/DMA清退门。native保留原1169项Rust身份，
新增身份单列核对，另跑原3 no_std、strict Clippy/format及受影响C与机制反例。
独立wire分别比较UART及backend内部因果，不把两种观察混成一个时间序。

当前仅开发和验收契约，尚无本批正式回执、合入或推送。开发入口见
../target/network-nss-edns-integration-r1/next-cli-edns/next-echo6-plan/integration-root-r1/。
必须完成真实适用验收及独立复验、逐文件终审后，才单提交、合main、双推并核对。
仅127.0.0.1 QEMU私有Ethernet fixture；Windows网络配置/宿主代理修改0。
不认领ping6、公网IPv6、自动地址用户ABI、完整ICMPv6/PMTU、extension/fragment、
多播、多队列/SMP、TLS/HTTPS或整个网络完成。保护其他会话11份Shell，复用既有D盘缓存。


## 2026-12-05：fixed CLI EDNS r3 方向映射失败；r4 完整同源重跑

r3 native 已实际通过 Rust1169、3 no_std、严格Clippy/格式/diff及20套件/87指定控制。
首个EDNS大回复cold来宾完整kernel33，getent/curl/TC及资源清退正确，但独立wire门失败，
因此不作正式通过。原件见 ../target/network-cli-edns-mainline-2026-12-05-r3/failure.json。
根因为生成器晚绑定方向变量，TX/RX均误取RX序号；实际DNS种子/请求/回复UART偏移为
3705<4207<4396，backend为2<3，错误派生却为3=3。修复仅用立即求值列表固化方向，
原种子先于请求、请求先于回复的严格不等式及所有协议/权限/关闭/deadline门不变。
原48帧/3DNS回放、原6项及新增5项指定篡改拒绝已通过，仅属历史原件修复证明。

r4使用全新输出根 ../target/network-cli-edns-mainline-2026-12-05-r4，必须重新freeze、
完整native、6次真实来宾、aggregate、独立verify及16文件终审；不得搬用r3通过数。
五份C/头及容量修复不变，保留fixed16256B/DHCP16320B与原16384B门、17条编译命令
和逐装载字节metadata比较的精确预检原件，并在新freeze重新核验其源SHA与ELF。
仍为15候选加唯一正式回执共16交付文件，正式回执及交付终态存在前不得声称完成。
仅QEMU私有fixture，Windows网络配置/宿主代理修改0、公网验收连接0；11份Shell原字节保持。

## 2026-12-05：fixed CLI EDNS r2 容量失败；r3 双镜像预检后重新验收

r2 native 已通过 Rust1169、3 no_std、严格Clippy/格式/diff及20套件/87指定控制，
但正式guest在首次构建、尚未启动VM时失败：net_cli_dhcp去除非装载注释后16400B，
超原16384B装载上限16B；fixed为16304B。失败原件保留于
../target/network-cli-edns-mainline-2026-12-05-r2/failure.json，不作正式通过。
独立逐对象/ELF比较将增长锁定为共享DNS answer_max拆出select_answer后.text增105B。
修复仅把select_answer的noinline属性改为always_inline inline，保留全部代码语句、
解析/权限/关闭/deadline门与原编译参数、装载上限；完整14对象重编后fixed16256B、
DHCP原注释版16600B/精简版16320B，原逐装载字节metadata比较门实际通过。

r3在freeze前须同时重放fixed/DHCP容量、17条精确编译命令与完整源SHA；
仅fixed容量证明不再足够。新输出根../target/network-cli-edns-mainline-2026-12-05-r3，
必须重新冻结、重跑完整native、6次真实来宾、聚合、独立复验、逐文件审查；
不得搬用r1/r2通过数作为r3验收。仍15候选/16交付文件，当前尚未正式交付；
完成状态以唯一network-cli-edns-mainline-acceptance-2026-12-05.json及实际交付终态为准。
容量试验最初误用既存platform-tools Zig缓存，已如实保留记录；获选full证明及后续
构建仅使用既有D盘network-guest-build-cache，未改Windows网络配置/宿主代理。

## 2026-12-05：fixed CLI EDNS r1 原控制锚点失败；r2 重新冻结契约

r1 正式 native 在生成原 NSS 的 resolver-edns-udp-parser 摘门反例时 exit1，
未进入来宾阶段，也没有 native/正式成功回执，不作验收通过。失败原件保留在
../target/network-cli-edns-mainline-2026-12-05-r1/failure.json。原裸解析调用在通用
三元分支与新 UDP-only worker 各一处，旧 unique-real-mechanism 守卫正确拒绝两处匹配。
修复只给原反例 before/after 增加通用三元分支上下文，保留原业务断言和严格编译/失败门；
不修改本批 C 生产字节、UDP-only 授权、16KiB 容量或错误语义。check/freeze 须先完整
生成原 NSS 4 套件/45 控制与 CLI 16 套件/42 控制，在执行前拦截所有锚点漂移。

r2 必须使用新输出根 ../target/network-cli-edns-mainline-2026-12-05-r2，重新冻结
并从头运行全部 native、6 次真实来宾、聚合和独立进程复验，不搬用 r1 测试产物。
候选含新增纳管的历史 resolver 控制脚本，共 15 文件；正式回执加入后为 16 文件。
r1 冻结 ZIP、原始失败与此前安装审记录全部保留；当前仍未获得本批正式交付。

## 2026-12-05：seeded NSS/EDNS 已交付；fixed CLI EDNS 正式验收契约

seeded NSS/EDNS 已由单提交 c6e775924b6bb912f1abc6d9881a02d606dd7797 合入 main，
分别推送 Gitee/GitHub，并实际用 git ls-remote 核对两端 main。交付终态见
../target/network-nss-edns-integration-r1/delivery.json；唯一正式回执为
network-nss-edns-seeded-mainline-acceptance-2026-12-05.json，状态 milestone_passed。
本条以真实交付结果改判下方 seeded NSS/EDNS 待验收措辞，保留旧冻结契约和失败原件。
实际同源 Rust1169、3 no_std、strict Clippy、199 distinct C、45项编译成功后指定失败控制，
INTx/块设备MSI-X各同盘冷暖共4次完整来宾通过；NIC仍INTx。独立复验为另一进程重放，
fresh boots/native commands均0，不冒充再次启动；Windows网络配置修改0、公网验收连接0。

下一批以该提交为基线，仅将 fixed-selector 的公共 CLI DNS 接上 seeded EDNS UDP1232/DO0。
新 UDP-only 入口拒绝其他 fallback 策略，沿原 NSS source/seed/重试/关闭/绝对deadline路径，
保留原 UDP-only/TCP80 权限及16KiB ELF上限，不扩充到TCP53，不修改DHCP普通DNS分支。
DNS CNAME/A选择尾段由legacy与EDNS共用，各自完整结构校验必须先通过；原套件保护旧语义。

正式矩阵为6次真实完整内核启动：EDNS大回复、合法无OPT回复各同盘cold/warm，
VFS mode0000拒权、真实seed capability拒权各cold一次。批准组literal/local/DNS/HTTP/TC，
精确状态0/0/0/0/1、实际3次seed；TC唯一dns error=9、无伪造地址、全boot零TCP53且无普通DNS降级。
拒权组沿原四子进程，VFS状态1/1/1/1且零seed，seed拒权状态0/0/1/1且零provider读取；
均须全boot零DNS/HTTP。保留两轮P160 echo、原完整Shell/pipeline/kernel/权限/DMA清退门，
批准组同盘warm链、完整磁盘压缩再导入及ELF容量门。私有fixture只绑定127.0.0.1。

正式native必须同源新跑已提交1169项Rust身份、3 no_std、严格Clippy/格式/diff、
原NSS199 distinct C/45项指定业务失败、原CLI14套件/34控制和新增EDNS真实C控制。
原ERS1取种、LE16、lazy-seed、AGAIN/sleep、partial和8000-tick绝对deadline门保留；
父协调器21000-tick窗口不能冒充子进程内部8000-tick证明，后者须真实C断言及必要性对照。

正式入口 tools/network/cli_edns_formal_candidate.py，顺序check/freeze/native/guest/aggregate/verify；
唯一新回执目标 network-cli-edns-mainline-acceptance-2026-12-05.json。当前仅验收契约，
全量正式验收、独立进程复验及逐文件审查通过后，才单提交、合main、双推送并ls-remote核对。
只用既有D盘network-guest-build-cache，保护其他会话11份Shell，Windows网络配置修改始终0。
不认领DHCP EDNS/NSS自动发布、DNSSEC、TLS/HTTPS、物理熵质量、多队列/SMP、公网或整个网络完成。


## 2026-12-05：seeded NSS/EDNS r3 尾流判据失败与 r4 同源重跑

r3 native 已实际通过 Rust1169、3 no_std、distinct C199 和45项指定业务控制；
首个 INTx cold 来宾 kernel33、两次 RESULT0、各677B DNS回复，但后验全帧窗口门失败。
根因是把异步 TCP 生命周期强塞同步业务窗，并把 UART 与 socket 两方向观察当成共同全序。
既有 close 为 AbortUnconfirmed；本批只认领完整 DNS 结果和本地关闭，不认领 FIN 确认或 quiescence，
原 close 失败的 EL_NET_IO/-16 语义保持。r2/r3 失败原件与本次审查全部保留。

修复按 TX/RX 各自完整字节序列建立一一映射，业务使用 BEGIN 到 RESULT 内的精确 ordinal 集合；
其余帧只能是第二次 RESULT 后同 TCP53 流的原字节重传、精确空 FIN/ACK 及有先前 RX 原因的 RST。
沿原 fixture 初发1加重试12，primary/tail 合计计数；ACK 消费已确认原因，不能据旧原因再发 RST。
确认 FIN 的 ACK 必须在 backend 与 UART 两侧均晚于真实同流 FIN，包含 FIN/ACK 在业务窗内的情形。
独立挑战发现的旧候选反因果漏洞已单列保存；新候选另经独立审查，未改 SDK、fixture 或协议行为。

r4 将全新冻结并重跑全部 native、INTx/MSI-X 各同盘 cold/warm 四次完整内核启动，
输出 ../target/network-nss-edns-seeded-mainline-2026-12-05-r4/；不搬用 r2/r3 测试作为同源结果。
正式入口 tools/network/nss_edns_mainline.py；唯一正式回执目标仍为
network-nss-edns-seeded-mainline-acceptance-2026-12-05.json。正式验收、独立 verify、逐文件审查、
单提交、合 main 及双远端核对齐备才算本批交付。仅 QEMU 私有 fixture，Windows 网络配置修改0。

## 2026-12-05：seeded NSS/EDNS r2 判据失败与 r3 完整重跑

r2 原生已实际通过 Rust1169、3 no_std、C199 与45项指定业务控制，但首个 INTx cold
来宾后的 helper_records 将合法 NSS_EDNS_CLIENT_BEGIN/END Shell 控制行误判为业务记录。
来宾真实 kernel33、两种查询 RESULT0、各677B DNS回复，仍因 audit 失败而不计正式通过。
最小修复只精确跳过这两条完整控制行；未知前缀、带额外字符的标记及原业务/wire/deadline
门保持。真实观察重放、摘掉修复及四项业务/非法标记拒绝已单列保存，不冒称新启动。
r2 全部原件保留于 ../target/network-nss-edns-seeded-mainline-2026-12-05-r2/。

r3 将在修后同源冻结后重新运行全部 native 与 INTx/MSI-X 各冷暖四次完整启动，
输出根 ../target/network-nss-edns-seeded-mainline-2026-12-05-r3/；不搬用 r2 结果计正式通过。
唯一正式回执仍为 network-nss-edns-seeded-mainline-acceptance-2026-12-05.json，必须连同
独立 verify 及真实 Git 交付终态审查，当前尚未交付。Windows网络配置修改0。

## seeded NSS/EDNS 正式验收契约（2026-12-05，尚未正式通过）

Echo r2 已由提交 2f61ca3ff59ba9356ed14e1001f549cabca0d4fb 合入 main，分别推送 Gitee/GitHub
并以两次 git ls-remote 核对 main；实际终态见 ../target/network-echo-rx-final-review-r2/delivery.json。
其唯一正式回执为 network-echo-rx-mainline-acceptance-2026-12-05-r2.json。下方 Echo 开发措辞
属于旧冻结契约，由本条及正式回执、独立复验和交付终态改判，不改写旧冻结记录。
Echo 测试 source 为 6ff95d46b2cf5bb48ee46e133051a4707d0d7068e62d3cc1f01c95f6729859e6，
交付 source 为 362bbefcd96458b61e32ee11717946aa53df3d8f23d0fd29326a5b72204eace5；唯一差异为
tools/network/echo_rx_mainline.py 删除末尾一个 LF。format-equivalence.json 证明完整 AST/marshal
相等；该等价复核 fresh tests/boots 均为 0，历史测试仍只绑定测试 source；原 ZIP、回执及原件保留。

NSS 本批以该 Echo 提交为基线，仅验收 seeded EDNS UDP 大回复和 TC→TCP53 回退两个私有成功
profile。INTx/MSI-X 两配置各同盘 cold/warm，共四次真实完整内核启动；MSI-X 只指原块设备共存，
NIC 仍为 INTx。保留原 Shell、UART、Runtime、权限继承、ELF/归档容量、DMA 清退和持久化门。
独立 wire 必须核实实际 DNS 回复大于 512 字节；该硬门已补入候选并记录 answer_wire_bytes，
不能用 fixture 构造代码替代收到报文的证据。新助手完整 build/boot/validate 尚未正式验收。

正式 native 必须新跑 199 个 distinct C cases＝60+42+57+40：旧159项按原 CASE 计数及源码溯源，
新增40项逐 stdout 具名核对；seeded 程序重复跑的旧60项不重计。共49个编译程序，45项摘门均须
严格编译0后命中指定业务失败；另须逐身份保留1169项Rust、3个no_std及严格Clippy，不能借开发报告
冒充新同源结果。正式入口 tools/network/nss_edns_mainline.py，顺序 check/freeze/native/guest/
aggregate/verify；唯一正式回执目标 docs/network-nss-edns-seeded-mainline-acceptance-2026-12-05.json。

当前仅契约及集成准备，不是正式通过；须同源完整验收、独立复验后才可提交、合入 main、双远端推送
及 ls-remote 核对。复用既有 D 盘缓存，保护其他会话11份Shell，不修改 Windows 网络配置。
本批不认领默认 CLI EDNS、DHCP 自动发布 NSS、DNSSEC、TLS/HTTPS、物理熵质量或整个网络完成。

## IPv4 Echo Reply 的 RX reader 归属与原 Runtime 实际收费（2026-12-05，开发中验收契约）

上一批有限受权 IPv4 ss -tun 已由 8b483e85b74ccb980dd4725dd3882542d43464fa 单提交、
快进 main，分别推送并实核 Gitee/GitHub main；唯一正式回执为
[network-cli-socket-diagnostic-mainline-acceptance-2026-12-05.json](network-cli-socket-diagnostic-mainline-acceptance-2026-12-05.json)。
1154 项共享测试、六次来宾与独立复验及实际 Git 交付见 network-resume。
下面 ss 的“开发中/尚未认领”属于上一批冻结输入，由正式回执及交付记录改判，不重开旧批。

本批只补未分片、本地单播 IPv4 Echo Reply 的接收读者归属。核心 preview 复用原
Ethernet/接口完整身份/up/IPv4 固定头与校验和/local/filter/非分片门，再核 ICMP type0、
code0、完整长度与校验和，以 Candidate 或带明确原因的 Worker 枚举返回；错误保留 Error。
原 TCP/UDP preview 的行为与 ICMP 接受、发送和历史记录门不因本批扩大。
preview 不是接收成功证明或对端认证，也不额外要求请求已获后端 Accepted；原背压前
允许匹配回复的行为由新测试保护，不借 RX 归属修改该既有语义。

Service 须从原 Echo description 只读核对唯一匹配、完整 InterfaceId、当前静态/applied
DHCP binding、Waiting 状态、read/ref、local/peer/identifier/sequence，再经原
socket_read_io_owner 与 owned readable handle、Runtime/ServiceKey、Pid/TaskKey 实例和
代际选择真实 creator 或 live inherited reader。Fresh、Received、Revoked、歧义、旧绑定、
无读权/引用/reader 和不匹配回复均沿原接口 worker 分支，并保留 typed 原因；非 Echo
流量继续原 TCP4/TCP6/UDP4/UDP6 分支，不让 Echo 错误改变其他协议的归属。

实际收费仍由原 Service::ingest_observed、Session::ingest_attributed_observed、
Runtime::service_io 和 IoShaper 完成，不创建另一个 Runtime、不在 receive 用户拷贝处
重复收帧费。只有实际 Complete 才回报完整 IoOwner 与真实 charged；Wait/Denied/预检
失败不得回调。读者信用耗尽须保留同一 NIC 原帧及协议状态，恢复后只准一次实际 wire
收费；完整 reader owner 必须与 worker 不同，不能用相同桶让“全记 worker”反例假绿。

真实 Echo 正例为 INTx/max 与块设备 MSI-X/core2duo,+rdseed 各冷暖，共四次；原可信熵、
完整 Shell/IRQ/预算/上下文/内存/DMA 清退、磁盘 cold/warm 链和镜像界限均保留。
真实程序覆盖 creator、dup、creator last-close 后 inherited、creator exit 后 orphan
reader，并通过原 IPC 协调及实际 reap_root 回收孤儿，不能忽略资源泄漏过门。
实际 fixture 注入 wrong peer/id/sequence、type/code、checksum、fragment、非本地、
filter、旧回复与 write-only/last-close 晚到回复；raw 帧及完整 owner/费用逐帧独立核对。
正常用户态不能制造的描述歧义、foreign Runtime、ref0 等边界由原生精确守卫单列，
不冒称真实 Ring3 已覆盖。另两次独立源码摘门来宾须严格 build/Clippy 成功后，分别
摘读者选择和实际读者收费，在指定 Echo 业务断言 kernel35；编译失败、任意 panic、
超时或仅改观察输出均不算必要性通过。

原 ping 保留 allowed/denied 各两次独立新盘，共四次原完整启动和原 wire/权限门；
ordinal1 仍为 fresh disk、DATA_CREATED，不称暖启动或 DATA_RETAINED。
因此本批计划十次真实启动：八次完整 kernel33、两次指定 kernel35，不递归重跑旧 ss
六次或把旧 ping 回执充作新同源结果。全部仅 QEMU 私有网络；新 fixture 只绑127.0.0.1，
原 ping 只访问 QEMU 内部网关，不是百度/YouTube 或公网 ICMP 验收。

正式入口为 [echo_rx_mainline.py](../tools/network/echo_rx_mainline.py)，顺序为
check/freeze/native/controls/guest/aggregate，最后另进程 verify；唯一正式回执目标为
docs/network-echo-rx-mainline-acceptance-2026-12-05-r2.json，本轮全新正式输出根目标为
target/network-echo-rx-mainline-2026-12-05-r2。1154 个原测试逐身份保留，新增身份和必要性
摘门精确清单由 echo_rx_core_contract.py、echo_rx_service_contract.py 固定并写入冻结；
保留三组 no_std、15 组 C、46 项 C 控制和原九项 ss Rust 业务控制，另加 Echo 核心及
Service 控制，均须严格编译成功后在指定 exact 断言失败。旧 ss 控制只按真实新展开源码
更新原断言的精确行号和摘要，不改变业务断言。严格 Clippy、局部格式、diff、源码 ZIP
逐成员往返、完整 artifact manifest、回执破坏拒绝和其他会话11份Shell SHA 保护均必需。

r1 已真实完成原生及十次来宾，但独立 verify 在最后回执引用序列化报错，未交付。
原工具误把 docs 正式回执交给 target-only artifact ref；现修为只接受唯一正常正式文件的
专用引用，不扩大原 ref/owned。r2 将全部重新冻结并重跑原生、控制及十次来宾，不复用
r1 冒充同源。verify 另记录真实 docs 正例、五项路径拒绝、原 target 成功/docs 拒绝控制。
r1 原正式回执与失败溯源保存在 target/network-echo-rx-final-review-r2/，原 r1 冻结和
全部 artifact 保留；target 内 errata 只作准备及自检，没有执行完整复验或替代正式入口。

开发期结果不等于正式通过；正式回执及独立复验未齐前不提交/合 main。复用原开发分支、
主工程及既有 D 盘 network-guest-build-cache，不新建分支/worktree/缓存根。
三处旧残留目录已获用户授权保留证据后清理：stack、ra 已删除，nss 只剩旧进程占用
的空目录。实际删除与恢复证据见 target/network-old-worktree-cleanup-2026-12-05-r1/README.md；
现用 D 盘构建缓存未动，Windows 网络配置修改0。
本批不证明 IPv6 Echo、所有 ICMP、分片重组归属、网络 SMP、多队列或完整网络完成。

## 受权 IPv4 socket 诊断 ss -tun（2026-12-05，开发中验收契约）

上一批 TCP6 FinWait1/纯 ACK 与 FinWait2/data 已由 def5f5cd3ef633b99314d5b6ba2c4f93d4591707
单提交、快进 main 并逐个核对 Gitee/GitHub main。唯一正式回执为
[network-tcp6-finwait-rx-mainline-acceptance-2026-12-05.json](network-tcp6-finwait-rx-mainline-acceptance-2026-12-05.json)，
1128 项共享测试、25 项 Rust 必要性控制和 24 次来宾的实际交付、独立复验边界见 network-resume。
下面 FinWait 的开发措辞是旧冻结契约，不再代表当前交付状态，也不重开旧批。

当前增量只提供独立 /bin/ss 的 ss -tun：数值 IPv4、原 Service 的 connected UDP4 与 active
TCP4，排除 Closed/Listen；不含 IPv6、listener、-l/-p、PID、TaskKey、对象号、原始句柄或队列长度。
输出列固定为 Netid State LocalAddress:Port PeerAddress:Port Interface，不伪造 Recv-Q/Send-Q。
每行一次原 el_write；partial、AGAIN、0 或 INTR 立即 exit23，不重试后续行。其他参数在
诊断查询 syscall 前输出 usage 并 exit2；输出失败仍 exit23。SDK 必须在输出首行前验证完整响应，拒绝未知
protocol/state、Closed/Listen、坏头、宽计数、零端口、非零 reserved/unused/tail。

独立 syscall49 op13 不扩大原 op7。原 Domain 的 diagnostic grant 绑定完整 InterfaceId 集合；
socket/query/DHCP 均不授 diagnostic，diagnostic 也不授 socket/op7/DHCP。所有授权顺序及
inherit 保留独立 grant，核 Runtime、ServiceKey、Pid 和接口实例/代际；空/重复/超容量/
foreign/stale grant 原子拒绝，Busy 不替换。allow 子进程继承原 socket policies 但不继承
cloexec socket handles；只能用 diag-only 场景证明无 socket/open 与 op7 权限。

snapshot 先验证全 grant，再按完整接口身份过滤 UDP description，之后才读原 backend 并
核接口一致；未授权接口的陈旧对象不能毒化表。TCP 经过原 lease/channel/entry generation/
IPv4 binding 门，读原真实 tuple/state；Closed/Listen 是 typed exclusion，错误不吞成空表。
重复引用只输出原 description 一行，最后 close 后消失。UDP 锁存 Revoked 排除；其余只证明
原 backend 存在，不宣称当前 DNS 发布或发送可用。查询不 poll、不做 deny/reconcile、
DNS revalidate/validate 或退休协调，不消费 payload/改变 TCP 状态；撤权生命周期仍属原入口。

op13 请求为 64B 八个 little-endian u64：[1, output_ptr, 1024, 0,0,0,0,0]。
响应固定 1024B，64B 头为 [1,1024,count,40,16,4,0,0]，count<=16；40B 记录依次为
protocol u64、state u64、interface 显示序号 u64、local IPv4[4]、peer IPv4[4]、两端口
LEu16、reserved[4]。protocol 为 UDP4=1/TCP4=2；UDP state=1，TCP稳定码3..11依次为
SYN-SENT/SYN-RECV/ESTAB/FIN-WAIT-1/FIN-WAIT-2/CLOSE-WAIT/CLOSING/LAST-ACK/TIME-WAIT。
未用记录及尾部全零；IPv4 字节不额外强加非零约束，原未配置 UDP 可为 0.0.0.0。
完整 Write uaccess 后最多两页 pin，失败回滚；inner provider ServiceKey 匹配后，复用原
IoShaper 的 1024B 准入。Wait 不进 provider/不写，provider 失败 reserved1024/completed0；
成功 completed1024 并一次完整 copyout 后 unpin；错误不暴露部分表或旧缓冲字节。

正式 native 必须逐身份保留原1128并精确新增26共1154，重跑3个no_std、15组C正例、
46项C必要性控制、9项本批Rust必要性控制、严格Clippy、局部格式和diff；Rust/C控制均须
严格编译0后精确业务失败，
不能借编译错误、任意panic或历史开发结果计通过。开发期Clippy曾发现重复#[path]加载
测试fixture，应共享同一测试模块修根因，不能新增allow或复制fixture掩盖；正式须用修后同源。

正式来宾只规划六次：allow 在 INTx/MSI-X 配置各冷/暖共四次，query-only一次、diag-only一次。
MSI-X 配置沿原块设备共存场景，CPU 显式 core2duo,+rdseed 保留 fxsave-sse 且满足原可信熵门；
INTx 使用 max/xsave-avx。仅来宾 CPU 夹具变化，不认领 NIC MSI-X 或多核。allow/query-only 先真实 DNS UDP
问答，再 TCP GET /ss HTTP/1.0 收单字节 X，对端保持 Established；独立 wire 从原握手/
GET/ACK 推实际 tuple，并逐字段核真实 ss 输出。allow 真 ss 后父 close 两 fd，再真 ss 核
两行消失；close 只证明本地 description 退休，不证明 FIN 已确认。query-only保留真实
往返与op7而真ss精确Permission/exit1；diag-only须socket open及op7均Permission、真ss
仅表头成功且NIC零帧。fixture只绑定127.0.0.1，域名www.baidu.com只映射私有地址，非公网验收。

helper 网络及spawn返回AGAIN的轮询共用原 ticks 的绝对1200tick deadline及yield，不重置截止；
blocking wait及完整helper生命周期仍依赖runner原整体watchdog。来宾沿原Shell
完成门、IRQ/预算/清退门；只有diag-only采用精确零wire门。用户镜像保留原generic29成员
全部原字节，追加ss与helper成31，维持原32成员/1MiB卷及每ELF16KiB上限、原磁盘窗口外和
末尾fixture往返。TCP源端口取实际tcp_port_profile编译宏，不设默认54000。

正式分阶段入口为[cli_socket_diagnostic_mainline.py](../tools/network/cli_socket_diagnostic_mainline.py)，
顺序为check/freeze/native/controls/guest/aggregate，最后另进程verify；
独立逐帧及输出判据为[cli_socket_diagnostic_wire.py](../tools/network/cli_socket_diagnostic_wire.py)。
唯一正式回执目标为 docs/network-cli-socket-diagnostic-mainline-acceptance-2026-12-05.json；
全新正式输出根目标为 target/network-cli-socket-diagnostic-mainline-2026-12-05-r3。
首轮 r1 原生通过，但来宾检查点错误复用独占创建的 progress.json，第二次启动后中断；
保留全部 r1 原件且不计正式通过。检查点按 mode/irq/boot 唯一命名，r2 已重新冻结，
不复用 r1 的 native 或两次 allow/INTx 观察认领修后同源验收。
r2 原生通过且 allow/INTx 冷暖通过；旧 core2duo 无 RDSEED，MSI-X 冷启动被原熵门正确拒绝。
保留失败 UART/raw/完整 result，不改生产熵门；修正来宾 CPU，并独立核对原 UART 清单、
执行根、既有缓存及环境、固定 NSS 配置/权限。r3 重跑全部阶段，前两轮不计正式通过。
原镜像的 fixed/DHCP HTTP 构建 profile、严格命令及镜像身份，DHCP comment metadata 的
两次链接、14 个原对象、脚本和可执行字节等价证明一并保留并独立复验，不另编替代产物。
完整同源冻结native/controls/六boots/aggregate后，另进程独立verify原始wire、UART、磁盘、
源码ZIP、artifact manifest及回执破坏控制；正式回执和独立复验缺一不可，当前未认领通过。
复用原整合分支及既有D盘network-guest-build-cache，不新建分支/worktree/缓存根；其他会话
11份Shell文件不入网络提交。仅私有fixture，Windows网络配置修改0、公网验收连接0。
本批不证明完整ss、受权抓包、其他覆盖矩阵能力或整个网络完成。


## TCP6 FinWait1 纯 ACK 与 FinWait2 data 的 RX reader 归属（2026-12-05，开发中验收契约）

上一批 Established 首个纯 FIN+ACK 已由 ecbb40f4f2984d4a313e72c693c4dcdb4ee7b138
单提交交付，本地 main、Gitee 和 GitHub main 已逐个 ls-remote 实核。唯一正式回执为
[network-tcp6-fin-rx-mainline-acceptance-2026-12-05.json](network-tcp6-fin-rx-mainline-acceptance-2026-12-05.json)，
真实1115项共享测试及16次来宾、另进程独立verify和Git交付见 network-resume。
下面历史冻结契约中的“待生成/开发中”由该正式回执和交付记录改判，不重开旧批。
当前仍复用原整合分支、主工程和既有D盘network-guest-build-cache，不新增分支、
worktree或缓存根；旧三个残留目录按当前要求保留，不绕过既有清理拒绝。

本批只新增两个精确组合：实际原TCP socket处于FinWait1时的空payload、低12位0x010
纯ACK；实际处于FinWait2时的非空payload、低12位0x010或0x018数据。FinWait1/data、
FinWait2/纯ACK、两状态的FIN和其余flags/NS/保留位均保持worker；不把两状态全部包
放开。既有Established data/ACK和首个纯FIN门保持，CloseWait/Closing/LastAck/TimeWait、
监听/pending/RST、歧义、旧epoch/address及extension/fragment不在新增reader范围。

只读preview将原报文分类为typed kind；原Pool验证实际state、唯一active channel及完整
IPv6 tuple/地址代际，再返回ReadBinding6。旧ingress_binding6仍只投影Established。
半关闭peer通过专用ingress_read_peer6重新读取实际state和实际peer，精确phase相等且
peer与ingress相同后仍核原policy；不放宽全局accept6/peer6的Established/CloseWait门。
原description读权/引用、Runtime实例、TaskKey代际及socket_read_io_owner保持；只有
原service_io实际Complete才能回报完整IoOwner/charged，Wait/Denied/preflight不回报。

Wait保留原NIC整帧、Budget、Runtime totals和协议状态，Retry仅一次实际wire收费，
只有原poll消费原报文才能推进FW1到FW2或交付数据。协议序号/ACK合法性仍由原TCP栈
判定，preview/归属不是接受证明；Reset、超时和ClosedUnconfirmed仍失败，不用Closed
放宽成功。半关闭之后真实receive逐字节核剩余数据、缓存尾部和EOF，保留双FIN、
最终反向ACK及资源回收门；IPC只协调就绪，不携带payload。

来宾在此前真实accepted Stream TX独立发布object之后，须从原Service/Pool独立读取
pre-ingest实际state，绑定该object、完整tuple和原poll FIFO/raw帧；不得从ReadBinding6.phase
或生产RxAttribution自证阶段。发布前只能有精确配对的NoPublishedStreamObject见证，
它仅说明尚未观察到该Stream TX，不证明description不存在；发布后缺查询、查询失败、
额外UNBOUND或FW1/FW2使用UNBOUND一律失败。
新半关闭fixture分别让creator和inherited作为首closer，确认首FIN被ACK后另一侧才发送
剩余payload，使真实FW2 data经过原NIC。原data/ACK/FIN及新增FW1 ACK/FW2 data各须有
真实预算耗尽Wait、同帧Retry、原poll和实际完整IoOwner费用证据。blocking IPC/FIN确认
仍依赖runner原整体180s watchdog，超时必须失败，不宣称进程内deadline已经补齐。

本批正式矩阵计划为16组24次boot：保留上一批全部10组16次；新增finwait inherited和
creator各冷暖两次共4次；FW1 preview/actual-charge、FW2 preview/actual-charge四个反例
各一次。合计应为16次完整kernel33和8次指定kernel35；这些只是验收要求，不预写通过。
每项反例必须严格构建成功并真实到达对应half-closed kind的原must-wait断言，不能由
早期data/ACK/FIN错误、任意panic、编译失败或watchdog超时代替；错误实际worker收费的
charge反例须在失败前打印完整IoOwner原始证据。cold/warm必须绑定同盘before/after。

新的phase-aware probe/oracle显式升级旧FIN及实际启用RX观察的TCP6场景的FW1/ACK
归属预期，保留旧payload、checksum、双FIN/最终ACK、EOF及资源门；tcp6-original仅启用
原network-tcp6-probe，仍是原payload/close回归，不冒称新增phase/owner证据。不将“沿用
旧oracle”冒称新归属已验收。历史tcp6_fin_mainline.py及tcp6_fin_wire.py保持原字节，新工具独立
版本化。全部正式阶段必须同源冻结并fresh运行；原1115个测试逐身份保留，精确新增
两组合10项及只读state observer3项，共1128个身份。原3个no_std、14组C/34项指定C
控制、严格Clippy/格式/diff均重跑。原22个Rust
必要性控制只适配准确的新源锚而保留业务断言，再加FW1/FW2 reader两项和exact peer
phase门，共25项均须fresh严格编译后指定业务失败；开发结果不计正式通过，编译失败
不能计摘门成功。

唯一正式回执目标为docs/network-tcp6-finwait-rx-mainline-acceptance-2026-12-05.json，
全新输出根目标为target/network-tcp6-finwait-rx-mainline-2026-12-05-r1。正式入口为[tcp6_finwait_mainline.py](../tools/network/tcp6_finwait_mainline.py)，独立wire为
[tcp6_finwait_wire.py](../tools/network/tcp6_finwait_wire.py)；精确新增身份/控制列表在冻结前核对。
freeze/native/controls/guest/aggregate/verify
原FIN正例每次保留旧21项wire控制并加8项phase/publication控制，共29项；新半关闭
正例每次为原共同10项、half-close15项和phase/publication8项，共33项。额外校验最终
反向ACK必须由原poll在完整DONE之前消费；21项正式回执破坏控制须实际重放拒绝。
各阶段完整通过后，再由另一进程独立重放全部原始UART/报文/磁盘身份和回执破坏控制，
前后源码ZIP原字节、完整artifact manifest及其他会话11份Shell文件须零漂移。
正式回执、独立verify缺少任一项都不得提交合入。开发增量继续留开发分支，不在main改码。

开发修订：首轮新inherited来宾实际kernel35，原首FIN注入规则要求接收方先发过
本地payload，与新场景服务器尚未回复的时序不符；不将它称为生产或wire验收通过。
首轮异常未落完整raw，另用旧映像和独立新盘复现保存诊断raw，二者明确区分。
probe只改为核此前accepted peer FIN的精确序号终点后允许首FIN预算注入，保留五类
done全true门；正式前须重新跑开发来宾和原始wire控制。旧Established状态摘门变体
因遮蔽新合法FW1/ACK分支被严格unreachable门拒绝，须精准只扩FW1/Data旧拒绝路径
后重新严格编译和指定业务失败；不降低warnings，也不把编译失败记必要性通过。
新runner须在capture异常时先保存完整实际VM结果再原样抛错，不能吞失败或改exit预期。

仅QEMU私有Ethernet和127.0.0.1 fixture，Windows网络配置修改0、公网验收连接0。
本批不证明其他TCP状态、Echo/分片归属、CPU费用、公平接收/优先级、多队列/SMP、
公网IPv6、RA/SLAAC完整用户ABI、实体NIC、TLS/HTTPS或其余覆盖矩阵及整个网络完成。


## TCP6 首个纯 FIN+ACK 的 RX reader 归属（2026-12-05，开发中验收契约）

前一批公共 getent/curl DNS ID 受权熵接线已正式验收、单提交并快进 main，提交
e6ce01b37b9c48ec7e4c8df8003082900bb36c45；Gitee/GitHub 的 main 均经 git ls-remote
实核一致。完整验收与限制见下节及 network-resume；该交付不等于整个网络完成。
当前继续复用原整合分支、主工程和既有 D 盘 network-guest-build-cache，不新增分支、
worktree 或缓存根。旧三残留目录继续保留，不能因推进新批而绕过既有清理拒绝。

本批仅把唯一 active Established TCP6 channel 收到的首个空 payload、低12位精确
0x0011 的纯 FIN+ACK 纳入原 socket_read_io_owner；data+FIN、混合 flags、保留位/NS、
非 Established、重复 FIN 在 CloseWait 后、listener/pending、RST、歧义 tuple、撤权、
旧接口/epoch/address generation、IPv6 extension/fragment 仍保留原 worker 规则。
完整 IPv6/TCP checksum、header length/options、filter、权限与原唯一候选门均保留。
preview 只读，原 preflight/Runtime/IoShaper 先完整准入；Wait 不消费预算、不推进
协议、不释放原 NIC 帧，同一帧 Retry 后只收一次真实 wire 费用。Service 新 observer
仅在实际 service_io Complete 处回报真实完整 IoOwner/charged，Wait/Denied/preflight
失败均无 observer，不以预览对象自证实际收费。

来宾继续保留原双向256/15B payload、fork/exec、data/ACK 各一次真实 Wait/Retry。
默认 server 先 shutdown_write，使继承 reader 收首 FIN；creator 模式 client 先关，
由 creator 收首 FIN。接收侧保留最后3B未读，先让首 FIN 接收预算不足、原帧保持，再
实际按 reader 准入、poll、反向 ACK；发起侧只接受 FinAcknowledged 后通过原 IPC 发
readiness。另一侧真实读取并 memcmp 尾3B、核全流，下一次 receive==0 才是 EOF，
再关闭本端并完成第二 FIN/最终 ACK。IPC 不传应用 payload，不放宽 Reset、timeout
或 ClosedUnconfirmed 的失败语义。现有 blocking IPC 和 FIN 确认没有进程内 deadline，
32轮只限定交换次数；正式 runner 整体超时必须保持，超时只能判失败。

唯一正式回执为待生成的 docs/network-tcp6-fin-rx-mainline-acceptance-2026-12-05.json。
正式入口 [tcp6_fin_mainline.py](../tools/network/tcp6_fin_mainline.py) 的阶段为
freeze/native/controls/guest/aggregate/verify；guest 必须逐项执行全部 KINDS。
拟输出根 target/network-tcp6-fin-rx-mainline-2026-12-05-r2，冻结后不得修改源码或工具；
首轮 r1 的严格 all-targets Clippy 因测试对常量 QUEUE_DEPTH 使用运行期断言而失败；
其1115项共享、三组已跑来宾及原始日志仅留诊断，abandoned.json 明确未交付。
容量门改为编译期断言后，r2 必须重新冻结并完整执行全部阶段，不借用 r1 通过项。
开发验证不计入正式矩阵。逐名保留已提交1096身份，再核精确新增19身份、3个no_std、
原14组C/34项严格编译后指定C失败/SDK37、严格Clippy/格式/diff；旧15项Rust摘门保留
原业务断言，仅两项适配 flags 源锚，再增加7项FIN机制摘门。失败必须发生于指定业务
断言，不能用编译失败或任意panic代替。fin-actual-reader-charge 只错误计纯FIN到worker，
保留data/ACK正常，避免以早期data失败冒充FIN必要性。

正式来宾共16次：inherited INTx/max 冷暖2、creator MSI-X/core2duo 冷暖2，原
TCP6/TCP4/UDP6/UDP4 各冷暖2共8，再做原data/ACK和新增FIN preview/实际charge四个
指定失败。MSI-X 是块设备共存，不声称 NIC MSI-X。正例必须完整kernel33，反例必须
编译及真实到达指定 must-wait 业务断言；cold/warm沿用同盘身份。新FIN正例不冒充另跑
旧tcp6-rx INTx/MSI-X全部矩阵；所有数字须以本批原始UART/帧/磁盘/命令核实。

独立 [tcp6_fin_wire.py](../tools/network/tcp6_fin_wire.py) 保留原10项wire拒绝并加11项
FIN拒绝；逐帧独立证明FIFO阶段、实际full IoOwner、FNV64、Wait/Complete/Retry、
首FIN反向ACK被原poll消费后才READY、尾数据→EOF→第二FIN→最终ACK，最终ACK原poll
早于DONE。正式聚合与另一进程verify必须绑定源码ZIP原字节、全部实际构建命令和
产物manifest；复验不重新启动VM。正式回执及独立verify缺少任一项时不得合入main。

仅使用QEMU私有Ethernet与127.0.0.1 fixture，Windows网络配置修改0、公网验收连接0。
本批不证明其他TCP状态、data+FIN、Echo、分片重组、优先级/多队列/SMP、公网IPv6、
实体NIC、RA/SLAAC完整用户ABI、TLS/HTTPS或其余覆盖矩阵完成。

## 公共 getent/curl 的 DNS 事务 ID 接入受权熵服务（2026-12-05，开发中验收契约）

在已交付公共 CLI VFS 组合之后，继续覆盖矩阵的 DNS 可信熵缺口。本节先定义本批边界和
验收门，不预写成功。唯一正式回执为待生成的
docs/network-cli-dns-entropy-mainline-acceptance-2026-12-05.json；缺少真实适用验收、
另一进程独立 verify、提交及双远端实核时，仍是开发中的增量。继续复用现有整合分支和
既有 D 盘 network-guest-build-cache，不新增分支、worktree 或构建缓存根。

公共 /bin/getent、/bin/curl 经过原 dispatcher 和 fixed/DHCP helper，仅在 NSS 实际选择
DNS 源时，通过 syscall50 和真实继承的只读 capability 请求完整 16 字节种子。使用原
ERS1 SDK 校验来源、身份、长度及保留字后，才以首两字节 LE16 生成本次事务 ID；0 和
重复 ID 都合法，不以“随机值必不相同”判定成功。保留 SDK 原有显式 nonce 接口，不把
此接线外推为所有 DNS 调用方均已使用可信熵。固定 UDP 源端口 53000 和原 DHCP
applied-DNS ticket/binding 授权门保持，不声称已实现随机源端口或完整抗 DNS 伪造。

完整 VFS load 仍先于解析；literal、hosts 命中不读取种子。mode0000 的 resolv.conf
须继续使公共 fixed CLI 的 literal、hosts 和 DNS 请求先拒权，不能由熵错误覆盖。
真正 DNS 分支在取种子前、成功后及 AGAIN 重试均受原绝对 deadline 限制；失败不以
时钟、PID、固定值或自制 PRNG 回退，不发送 DNS。只返回完整成功后才发布 nonce。
16 字节请求沿原 Runtime/IoShaper、pin/usercopy 和 304 字节最坏费用准入；不能另建
Runtime 或免费重试。句柄环境变量只是数据，必须同时有真实授权及 fork/exec 继承。

平台实现从已有独立 entropy probe 提取真实 CPU provider/Service，使其与 network Shell
共存，保留默认未批准、显式平台 TrustCpuRdseed 和无替代源语义。独立 entropy-probe
的原 launch/finish 流程不扩展成网络场景。公共 helper 只传必需环境数据，不因变量存在
就宣称获得权限；result/http 不接收熵变量，通用 exec 是否仍保留既有 capability 须据
实际实现如实记录，不能冒称已撤销。日志仅在验收镜像审计身份、次数、结果及 DNS ID，
不输出完整种子。QEMU 的 CPU provider 证据不证明物理熵强度、通用 CSPRNG 或 TLS 可用。

网络验收平台的 Shell 将原 UART 读、写授权合并为一个明确的 duplex object3 token，
加上熵 token 后仍常驻两槽；每进程八槽上限和 Shell 源码不变。approved 启动还须真实
运行三段管道加输入、输出双重定向，验证新增服务没有挤掉原可用组合。合并后显式继承
stdout token 的子程序同时继承 UART 读取权；现有 spawn API 不做按位缩权，不能把此
token 冒称 write-only，也不把本批验收外推为通用子进程最小权限模型完成。

正式矩阵至少包含 fixed 和 DHCP 两种不可变 selector，各 approved、denied、unapproved、
user-provider unsupported、partial 五种公共 Shell 场景，并对 approved 各做一次真正同盘
重启。每次无条件依次执行 literal、hosts、getent DNS、curl DNS，逐命令核真实 status。
approved 的每次 DNS seed 成功须与独立逐帧解析的 query ID 绑定，HTTP payload 和原
双 FIN/反向 ACK、资源回收门完整。失败场景的 literal/hosts 成功且零 seed，后两个命令
失败且全 boot 零 DNS/HTTP；用独立受权 UDP echo 保留原真实 NIC 和完整内核退出门。
partial 必须先取得一个真实 u64 再 Retry，完整 16 字节失败不公布部分 nonce。
unsupported 只注入用户态所选 provider，不改 TCP 启动 seed，不把 Shell 启动前的
NETWORK_STARTUP_REFUSED 当成 CLI 失败反例。

另做 fixed/resolv mode0000 一次完整 boot，四条 CLI 全部 VFS Permission、零 seed、
零 DNS/HTTP；保留独立 UDP 和内核完整性。上述网络矩阵为 13 次真实启动，另完整重跑
原独立 entropy 的 approved、unapproved、CPUID 禁 RDSEED、partial 四次无 NIC 启动，
合计 17 次；实际结果只以原始 UART、磁盘身份、命令和正式回执为准，不预先算通过。

本批正式入口为 [cli_dns_entropy_mainline.py](../tools/network/cli_dns_entropy_mainline.py)，
阶段为 freeze/native/guest/entropy/aggregate/verify；输出根为全新
target/network-cli-dns-entropy-mainline-2026-12-05-r2。aggregate 和另进程 verify 都须
指定上文唯一正式回执；guest 与 entropy 分别保留网络和原独立熵场景，不能重复计数。
首批 r1 在第七次 DHCP 启动后因验收工具误用 fixed 场景的完整 PASS 名单而中止；
该启动真实退出 33，但未形成完整 guest 阶段或正式回执。原始记录与 abandoned.json
保留供复核；修正为按 selector 复用各自原完整内核门后，r2 必须重新冻结并 fresh 重跑，
不得借用 r1 的六次 fixed 启动或 native 结果计算本批正式通过。

同源 native 逐名保留已交付基线 1094 个共享测试，再核本批精确新增身份、3 个 no_std、
原 11 组 C、25 个严格编译后指定 C 失败，以及熵 SDK 原 37 项和新增 seeded NSS/C CLI
测试、相关机制反例、严格 Clippy、格式和 diff。不得复用旧回执冒充 fresh 重跑，也不得
因新增行为而放宽 ELF≤16384、普通成员≤32、归档≤1MiB、W^X 或原预算门。
DHCP helper 保留原各编译单元和严格编译选项；仅在第二次链接显式 discard 非装载
.comment 编译器标识。每组保留第一次原始链接产物和两条命令，逐字节比较全部
SHF_ALLOC section 属性/内容、program headers 和入口；允许的差异只限非装载
.comment、section 名表及相关 section-table header。代码或装载结构变化须拒绝，
不得以只减文件大小代替等价证明；正式来宾实际执行剥离后的 ELF，原容量门仍保持。
正式聚合须绑定完整原字节源码 ZIP、命令、原始记录和完整 manifest；独立 verify 只读重放，检验
遗漏、错 ID、缺授权、部分发布和伪造来源等回执拒绝。冻结前可以修实现和验收工具，
冻结后若变更源码须使用新批次，不能回写已执行阶段的输入。

本批只用 127.0.0.1 QEMU 私有 Ethernet fixture；Windows 网络配置修改 0、公网验收
连接 0。它不证明公网 DNS、TLS/HTTPS、DNSSEC、DHCP 全生命周期重跑、自动 NSS 发布、
网络 SMP/多队列、其余覆盖矩阵或整个网络完成。旧三目录清理策略拒绝仍单独保留。

## 公共 CLI 的 VFS 拒权与独立有权 UDP 共存（2026-12-05，正式验收门）

先收取旧网络目录审计保留的最后一项组合验收，再推进覆盖矩阵的后续能力。
本批沿用既有整合分支及 D 盘主工作区，不改网络生产代码、旧验收 schema 或授权范围。
本节定义冻结前契约，不预写成功；状态须由唯一正式回执、另进程 verify 与 network-resume
的提交/双远端实核记录共同确认。上一批 TCP6 的交付记录在 network-resume 顶部，
其已提交的 1094 个测试身份是本批精确保留全集，本批新增 Rust 测试数必须为 0。

保留 fixed selector 和原 hosts/resolv 内容，只把 /etc/resolv.conf 的 mode 从 0444 改为 0000。
通过原公共 Shell UART 无条件依次执行下列三条命令，每条有唯一 BEGIN/END 及真实 status：

```text
/bin/getent hosts 10.0.2.80
/bin/getent hosts local.elara
/bin/curl -i --http1.1 http://www.youtube.com/chunked
```

三条均须精确输出 net: dns error=10 并退出 1；每个命令窗口零 NIC。之后运行独立小型
net_vfs_echo ELF，复用原 53000 → 10.0.2.3:53 UDP 授权，执行恰两次 160 字节全 P
往返并逐字核对、真实关闭，退出 0。接收前清空缓冲，fixture 仅对固定 tuple/长度/内容
提供窄 echo 分支，其他报文仍经原严格 DNS/HTTP parser。mode0000 全 boot 除两轮 echo
及必要 ARP 外零 NIC，不能让迟到 DNS/TCP 逃出命令窗口。原 tx>240、rx>240 门不得放宽。

先做 mode0000 冷启动，再真正复用同一磁盘重启，保留原 Shell/data recovery/IRQ/DMA、
零 actors/sockets/references 及完整内核退出 33。第三次必要性对照仅恢复 resolv mode0444：
三条公共 CLI 都须真实成功，curl 完整私有 DNS、HTTP 内容与双 FIN/反向 ACK 必须成立，
两轮独立 echo、关闭和完整 kernel33 也先通过，最后才允许 VFS_DENIED_EXPECTATION
这个命名业务谓词失败。编译失败、早退、超时、kernel35 或无关 panic 不能替代该反例。

原 fixed 盘 29 个普通文件全部保留，仅新增 echo 成为 30≤32；ELF≤16384、归档≤1MiB、
原 W^X/undefined/NEEDED/INTERP 门保持。共同初始盘中只允许 resolv tar mode/checksum
变化，成员 payload、其余元数据及 archive 外整盘字节相同；冷暖启动须记录真实磁盘身份链。
另完整重跑原 rootdot254 fixed/缺 selector 两 boot，保留原 schema 与指定
EXTERNAL_NETWORK_REAL_WIRE/kernel35。全批五次 boot 分为四次 kernel33、一次原 selector
kernel35；恢复权限后的命名 VFS 谓词失败单独计数，不能冒称第二次内核失败。

正式入口 [cli_vfs_denied_mainline.py](../tools/network/cli_vfs_denied_mainline.py) 依次执行
freeze、native、fixed、guest、aggregate、verify；每次均传 --output 指向全新
target/network-cli-vfs-denied-mainline-2026-12-05-r1，最后两阶段另传
--receipt docs/network-cli-vfs-denied-mainline-acceptance-2026-12-05.json。
freeze 导出全部原字节源码 ZIP 并逐 SHA 往返校验；native 须 fresh 重跑 1094 个精确身份、
3 个 no_std、11 组 C、25 项严格编译后指定 C 业务失败及 Clippy/格式/差异检查。
原 native producer 的 1069+25 来源字段保留，本批外层严格记 retained1094/added0；
本批不声称重跑上一批 15 个 Rust 摘门。所有阶段同源、原始记录、完整产物 manifest、
真实命令及独立回执破坏拒绝须聚合并由另一 agent 另进程复验，缺任一门保持未验收。

只绑定 127.0.0.1 的 QEMU 私有 Ethernet fixture，域名映射不是公网验收；Windows 网络
配置修改 0、公网验收连接 0，构建缓存只用既有 D 盘 network-guest-build-cache。
本批不证明公网可达、TLS/HTTPS、逐帧精确 TaskKey、DHCP 生命周期重跑、NSS 自动发布、
完整系统权限集成或整个网络完成，也不改写旧目录删除被策略拒绝的终态。

## TCP6 Established data/纯 ACK 的 RX reader 归属（2026-12-05，正式验收门）

本批在原 Network、TCP Pool、Service、Runtime/IoShaper 和两张 VirtIO 上补充
TCP6 Established 报文的整帧 RX wire 费用归属。本节是同源正式验收的冻结契约；
下列矩阵和命令定义必须实际通过的门，不预写执行结果。状态只由本批正式回执、独立 verify
及 network-resume 的提交/双远端实核记录共同确定：缺少其中任一项均不得报告已交付。既有 TCP4/UDP6
正式回执只证明其原冻结源码，不能为本批 TCP6 源码、测试或启动数量背书。

生产观察须校验 IPv6 固定头、完整伪首部 checksum、TCP header/options、原接口/link/filter、
本地活动 AddressId6 及其代际、接口实例/代际和 TCP epoch；完整双族四元组只能对应
唯一 active Established channel。唯一 description 仍须可读、有引用、TCP6 授权及 peer
授权有效，再由原 socket_read_io_owner 选择当前可读持有者。preview 只观察，不是 permit；
真实 ingest 仍经过原 preflight、Runtime service_io 及发布刷新，不能另建 Runtime 绕过共同预算。

真实 Ring3 fixture 保留原 128 字节流缓冲、256 字节 request 和 15 字节 reply，
以及 dup/fork/exec、cloexec 和权限拒绝门；本批宏分支在双方 Established 时完成双向 data
与独立纯 ACK，之后才 shutdown/EOF。IPC 只传 readiness，不能传网络 payload 或由探针
拦住 FIN 来伪造协议阶段。reader 预期必须独立于生产 RX attribution；逐帧分别记录
真实 origin creator、预期 reader 和实际 charged task，以及 creator/inherited 帧数与字节。
data、纯 ACK 各须真实耗尽目标读者额度一次：出现 Wait，NIC 原帧保持，接口 Budget
及 Runtime totals 均不变；同帧只允许一次成功 Retry，整帧费用只收一次。摘掉生产 preview
或 ACK 门仍须执行原预算注入，并在指定业务断言失败，不能因归属回退而跳过对照。

| 同源正式覆盖门 | 必须保留的判据 | 结果判定 |
|---|---|---|
| 共享/native | 逐名保留已提交基线 1069 项并运行本批精确新增身份；三个 no_std、严格 Clippy、原十一组 C 与二十五项编译后指定 C 失败 | 以本批回执的逐名执行记录为准 |
| Rust 机制对照 | 每个生产门先严格编译成功，再仅在指定 exact test/业务断言退出 101；编译失败、超时、无关 panic 不算通过 | 以本批回执的指定编译后失败为准 |
| TCP6 RX 新门 | INTx/max、块设备 MSI-X 共存/core2duo 两配置，各初启和同盘重启，共四次完整成功启动；NIC 本身仍走共享 INTx | 以本批四次成功启动记录为准 |
| 同源兼容回归 | 原 TCP6、TCP4 RX、UDP6 RX、UDP4 RX，各 INTx/max 初启及同盘重启，共八次完整成功启动 | 以本批八次成功启动记录为准，不借用旧回执 |
| 真实必要性失败 | TCP6 data dispatch 与 ACK preview 两个反例，各严格构建后仅由对应 TCP6_RX_INJECTED_MUST_WAIT 断言失败 | 以本批两次指定失败记录为准 |
| 独立证据复验 | 原始 UART、独立逐帧 checksum/tuple/流重建、双向 payload 与纯 ACK 均早于 FIN、双 FIN 反向 ACK、零资源回收、完整构建/ELF/磁盘身份及回执篡改拒绝 | 以聚合及另进程只读 verify 记录为准 |

正式入口为 [tcp6_rx_mainline.py](../tools/network/tcp6_rx_mainline.py)，独立逐帧和正式回放在
[tcp6_rx_wire.py](../tools/network/tcp6_rx_wire.py)；模块条件和回退契约见
[TCP RX README](../src/network_runtime/sockets/tcp_rx/README.md)。已核对当前 CLI 支持
native/controls/guest/aggregate/verify，须先冻结完整实现和机制清单，再逐阶段执行。
以下输出根是待新建的本批示例，各执行阶段的子目录必须尚不存在；不得覆盖旧证据：

```powershell
$tcp6RxOutput = "target/network-tcp6-rx-mainline-2026-12-05-r1"
python -X utf8 -B -u tools/network/tcp6_rx_mainline.py --stage native --output "$tcp6RxOutput/native"
python -X utf8 -B -u tools/network/tcp6_rx_mainline.py --stage controls --output "$tcp6RxOutput/controls" --native "$tcp6RxOutput/native/native.json"
python -X utf8 -B -u tools/network/tcp6_rx_mainline.py --stage guest --kind tcp6-intx --output "$tcp6RxOutput/tcp6-intx"
python -X utf8 -B -u tools/network/tcp6_rx_mainline.py --stage guest --kind tcp6-msix --output "$tcp6RxOutput/tcp6-msix"
python -X utf8 -B -u tools/network/tcp6_rx_mainline.py --stage guest --kind tcp6-original --output "$tcp6RxOutput/tcp6-original"
python -X utf8 -B -u tools/network/tcp6_rx_mainline.py --stage guest --kind tcp4 --output "$tcp6RxOutput/tcp4"
python -X utf8 -B -u tools/network/tcp6_rx_mainline.py --stage guest --kind udp6 --output "$tcp6RxOutput/udp6"
python -X utf8 -B -u tools/network/tcp6_rx_mainline.py --stage guest --kind udp4 --output "$tcp6RxOutput/udp4"
python -X utf8 -B -u tools/network/tcp6_rx_mainline.py --stage guest --kind tcp6-data-control --output "$tcp6RxOutput/tcp6-data-control"
python -X utf8 -B -u tools/network/tcp6_rx_mainline.py --stage guest --kind tcp6-ack-control --output "$tcp6RxOutput/tcp6-ack-control"
python -X utf8 -B -u tools/network/tcp6_rx_mainline.py --stage aggregate --output $tcp6RxOutput --receipt docs/network-tcp6-rx-mainline-acceptance-2026-12-05.json
python -X utf8 -B -u tools/network/tcp6_rx_mainline.py --stage verify --output $tcp6RxOutput --receipt docs/network-tcp6-rx-mainline-acceptance-2026-12-05.json
```

正式回执目标为 `network-tcp6-rx-mainline-acceptance-2026-12-05.json`。该文件不存在、
状态不是 milestone_passed 或独立 verify 失败时，本批保持未验收。
只有同一冻结源码下全部 native/对照、十二次完整成功启动与两次指定失败、聚合审计和
另进程只读 verify 全部通过，并完成逐文件审查后才能改判；正式通过与合入/双远端
实核分别记账。本批不改写 network-resume 的既有交付结论，也不制造待验收 JSON。

SYN/FIN/RST、无 ACK、pending/listener、其他 TCP 状态、未知/歧义 tuple、不可读引用、
撤权、旧实例/代际/epoch、IPv6 extension/fragment 及其重组费用继续保留 worker 路径。
本批仅是可归属 Established TCP6 的 wire 字节，不能外推 TCP CPU 成本、公平接收调度、
多队列/SMP 网络分工、公网 IPv6、实体 NIC、RA/SLAAC 真实用户 ABI、TLS/HTTPS 或完整
网络子系统。仅使用私有 QEMU fixture；Windows 网络配置修改 0、公网验收连接 0。
构建及临时缓存只复用已存在的 D 盘 network-guest-build-cache，不新建缓存根。

## 主动用户 Stop 与旧 DNS binding 的组合收尾（2026-12-04，正式验收门）

继续收取旧 network-nss-cli 的唯一未验收组合，复用 network-nss-mainline 与既有
codex/network-tcp-attachment-controls-integrated，不新建分支或工作树。本批只调整五个
DHCP Shell NSS 验收工具，生产 selected getent/curl、DNS binding、DHCP Stop 均复用主线。
不恢复旧 selected_front/worker 布局，不以旧树 HEAD 已是祖先代替独有代码审查。

前批 raw254 已以 1b456d71f9c030be7fe352972d6e166e409505ff 合入 main，分别推送
Gitee/GitHub 并实际 ls-remote 核对一致；正式回执为
[raw254 全链回执](network-rootdot254-mainline-acceptance-2026-12-04.json)，SHA256
b389d733ecb5073f29455ae31af92700206286d7194f84098bd45b4c76dae2a1。
下方 raw254 章节是其验收前冻结门，开发状态已由该唯一正式回执及恢复记录改判；
本批另行冻结源码和验收，不改写历史回执或借用其旧启动数。

新增显式 active-stop execution profile，原 lease profile 的旧 schema、旧执行路径与
原四生命周期及两项必要性控制保持。原 lookup/HTTP 仍使用同一次 anchor+2100；
先真实 wait/reap 原 2300 tick netd，避免 Disabled 自动 START 的竞争，再用同一 anchor
一次计算独立 Stop 收尾上限。复用 bin/dhcp_shell_nss 原槽，启动卷仍严格32普通文件，
ELF仍不得超过16384字节，不新增第33个辅助程序。

每个 T1/T2/NAK/expiry 正例必须先取得真实 Ready applied ticket 与 UDP53001 binding，
再由用户执行 EL_DHCP_STOP；独立核对 DHCP Disabled、binding Unavailable(Disabled)/Closed、
旧 send=-116、旧 ticket reopen=-11，关闭后 handle status=-9。随后真实生产 getent/curl
分别派生为新 child，均须 status1、精确 net: dns error=8，独立读取前后 Disabled；
从 Stop 边界直到完整内核退出零 TX，不只检查零 DNS，也不忽略 DHCP 或 TCP。
Stop 收尾期限须由真实时钟和独立 oracle 核对，不滚动延长原请求期限。

正式验收须在同一冻结源码下完整执行 native、fixed两启动、DHCP七启动，共九次：
原四生命周期、原 selector/窄HTTP权限必要性及新增只省略真实 Stop 的来宾对照。
新增对照必须严格编译通过且只在独立 STATUS 仍 enabled=1 时以指定业务220失败，
完整内核仍33；编译失败、超时、无关业务错误不能冒充机制必要性。
完整1069个共享测试身份、三个no_std、十一组C、25项严格编译后指定业务摘门、
严格Clippy、原raw253/raw254及非法输入、DNS1到DNS2、旧identity stale、权限、
FIN/ACK、原命令与零资源回收门保留。回执还须独立核编译参数、源码/ELF/磁盘身份、
实际32文件卷、原始UART/backend因果、各类回执破坏拒绝，并另进程回放及独立正式复验。

正式目标为 network-active-stop-mainline-acceptance-2026-12-04.json；未生成唯一正式回执、
独立复验、逐文件审查前仍是开发，不能声称本批已交付。只使用127.0.0.1私有fixture，
不是百度或YouTube公网验收；Windows网络配置修改0，公网验收连接0。编译缓存及临时目录
只用既有D盘network-guest-build-cache，不新增缓存。此小项不证明在途TCP用户Stop撤权、
长期服务监督、TLS/HTTPS或完整网络模块；其余覆盖矩阵缺口继续保留。

首轮r1仅留诊断：native完整1069项及fixed两启动通过，但DHCP第三个NAK启动在初次
netd派生时业务205失败，未生成DHCP或聚合正式回执。单独真实来宾诊断捕获el_spawn
返回Again(-11)，尚未证明具体内核分支；active-stop协调器改用现有有界spawn helper，
只对Again重试，仍受原anchor+2100约束，旧三个lease生成源逐字节不变。另修正窄HTTP
权限必要性工具显式贯通execution_profile，避免把真实active CAP误当lease；权限反例
仍是原default域名、指定217/Permission10，不要求其尚未执行的Stop。两处工具修复后
另行冻结r2，完整重跑native、fixed两启动、DHCP七启动；不复用r1成功组认领新批通过。

本轮已审查、保全并原生移除8棵旧网络源码树和Git登记，合计25688392233逻辑字节；
原分支历史均保留，精确清单、原件ZIP往返及删除后实核在
[target交付与清理记录](../target/network-rootdot254-mainline-r2/delivery.json)。
此计数不等于物理释放空间；外层空目录/0B marker 曾被自动审批阻止，未绕过或认领删除。
network-ra原生移除本轮返回Directory not empty，Git登记已移除而磁盘仍有残留，尚未
计入完成清理；残留须检查后处理。当前保留network-nss-cli、带恢复锁的network-stack
及正在使用的整合树；扩大历史产物引用核对尚未收口，不能把旧源码已保全外推为所有
历史回执均可重放，必要产物与迁移复验完成后再清理。

## 单尾根点 raw254 从旧 DNS 候选贯通 NSS 与 HTTP（2026-12-04，正式验收门）

继续从旧network-user-dns / 3f0c10a收取尚未交付的raw254容量边界，沿用现有整合分支
和network-nss-mainline工作树，不新建分支或工作树。前批raw253已以c0e6fcc合入main，
Gitee及GitHub的main均实际ls-remote核对到同一完整提交；实际交付记录在
 target/network-rootdot253-mainline-r1/delivery.json。以下旧253章节及回执仍属于其冻结源码，
旧raw254拒绝场景不能被放宽后冒称仍然通过；本批另用rootdot254显式契约重新验收。

本批生产范围限定参数缓冲/校验、独立helper、真实HTTP worker、NSS名称容量和共享
HTTP request SDK六文件。raw254只允许canonical253加一个根点，原拼写完整传递；
raw254无根点、raw255、双根点及原非法标签须在各自入口副作用前拒绝。host缓冲和NSS
名称容量容纳结尾NUL，实际目标sizeof/offsetof及边界canary须严格编译运行证明，
不把padding推导或越界UB当作验收。HTTP1.0与1.1均核对完整Host及原关闭错误语义。

[dhcp_shell_nss_mainline.py](../tools/network/dhcp_shell_nss_mainline.py)的v3聚合固定已提交
253正式回执及其c67437a身份来源的两个Git blob摘要，完整1069个共享测试逐名保留并实跑；
三个no_std、原八组C保持，另把HTTP SDK/worker/legacy三组回归纳入共十一组C；
原授权/期限/错误不回退机制门保持，新增容量、规范化边界和SDK
独立入口摘门须先严格编译0再在指定业务断言失败，不得用公共parser掩盖helper/SDK缺口。
正式结果必须含native、fixed、DHCP同源回执，另进程子回放、聚合和正式独立复验。

同一冻结源码完整运行fixed两启动与DHCP六启动，共七次完整内核成功和一次固定缺selector
指定失败。fixed同次启动在真实DNS及HTTP Host覆盖raw253和raw254；DHCP T2以raw253
initial到raw254 recovered/HTTP验证DNS1到DNS2和旧identity stale。raw254 question271、
QNAME255及raw253 question270/QNAME254由独立oracle完整逐字节核对。
双根点、raw255、raw254无根点的getent/curl非法命令须精确status2/usage且逐窗口零DNS/TCP；
DHCP背景帧保留，原T1/NAK/expiry及两项default T1必要性范围、期限、ELF16384门、
FIN/ACK、持久化及零资源回收门不得放宽。

首轮r1只作为诊断：十一组C程序均退出0，但聚合器原先只匹配旧SDK末行，未包含其五条
逐组检查行；DHCP六启动通过，fixed却因并行feature构建共享最终ELF别名而错取DHCP内核，
实际退出35。因此不生成本批正式聚合、不合入。修订为精确六行旧SDK转录及缺行拒绝，
并要求跨进程锁覆盖完整build_kernel的用户程序、build、Clippy、镜像与objcopy生命周期；
仅Cargo单命令锁或仅copy锁不足。锁仍仅位于既有D缓存内，不新增缓存目录。
修复后另建r2验收产物，完整重跑同源native/fixed/DHCP，不复用r1为正式成功。

正式目标回执为network-rootdot254-mainline-acceptance-2026-12-04.json，当前仍在开发，
不能以native或历史旧树回执认领。fixture仅127.0.0.1且精确白名单canonical252/253，
不是百度或YouTube公网验收；公网验收连接0、Windows网络配置修改0。编译缓存和临时
目录只复用既有D盘network-guest-build-cache；TLS/HTTPS、主动Stop旧对象撤权及覆盖矩阵
其余未交付项保持未完成。用户已明确授权验收合入、双远端实核后删除已交付旧网络树；
逐树先核对独有源码、提交和证据依赖，未收完的树继续保留，不新建分支或工作树。

## 单尾根点 raw253 旧候选接入 fixed 与 DHCP 全链（2026-12-04，正式验收门）

继续从旧 network-user-dns / 3f0c10a 收取公共 getent/curl 的单尾根点能力；
复用现有 network-nss-mainline 工作树和整合分支，不新建分支或工作树。
生产仅调整参数入口、内部接力目标门和真实 HTTP worker 的尾点校验；
raw 总长仍不超过253，保留大小写与单尾点原文，DNS wire 独立规范为小写且去一个尾点。
raw254、双尾点、空标签、64字节标签和连字符边界继续在副作用前拒绝。
本批不改 host[254]、NSS ABI、HTTP/1.1、关闭错误、端口、授权或原绝对期限；
canonical253加尾点的raw254全链属于下一批，不以本批认领。

正式入口仍为 [dhcp_shell_nss_mainline.py](../tools/network/dhcp_shell_nss_mainline.py)，
v2聚合强制 rootdot253 profile 和当前 wire.domain_manifest 的逐字段身份；
完整保留已提交 c67437a 的1069个共享测试身份、三个no_std、严格Clippy、原八项
机制摘门及七组C回归，另加HTTP/1.1完整链和七项精确尾点摘门。
所有摘门须先严格编译退出0，再由各自指定业务断言退出1；编译失败、无关错误不算通过。
新增C计数须取真实实跑结果，开发证据不能代替正式回执。

同一冻结源码必须完整运行fixed两启动与DHCP六启动，共八次：七次完整内核成功，
一次fixed缺selector在零流量下按原EXTERNAL_NETWORK_REAL_WIRE退出35。
fixed正例以原始大写单尾点raw253执行真实DNS getent及HTTP/1.1 curl，另保留files和literal；
DHCP T2从WWW.BAIDU.COM.到同一raw253长名，保持DNS1→DNS2、旧identity stale和三次DNS。
两处均实际运行双尾点/raw254各getent/curl四个非法命令，要求status2、固定usage、
逐窗口零DNS/TCP；DHCP后台帧允许，不把整个Ethernet窗口误判为应静默。
DNS oracle独立编码精确270字节question和254字节QNAME；完整HTTP请求的Host保留原文。
原UART/backend因果、FIN/ACK收尾、资源回收、持久化、八ELF的16384字节上限全部保留。
DHCP原两项T1必要性启动保持default域名范围，顶层necessity_domain_scope显式记载，
不能伪造旧raw identity，也不把它们说成rootdot故障注入。

正式目标回执为network-rootdot253-mainline-acceptance-2026-12-04.json；仅在native、
fixed和DHCP同源证据、独立子回放、聚合与另进程正式复验全部通过后认领。
私有fixture只监听127.0.0.1，仅精确额外白名单canonical252长名；该流量不是百度或
YouTube公网验收。公网验收连接0、Windows网络配置修改0；所有编译缓存和临时目录
只复用既有D盘network-guest-build-cache，来宾镜像与证据留当前工作树target。
TLS/HTTPS、raw254全链及网络覆盖矩阵内其他未交付能力保持未完成。

## DNS 生产入口完整输出与 status242 旧候选收口（2026-12-04，正式验收门）

继续收取旧 network-user-dns / 3f0c10a 中实际 el_main 的四项输出状态场景。
当前生产入口已有 return output_failed||record_size?242:status;，本批不改生产C，
只补可独立复验的同源必要性证据：完整记录保留80，未终止记录、短写和溢出返回242。
四场景直接调用当前生产el_main，摘掉唯一status242门后必须先严格编译成功，
再仅由指定DNS_ENTRY_ASSERT业务断言退出1；不是在Ring3注入stdout故障。

正式入口 [user_nss_integration.py](../tools/network/user_nss_integration.py) 的 --full
使用fresh target/network-nss-status242-r4与新的
network-user-nss-status242-acceptance-2026-12-04.json，不覆盖历史DNS/NSS正式回执。
必须保留原NSS42项／8控制、完整记录9项／1控制，并新增入口4项／1控制；
v3回执强制两record和两entry运行，独立重建源码、严格命令、指定输出、身份与退出码，
不能用空runs、错误编译器参数、替换exe或无关输出通过。完整源码前后冻结无漂移。

真实集成仍须configured／permission-denied各冷启及同盘再启，共四次完整Ring3启动，
保留所有原内核场景、INTx原始IRQ、精确DNS UDP/TCP wire、原VFS权限、持久化与16KiB
ELF容量门。新增入口异常为native模型，不能借这四启动夸大为wire故障注入。
独立复验只读当前源码与实际证据，不构建、不启动VM、不建编译目录；旧782共享数字
不计作新执行，本批shared_tests_rerun=0。编译缓存及编译临时目录仅复用既有D盘网络缓存，
验收exe、镜像与回执保留在当前worktree的target；私有QEMU hubport无公网验收连接，
不修改Windows网络配置。原两历史JSON字节保持。
单尾根点及raw254全getent/curl链属于下一批，不以本批回执认领；完整网络仍in_progress。

开发修订：r1在首次来宾构建时被原16384字节门拒绝，NSS探针实为16400字节；
该轮未启动VM，也未生成正式通过回执。仅对既有no-unwind探针追加-fomit-frame-pointer的
独立严格编译诊断得到16192字节，未删除功能、改变生产C或提高容量门。r1失败产物
保留，诊断尺寸不冒充正式集成通过。r2原生与四启动已实际通过，子入口退出0；
汇总因16份旧历史摘要对应LF、当前Git检出CRLF而拒绝，正式回执未生成，不能交付。
保留原历史摘要及文件字节，另记实际工作区摘要和明确的LF到CRLF检出身份；只能
精确重建转换，不忽略正文变化。r3因冻结启动与最终停笔同秒发生，已主动停止，
不计正式通过；r4在最终文件停笔后重新冻结，须完整重跑所有原生、控制及四启动。

## TCP Pool 挂接生命周期旧候选收口（2026-12-04，正式验收门）

从已交付的 d4624ea 继续迁移旧 network-ra / d050ba2 的独有测试，不回移旧生产
模块或可见性改动。保留原九项 typed attachment 测试，新增 deferred/suspended
队列与授权、同址恢复后的旧 channel/listener/wire epoch 拒绝、superseded
suspended epoch 原池回收、foreign 拒绝后的合法 retry 四项。测试继续使用原
Service、Runtime、Pool、缓冲与共同预算，不能以重建对象使状态恢复。
其中旧channel/listener在suspend前已release/close，本批不证明活连接迁移。

正式入口为 [tcp_attachment_acceptance.py](../tools/network/tcp_attachment_acceptance.py)。
只有当前完整源码与模块契约冻结、1065个已提交测试身份逐项保留并精确新增4项
（完整1069项、attachment专项13项）、12个机制对照全部先严格编译成功再在指定
exact单测试和业务断言退出101、三项no_std、三个root-library前缀回归、严格
Clippy及格式检查均通过，并实际生成 network-tcp-attachment-mainline-acceptance-2026-12-04.json
且另进程只读复验通过，才认领本批。独立复验须重新生成完整和变异harness摘要、
核对真实Cargo依赖及D盘缓存、完整roster和精确失败门，并拒绝缺项、错误摘要、
编译失败、无关panic及夸大范围等回执篡改。开发quick模式不产生正式回执。

本批只证明 native_tcp_attachment_lifecycle_only，不启动新VM，不借历史netd的
四次启动认领新控制已在Ring3执行。下文旧9项/7对照/861共享数字及其回执保持
原冻结源的历史意义；不机械改写旧集成器的数字或放松原门。本批公网连接0、
Windows网络配置修改0；编译和临时缓存仅复用既有D盘network-guest-build-cache。
TCP6真实接收归属、多队列/SMP网络分工、TLS和完整网络目标仍未由本批完成。

## DHCP applied DNS 接入交互 Shell NSS（2026-12-04，正式验收门）

本批将真实 `/bin/getent`、`/bin/curl` 接入显式只读 selector：`/etc/nss-dns.conf`
只能选择 `fixed` 或 `dhcp IF SLOT`。dispatcher、固定 NSS、DHCP NSS、结果输出及
HTTP 助手分别装载，在同一任务、原 Runtime、原授权和最初 tick+8000 的绝对期限内
exec 接力，保持原 16 KiB ELF、W^X 和无未定义符号门。公共启动卷安装完整 helper
及明确 fixed 配置；历史固定 ELF 构建 API 保持独立，不能用旧 ELF 绕过 dispatcher
回归。输入、环境、selector 及 deadline 在网络副作用前校验，临时 exec AGAIN
沿原期限等待，DNS 失败直接输出原错误而不依赖另一次错误处理 exec。

DHCP-only helper 复用原 NSS 配置读取和 sources 遍历，在实际 DNS source 调用
原 `el_dns_lookup_applied`，每次命令重新取得 applied publication。固定模式仍由
原 resolv.conf 选服务器；DHCP 模式完全不读该文件，也不在失效、权限或查询失败时
退回固定 DNS。新DHCP命令明确使用3次尝试、每次10tick重试窗口，共用原8000tick
绝对期限；旧未交付候选为100tick，不能声称两者重试策略逐项相同。只读 selector
并非 NSS 文件自动发布或配置写入服务。

正式聚合入口为 [dhcp_shell_nss_mainline.py](../tools/network/dhcp_shell_nss_mainline.py)。
只有同一完整源码与契约下的共享/native、真实 fixed dispatcher 和 DHCP 四正两反
来宾全部通过，且正式回执 `network-dhcp-shell-nss-mainline-acceptance-2026-12-04.json`
实际存在、状态为 milestone_passed 并另起进程独立复验通过，才认领本批验收。
native 要求保留 b9d879f 已交付的 1065 个共享测试身份、三个严格 no_std、
严格 Clippy、原固定/selected SDK 回归和先编译后命中指定业务断言的机制摘门。
开发编译、native_development_passed、单场景启动或历史回执都不代替该门。

首轮 native r1 和独立复验通过，但 fixed r1 正例在实际命令成功、完整内核退出33后，
因验收器方向序号生成器的晚绑定错误退出1，未生成正式回执。修正为逐方向立即
保存序号列表，保留原严格请求早于响应判据；CLI README 的旧2322断言数同步纠正
为当前2236。该轮只作诊断，最终交付重新冻结并完整运行 native、fixed 和 DHCP 门，
不得借用 r1 为修正后的完整源码与契约认领通过。

r2 的 native 与 fixed 两启动及各自独立复验通过，但 DHCP 首次 T1 启动在
进入 Shell 前于 `external/mod.rs` 的第二次 socket authorize 返回 Busy 并 panic，
内核退出35，DHCP 0/5，无正式聚合回执。原因是同时启用 renewal 与 TCP recovery
feature 时，初始化分两次安装同一任务的 socket policy；原 Service 正确拒绝再次
扩权。修复须一次原子安装原精确 UDP/TCP PolicySet，保留 query/DHCP 授权和
Service 的 Busy 门，不扩大授权。r2 只作诊断，修复后重新冻结并完整重跑
native、fixed 与 DHCP，不能借用旧源码回执或重试碰绿。

r3 的 native 与 fixed 两启动及独立复验通过，DHCP 首次 T1 已完成租约、
续租、两次 getent 和 curl 的 DNS，但 HTTP 精确返回 Permission10，协调程序
退出217；17个实际网卡/backend帧中没有TCP，完整内核仍退出33。原公共HTTP
镜像请求54000..54015，而DHCP原授权仅54000..54001；Service在开流前正确
拒绝越界候选范围。r3 DHCP 0/5，无正式聚合回执。修复为同源固定可信镜像：
`/lib/net-http` 保留原16端口，`/lib/net-http-dhcp` 仅请求原2端口；DHCP结果
helper只执行后者，不扩大授权，不在Permission后重试较窄范围。新增真实启动
只把窄镜像的编译候选恢复为原16端口，保留其路径、argv门和其他所有编译选项；
须先严格编译成功，再精确得到HTTP Permission10、协调退出217、零TCP和
完整内核退出33。修复后重新冻结并完整重跑，r3证据只保留为历史诊断。

r4 native及另进程独立复验通过（1065共享、3个no_std、7组C原生、7项
机制对照、严格Clippy），但正式来宾尚未启动时，独立审查发现公共dispatcher
把显式无效的STDERR句柄静默回落到stdout。修复须在读取selector或exec前拒绝
空值、零、非数字及u64溢出，并保留未提供stderr时原回落约定；增加四项拒绝
和一项缺省兼容入口场景，实测73场景、33162断言。r4不作为新快照交付证据，
修复后重新冻结并完整运行全套验收。

r5 native及独立复验通过（1065共享、3个no_std、7组C原生、8项机制对照），
fixed两启动及独立复验也通过；但DHCP首次T1在进入Shell前触发原BootArchive的
TooManyFiles，内核退出35。实盘为33个唯一普通文件，原固定32槽正确拒绝；
没有遗留net_renewal可删。正式聚合回执未产生，r5不得作为本批交付。
修复仅调整DHCP专用验收盘：不安装从未执行的宽版/lib/net-http，仍保留其
严格构建、ELF审计及profile/hash证据，由fixed盘真实curl验证宽版；DHCP盘
保留全部原16项内核fixture、窄版HTTP及其余应用/配置，共32项，并显式区分
构建和安装清单。写盘/启动前及独立复验均检查原容量，恢复宽版为33项必须
精确在容量门失败。原BootArchive及16KiB/权限门不变。另将HTTP profile
对照的观测改为finally单次保存，避免独占创建回执路径被重复写入；失败仍留
原始观测。修复后重新冻结r6并完整重跑native、fixed和DHCP，不能拼接r5证据。

r6 native及独立复验、fixed两启动及独立复验通过；DHCP的T1/T2/NAK/expiry
四个正例均完成真实getent/curl、chunked和FIN/ACK，内核退出33。第五个selector
必要性启动也获得预期Permission10、协调退出209、零DNS和完整内核退出33，
但验收器错误地要求启动后的磁盘prefix逐字节等于原盘，因而退出1；第六启动
未执行，DHCP和正式聚合回执均未生成，r6仍不构成交付。独立核对全部差异只在
原16槽swap窗口sector[16,160)、唯一dispatcher归档替换及原journal双bank
窗口[4096,4242)内；swap页和头校验有效，journal payload不变而序列合法推进。
原盘加唯一归档替换仍精确重建记录的启动前整盘SHA，应保留该门。修复须共用
精确源码布局、swap/journal格式与校验、窗口外全字节等值及内存破坏对照，不能
简单忽略整个prefix或持久化区域；修复后重新冻结并完整运行所有同源正式门。


fixed 回归须从公共卷执行真正的 dispatcher：files/literal 命中零发包，
getent 实际固定 DNS 查询，curl 实际解析后执行 HTTP/1.1 chunked；另一启动
删除 selector，原命令必须失败且零网卡帧，并精确命中同一内核原有的晚期真实流量
断言、退出35；该启动是指定失败对照，不计作完整成功启动。DHCP 门的四次完整新启动分别覆盖
T1、T2 换 DNS、NAK 和到期，独立 netd 推进租约，测试协调程序只启动真实命令，
不自己调用 DNS resolver。失效窗口的 getent 必须失败且零 DNS 报文，恢复后的
getent/curl 必须使用当次发布的 DNS；HTTP 验证完整响应、stdout/status、双向 FIN
和最终 ACK。第五次只在 target 编译 dispatcher 摘门副本，须先严格编译成功，
再由实际 getent 失败，不能把编译失败或内核崩溃算作必要性证据。第六次为
上述HTTP可信范围必要性启动。合计fixed两次及DHCP六次，共八次：七次完整
内核退出33（含两个指定应用失败），一次缺selector的指定内核退出35。

本批正式门的八次启动均仅允许使用 QEMU 私有 Ethernet 夹具，宿主监听只绑定 127.0.0.1；
www.baidu.com 和 www.youtube.com 被夹具回答为 10.0.2.80，不是公网验收。
新构建只复用既有 D:/develop/workspace/rust_workspace/elara_os/target/network-guest-build-cache；
Windows 网络配置修改0，网络验收新增公网连接0。TLS/HTTPS、DNSSEC、DNS 的可信随机接线、
DHCP 模式 EDNS/TCP 回退、长期 netd 监督、租约持久化、接口事件、NSS 文件发布、
手工配置和统一回滚仍未由本批交付；完整网络总目标继续 active。

## 用户态 EDNS Ring3 resolver 与流水线真实 wire（2026-12-04，正式验收通过）

用户态 EDNS 增量在 QEMU 双 VirtIO 私有 hub 上完成 resolver 与持久 TCP pipeline 两套真实 Ring3 wire 验收。正式门为[验收脚本](../tools/network/user_edns_ring3_acceptance.py)，分别使用 resolver 与 pipeline 两种模式；每种 API 完成 4 次完整新启动，包含未授权零发包控制及允许场景。Resolver 实际发送带 OPT 的 DNS UDP 查询，并在 TC 响应后通过 TCP/53 完整读取大于 512 字节的 EDNS 响应；pipeline 在同一条 TCP 连接上验证五个连续查询、响应流以及连接复用。主机只用绑定 127.0.0.1 的私有 fixture，QEMU 使用 -nic none 与 hubport 互连；请求中的 www.baidu.com、www.youtube.com 由 fixture 回答，不构成公网 DNS 验收。

最终原始回执为[resolver](network-user-edns-ring3-resolver-acceptance-2026-12-04.json)和[pipeline](network-user-edns-ring3-pipeline-acceptance-2026-12-04.json)，独立复验通过，状态均为 milestone_passed、fresh_boots=4、host_network_modified=false、new_public_connections=0、private_fixture_only=true。构建使用既有 D:/develop/workspace/rust_workspace/elara_os/target/network-guest-build-cache。本批只证明 EDNS 查询生成、解析与用户态 resolver/pipeline 的 wire 行为；dnssec_validated=false，不证明 DNSSEC 验签、系统可信熵接线、DHCP DNS 自动装入/NSS 更新、公网解析或完整网络子系统。

复验命令：

~~~powershell
python -X utf8 -B -u tools/network/user_edns_ring3_acceptance.py --verify-receipt docs/network-user-edns-ring3-resolver-acceptance-2026-12-04.json
python -X utf8 -B -u tools/network/user_edns_ring3_acceptance.py --verify-receipt docs/network-user-edns-ring3-pipeline-acceptance-2026-12-04.json
~~~

## 用户态可信熵种子服务（2026-12-04，正式验收通过）

本增量在 `src/entropy/` 实现有界种子读取策略，在独立 baremetal 设备层检查 CPU RDSEED 能力，并通过 syscall 50 向显式授权的 Ring3 capability 提供种子包。默认未批准；CPUID 只证明指令可用，不证明物理或虚拟化来源的熵质量。成功读取以 `WordResult::Ready` 表示，暂时无样本以 `WordResult::Retry` 表示，硬件不支持和读取耗尽使用独立错误；不以时钟、PID、RDRAND 或固定值降级。部分读取、后端短成功和错误不得向用户发布部分种子。

正式验收入口为 [可信熵验收器](../tools/network/entropy_acceptance.py)：native 层检查完整具名测试、严格 no_std/Clippy、SDK、旧 Runtime 兼容及指定摘门失败对照；Ring3 层用 QEMU `-net none` 完整启动四次，覆盖未授权、`rdseed=off`、取得真实硬件 word 后注入部分失败，以及批准后成功读取。只有 `ring3.json` 状态为 `milestone_passed`，且独立 `verify`、`tamper` 复验通过，才可把本增量标为已交付。新构建复用 `D:/develop/workspace/rust_workspace/elara_os/target/network-guest-build-cache`，不创建另一套构建缓存。QEMU 不接入 TAP/NIC；Windows 网络配置修改和新增公网连接均为 0。该能力不证明物理熵强度、TLS/HTTPS、通用系统 CSPRNG 或完整网络子系统。

最终同源 native 门通过1065项共享测试、15项熵专项、6个编译后指定业务失败对照、严格 no_std/Clippy/SDK 与旧 Runtime 兼容检查；Ring3 门在 QEMU `-net none` 下四次完整启动，覆盖未授权、`rdseed=off`、取得真实硬件 word 后注入部分失败，以及批准后成功读取。native 独立 verify、Ring3 独立 verify 与11项篡改拒绝复验均通过。正式原始回执及复验记录为 [native 回执](network-entropy-acceptance-2026-12-04-native.json)、[Ring3 回执](network-entropy-acceptance-2026-12-04-ring3.json)、[native verify](network-entropy-acceptance-2026-12-04-native-verify.json)、[Ring3 verify](network-entropy-acceptance-2026-12-04-ring3-verify.json) 和 [Ring3 tamper](network-entropy-acceptance-2026-12-04-ring3-tamper.json)。

## HTTP/1.1 与同次启动有界连续访问集成（2026-12-04，正式验收门）

本批把零分配 HTTP/1.1 增量解码、原任务 exec 助手和有界 TCP 源端口选择一起收口。同源正式回执 [network-http-tcp-ports-mainline-acceptance-2026-12-04-r2.json](network-http-tcp-ports-mainline-acceptance-2026-12-04-r2.json) 及另起进程独立复验通过：1050项共享测试、16项共享必要性反例、24项HTTP原生对照、3项no_std和11次完整来宾启动；同次启动连续请求3次。Windows网络配置修改0，公网连接0。合入与双远端交付记录见[接续账本](network-resume.md)。本批不等同整个网络子系统完成。原已交付 TCP4 DHCP 恢复、接收归属、NSS 选择及 EDNS 证据继续保留。

用户输入 `/bin/curl --http1.1 http://www.baidu.com/chunked` 显式选择新协议，默认仍发送 HTTP/1.0。前端沿原 VFS/NSS 配置解析，再 exec `/lib/net-http`，复用同一 Runtime、权限、预算及最初绝对 deadline。独立助手保持原 16 KiB ELF、W^X、无未定义符号门；环境或参数不会授予新网络权限。实现入口见[HTTP SDK](../src/user_runtime/sdk/net/http/README.md)、[助手](../src/user_runtime/apps/net_http/README.md)和[端口 SDK](../src/user_runtime/sdk/net/ports/README.md)。

新状态机支持单 Content-Length、EOF 和单一 chunked，任意切片解码并拒绝 TE+CL、重复 framing、坏 CRLF、溢出、截断与超限。成功路径须在同一绝对期限内 shutdown-write、读到 EOF、确认本端 FIN 被确认，再关闭本地句柄，才发布完整长度；额外响应字节不被吞掉。失败仍区分传输错误、close 错误及保留的未关闭句柄。原显式 HTTP/1.0 SDK 保持原接口，新助手的默认 HTTP/1.0 和显式 HTTP/1.1 共用有界传输收尾。

关闭诊断实测为 syscall49 op5 返回 `EL_TCP_CLOSED_UNCONFIRMED(2)`，本地 close=0，HTTP transfer=8；不是 shutdown、receive 或本地句柄 close 失败。根因是对端先 FIN 后，原引擎在有效最终 ACK 上从 LastAck 直接进入 Closed，旧查询丢失 FIN 确认证据。当前修正只在单次 ingress 前后绑定原 descriptor、generation 和双方完整 tuple，保存原 smoltcp 0.14 接受非RST ACK并完成 LastAck→Closed 的证明；证明随原 entry 保留至释放，新代际重置。定时维护、RST|ACK、重复/超前/窗外/兄弟连接 ACK 和普通 Closed 均不能建立证明，原队列/延迟ACK/失效/回收门保留。四个新增真实引擎守卫及四个严格编译后指定业务失败反例进入共享验收；既有 IPv6/ABI 的已确认正常关闭断言同步为 FinAcknowledged，未知关闭仍保持 ClosedUnconfirmed。正式共享门要求1050项唯一身份、保留原1027项、16个必要性反例和3个no_std，不把先前1046/12开发回执当作新源证据。

syscall49 op12 接受最多32个显式候选，原 Service/Pool 在同一完整 TCP Policy 内选择未使用端口，原用户拷贝、ServiceKey/实例代际、IoShaper、dup/fork/exec/exit 和 IPv4 家族退休恢复门均保留。普通可信 Shell/helper 的范围唯一来自 Rust `CLI_TCP_PORTS=[54000,54015]`；单端口与无权限图像保留为必要性控制。关闭不清除原传输实例的端口历史，因此累计至多16个不同源端口，耗尽返回独立 typed Exhausted；这不是 TIME-WAIT 安全重用或无限期连续联网。参数不能扩大授权，不允许回退显式旧 open 规避耗尽。

正式验收入口分别为[完整共享与原生反例](../tools/network/tcp_http_ports_shared.py)、[HTTP 原生](../tools/network/user_http11_acceptance.py)、[HTTP 来宾](../tools/network/user_http11_ring3_acceptance.py)、[连续请求原生](../tools/network/tcp_ports_acceptance.py)、[同次启动连续请求来宾](../tools/network/tcp_ports_ring3_acceptance.py)。五层必须绑定相同完整 Rust/C/H/测试/工具源码；保留已交付1027项共享身份、三个 no_std、严格 Clippy 和原 TCP 退休反例。HTTP 来宾覆盖六个允许/错误请求及两个拒绝图像，连续请求来宾另覆盖普通区间、窄区间耗尽和无授权。成功 HTTP 流须核对双方 FIN、双方确认、最终纯 ACK、无 RST；反例保持原帧长度和费用总量并重算校验和，避免只因日志或 checksum 损坏误报有效。

全部新来宾只把 `www.baidu.com` 映射为 QEMU 私有 `10.0.2.100`，使用独立 Ethernet socket backend；[私有对端](../tools/network/http_ethernet_fixture.py)只绑定127.0.0.1，逐方向与真实 NIC 帧核对，不是百度公网验收。生产时钟、原8000tick HTTP期限、原180秒QEMU watchdog、ELF/缓冲容量和全部原内核门不放宽。Windows网络配置修改0，新增公网连接0。TLS/HTTPS、重定向跟随、压缩、keep-alive、chunk extension、非空trailer、DHCP DNS HTTP端到端及长期端口安全回收仍未交付，完整网络总目标继续推进。

修订记录：旧HTTP候选逐请求新启动且固定54000，成功wire没有双方FIN；不能用旧回执宣称连续命令或完整关闭。当前批次为这些缺口增加真实生产收尾和独立门；guestfwd 的字符流 EOF 不能替代线上的 FIN，改用私有 Ethernet 对端直接交换并验证 TCP 帧。r3八启动的最终无授权判据误沿用旧默认HTTP错误8，实际两协议共用有界助手均精确返回Permission10；缺助手才是exec IO8。已按生产SDK门修正精确错误码，并对两种拒绝各加入错误码/退出状态篡改对照，保留零NIC帧要求；不改生产错误映射或权限门。旧失败记录保留为开发诊断，只有最新冻结源码完整通过才交付。

## TCP4 DHCP 强制失效后的原池退休与恢复（2026-12-04）

本里程碑的交付判据是[同源正式回执](network-tcp-dhcp-recovery-mainline-acceptance-2026-12-04.json)的 `milestone_passed`；[汇总和只读复验入口](../tools/network/tcp_dhcp_recovery_mainline.py)同时核对原生与真实来宾的完整源码身份，不能借用之前 DNS UDP 的五启动回执认领 TCP 恢复。

生产实现为 IPv4 TCP 增加独立的完整接口、家族代际、源地址和前缀绑定。NAK、到期或 Stop 强制失效后，普通旧连接在协议轮询前即不可读写；原 Pool 在 timer/ingress 前退休旧 IPv4 descriptor、暂存输出和 listener backlog。原 SocketSet、Runtime、ServiceKey、端口历史及调用者缓冲继续使用，accepted stream 的用户引用保留到最后一次显式关闭。只有原 Pool 已清空活动 IPv4 descriptor、IPv4 暂存帧和 IPv4 listener，核心才消费其精确 lease/家族代际的私有退休证明，允许已探测候选租约应用；同址重获不会复活旧句柄。实现与边界见[TCP4 退休模块](../src/network/tcp/ipv4/README.md)。

原生交付门要求1027项唯一共享测试通过，保留全部1017项已交付身份、精确新增10项，3个严格no_std、全目标Clippy、格式和8个先严格编译后指定业务失败对照（6个新增机制及2个原IPv6退休兼容门）。进程内真实双栈用例检查原IPv6连接贯穿IPv4失效及恢复后继续双向二进制通信，并检查监听backlog、accepted缓冲、多引用最后close、代际耗尽和foreign/LinkDown错误。真实来宾使用[独立Ring3探针](../src/user_runtime/apps/net_tcp_recovery/mod.c)、原独立netd与原VirtIO接线；原deferred Pool仅首次租约应用后附着一次，之后禁止重建Pool/Service/Runtime。四次完整原双核内核分别覆盖NAK同址、NAK换址、到期同址、到期换址：旧TCP先实际握手和双向payload，失效及恢复后旧send/receive/shutdown/quiescence均BadHandle（原TCP用户ABI失效句柄错误；旧DNS身份仍Stale），新TCP实际握手、双向payload、双向FIN及最终ACK。

第五次真实必要性控制只在target私有候选源码摘掉“完成原池家族退休后允许DHCP再应用”的豁免；必须先严格构建成功，再由原应用绝对期限精确返回206，Shell返回206，而独立netd仍按2300tick停止、完整内核仍exit33。编译失败、内核panic或任意其他应用失败都不能算必要性通过。独立判据逐方向核对原NIC与backend的Ethernet字节及TCP/DHCP校验和、seq/ack、源地址和时序；包括把真实旧TCP数据帧放到恢复后仍必须拒绝的有效checksum反例。

本批全部流量只在QEMU socket backend和127.0.0.1私有夹具之间，公网连接0、Windows网络配置修改0。10/40秒租约由真实wire提供，生产时钟、重试参数、16KiB ELF容量、预算及原完整内核门保持。真实IPv6 sibling尚未由本批Ring3门证明，保留上述native证据等级；不外推公网、TLS/HTTPS、独立服务监督、租约持久化或完整网络子系统完成。普通有效租约的主动换址仍保留原TransportInUse门，强制丢失前已经挂起的旧Pool仍返回ConfigurationLost。

修订：此前“TCP4丢失后必须整体销毁共享池才能恢复”的活动池限制由本批精确家族退休替代；此前DNS UDP续期验收的历史范围不改判。正式回执只有在同源原生、四正一反来宾及独立重放全部通过后才生成。判据修订：首轮来宾完整内核33但探针219，原因是误把TCP原BadHandle契约套成DNS/UDP的Stale；该轮不计成功。后续按原Service和syscall门核对四个TCP调用均BadHandle，不更改生产错误语义。逐文件复审另发现旧退休验收有2个反例定位仍依赖旧backend赋值或listener连续文本；仅更新实际生产门的定位，原破坏机制、业务断言和失败码保持，正式验收将这两门加入完整shared严格反例。首批四正一反来宾已跑通，但在这次工具修订后保留为诊断记录，最终重新冻结执行整套验收。

## TCP4/UDP6 接收任务归属已交付（2026-12-03，12-04同步账本）

提交 `b604332efdadde17bd5269f1ae11c280365fbe77` 已合入 main 并分别推送 Gitee/GitHub，两个远端 main 已用 ls-remote 核对。正式[同源回执](network-rx-mainline-acceptance-2026-12-03.json)记录1017项唯一共享测试、3项no_std、严格格式/Clippy、5项原生指定失败、10次完整成功启动及2次指定硬件失败，独立只读重放通过。能力限 established TCP4 合法数据/纯ACK，以及 connected、未分片、精确peer UDP6，按活跃可读socket引用的TaskKey计实际接收wire费用；额度不足保留原帧等待，控制/不确定来源仍由接口worker承担。

本历史批不含 TCP6；当前 TCP6 Established data/纯ACK 增量及正式验收边界见顶部 2026-12-05 节。Echo、TCP其他状态、分片重组成本及多队列/SMP接收分工仍未完成，不将本批外推为全部接收归属。三棵已交付旧RX worktree及Git登记已经清理；当前新批不得借用这份历史回执认领新的源码快照。修订：覆盖矩阵中原“TCP/IPv6归属待接”现按上述限定范围更新。

## netd 真实 T1/T2、NAK/到期与 DNS UDP 恢复验收（2026-12-03）

当前同源正式验收已通过：[回执](network-netd-renewal-mainline-acceptance-2026-12-04.json)冻结 `b604332efdadde17bd5269f1ae11c280365fbe77` 基线上的本次源码，记录1017项原共享测试、3项no_std、严格格式/Clippy、4个真实租约生命周期成功启动及1个真实必要性失败对照。完整入口为[netd_renewal_mainline.py](../tools/network/netd_renewal_mainline.py)；历史独立worktree回执只作其原源码的证据，不替代当前回执。


新增 [Ring3 租约探针](../src/user_runtime/apps/net_renewal/README.md) 与[完整验收入口](../tools/network/netd_renewal_acceptance.py)。探针从原 Shell 启动真正的独立 `netd --for-ticks 2300`，自己不推进 DHCP。四个完整原内核场景分别检查 T1 单播续租、T2 广播重绑定并更换服务器/DNS、NAK 撤销后重新获取、原租约到期后重新获取。初次解析 `www.baidu.com`，保留旧 applied-DNS 身份及 UDP53001 绑定，配置变化后要求旧身份 Stale、旧发送 EL_STALE、旧绑定闭合/退休，再用当前 DNS 解析 `www.youtube.com`；NAK/到期必须先实际见到 Unavailable 和对应损失原因。

所有报文均在 QEMU 私有 Ethernet socket backend 与 `127.0.0.1` 夹具之间。域名回答明确为夹具 `10.0.2.80`，新增公网连接0、Windows网络配置修改0。实际10秒租约、3秒T1、6秒T2及后续40秒租约由wire提供，原生产时钟、重试/到期参数、Runtime预算和16KiB用户ELF门保持原约束。独立wire判据逐方向核对backend与原NIC字节，并执行35项含有效checksum的记录篡改拒绝；原完整21个内核场景、双核、IRQ、DMA、内存、Shell和数据卷门仍必须通过。

第五次真实必要性控制仅在target私有ELF中省略netd Bound Poll；必须出现实际租约到期、应用/Shell精确返回215，而原netd仍按原2300tick停止、原完整内核exit33。正式五启动记录仅在全部条件通过后生成，使用[独立证据工具](../tools/network/netd_renewal_evidence.py)重放原始记录并实际导出、重新导入后再重放；Windows网络配置修改和公网连接均为0。此里程碑结论限于上述DNS UDP租约生命周期，不代表IPv4 TCP丢失后的连接退休/恢复、独立服务监督、租约落盘、文件NSS自动发布、长时间常驻或HTTPS已经完成。

此增量只补真实受控租约生命周期及DNS UDP撤销/恢复。IPv4 TCP旧连接的家族级退休与同址/换址恢复、独立服务监督、租约落盘、文件NSS自动发布、长时间常驻运行及HTTPS仍需各自验收；本批不创建TCP池，不以UDP证据宣称TCP恢复。

## ICMPv4 ping 与 DHCP Echo 生命周期集成（2026-12-03）

本批从已双推的660c670接入[Echo模块](../src/network_runtime/sockets/echo/README.md)：独立授权、syscall49、真实ping ELF与applied DHCP lease锁存撤销，覆盖Stop后同址重得、同址续租、NAK/到期和旧排队请求。能力保留每接口一个live Echo capability、一次一个请求、IPv4、-c 1以及启动内identifier不复用的65535次上限。

同源入口[ping_mainline_integration.py](../tools/network/ping_mainline_integration.py)重新运行SDK12/CLI26场景、4个编译成功后指定业务失败对照、原993加新增9项的精确1002共享身份、no_std、全目标Clippy，以及允许/拒绝各两次完整Ring3启动。单一可变构建缓存可显式放在D盘项目target；每次执行的ELF、内核、磁盘和即时原始观察分别保存，不把可变缓存当验收产物。正式状态以[本批回执](network-ping-mainline-acceptance-2026-12-03.json)及独立复验为准，回执不存在时不认领交付。

命令为 python -X utf8 -B -u tools/network/ping_mainline_integration.py --build-cache D:/develop/workspace/rust_workspace/elara_os/target/network-guest-build-cache；独立重放使用 --verify-receipt docs/network-ping-mainline-acceptance-2026-12-03.json。静态地址10.0.2.15到QEMU内部网关10.0.2.2的8次Echo不证明公网ICMP或Ring3 DHCP后ping；ICMP逐socket接收计费、IPv6 ping、TLS及完整网络仍未验收。Windows网络配置修改0。

## 外部网卡发送历史耗尽时保留原帧等待（2026-12-03）

本批从已交付的 `aafa173` 接入发送预检背压修正：外部网卡服务遇到 `SentHistoryFull` 或 `BudgetExhausted` 时保留原发送帧，结束本轮发送并等待后续正常轮询。原 Service/Session 的提交、共享 Runtime 收费和帧归属门继续负责实际发送，不清空历史、不扩充 32 槽或 30 秒保留时间，也不延长用户请求期限。加强原生守卫，核对到期前后完整帧逐字一致、失败前零费用、成功仅提交和收费一次。

同源入口为 [backpressure_integration.py](../tools/network/backpressure_integration.py)，正式交付以[集成回执](network-backpressure-acceptance-2026-12-03.json)及独立复验为准；回执不存在或未通过时不认领完成。命令 `python -X utf8 -B -u tools/network/backpressure_integration.py` 运行原 CLI/NSS、selected NSS、EDNS 原生及容量门、全部原 993 唯一共享测试、no_std、严格 Clippy、摘掉生产等待分支的真实内核失败对照、慢响应正例和 selected DHCP NSS 两次回归。另起进程复验使用 `python -X utf8 -B -u tools/network/backpressure_integration.py --verify-receipt docs/network-backpressure-acceptance-2026-12-03.json`。

首轮集成在 993 共享、no_std 和 Clippy 通过后，实际固定 NSS CLI 链接为 16392 字节，原 16384 字节门拒绝，尚未进入来宾。内部 NSS 适配器改为各解析器专用参数的联合存储，EDNS 和 selected 回调不再同时占位；原严格链接参数及所有功能保留，独立试链接为 16384 字节。正式链另外只替换回原 NSS 存储布局、保留其余实际 CLI 源和所有链接参数，要求编译成功后仍被原 ELF 容量门拒绝；不是扩装载限制或手工裁剪映像。失败原始产物保留于 `target/network-backpressure-mainline-r1/`，新同源完整验收另用 r2。

第二轮实际通过原 CLI/NSS 79 场景及11反例、selected 81 场景及4反例，原布局16392字节的严格容量失败也重现。EDNS 的60场景通过，但其 dispatch 反例仍按旧位置初始化串定位，因此在产生该指定反例前拒绝，本轮无来宾和正式通过回执。现在直接定位 `.resolve` 的具名函数门，仍摘掉同一 EDNS 分派，原“实际OPT查询”业务断言不改；第三轮完整链使用 r3，所有新正式证据以最终源码为准。

第三轮已完成 993 共享、严格构建、全部原生门和四次实际来宾执行：背压摘门 exit35、背压正例及 selected 两次均 exit33。最终聚合审计错误读取反例构建记录中不存在的 features 字段，exit1，无正式成功回执。校验改为分别核对实际 build/Clippy 命令中的唯一 --features 与原 feature 值；已独立复验保存的两背压来宾，并拒绝四项实际构建 feature 篡改，回放只允许校验器这一项源差异且新启动数0。生产源码未变，第四轮使用 r4 从最终校验源重跑完整链，不将第三轮退出1报告为正式通过。

计划记录四次实际来宾执行，其中一次是指定失败对照、三次是完整成功启动，不将失败启动算作完整通过。慢响应继续保留原始 HTTP 绝对期限，到期必须返回超时且不输出部分正文；本批不证明慢响应下载成功、零丢包或公网源站。fixture 仅将 `www.baidu.com` 指向 QEMU 私有 guestfwd，宿主 socket 仅用于 loopback UART 和私有服务器；Windows 网络配置修改0。原 DHCP/NSS 正式回执保持原字节，完整网络及用户态 NET 目标仍未完成。

## 显式 DHCP DNS 与原 NSS 来源顺序集成（2026-12-03）

在 `feb85283b10d85c96fda9adbcf9d597f5ea2070f` 主线上接入 [selected NSS](../src/user_runtime/sdk/net/nss/selected/README.md)。Elara 只读启动卷必须在 `/etc/nss-dns.conf` 明确选择 `fixed` 或 `dhcp 1 0`；没有默认服务器、隐式 slot 或失败后固定 DNS 回退。名称校验、`hosts: files dns` 等来源顺序、VFS 读取权限和绝对期限继续复用原 NSS，DHCP 查询复用原 applied publication 与 bound UDP resolver。配置停用、授权失效、关闭失败等不会被误报成可继续下个来源的 DNS 无地址。

本批统一入口是 [nss_selected_integration.py](../tools/network/nss_selected_integration.py)，正式状态以[同源集成回执](network-nss-selected-acceptance-2026-12-03.json)及独立复验为准；回执不存在或未通过时不认领主线交付。入口重新运行完整共享测试身份、no_std/严格 Clippy、81 场景/2093 检查及 4 个 selected 生产摘门，保留原固定 NSS 42 场景/8 摘门、记录边界 9 场景/1 摘门以及 EDNS NSS 60 场景/1269 检查与 33 个原生反例。原 bound resolver 的 58 场景属于 selected 的内嵌回归，不将它们再次相加。

~~~powershell
python -X utf8 -B -u tools/network/nss_selected_integration.py
python -X utf8 -B -u tools/network/nss_selected_integration.py --verify-receipt docs/network-nss-selected-acceptance-2026-12-03.json
~~~

整机部分包括原固定 NSS 允许/拒绝两镜像各初启及重启共四次，以及 DHCP selected 专用 worker 两次独立新盘完整启动，总计六次。它保留完整 Ring3/Shell/双核/IRQ/块设备/CPU 上下文和 DMA 清退门；selected 原始观察在每次 VM 返回后立即保存，独立重放实际 DHCP DORA、所发布 DNS 的 A 查询、结果归属及 Stop 后零发送。selected 的固定 resolv.conf 故意无权限且格式非法，用于证明 DHCP 模式不借固定文件出网。原 NSS 四启动仍单独证明原固定配置和跨重启持久卷行为。

本批只是用户库和专用 DHCP worker 接线，尚不是交互 `getent/curl` 的 DHCP 选择、NSS 自动重载、独立 netd 监督、混合模式单 ELF、DHCP 选择下的 EDNS/TCP 回退、DNSSEC 或 TLS/HTTPS。DNS 事务使用 `www.baidu.com`，回答可能是特殊用途地址，不证明公网源站直达。全部网络只经 QEMU 私有 hub/user 后端和 loopback UART 控制，不修改 Windows 网卡、DNS、路由、防火墙、代理、服务或驱动配置。历史正式 JSON 保持原字节；完整网络总目标仍未完成。

## 较新 DHCP/RX 主线上的 IPv6 核心集成验收（2026-12-03）

本轮从 `f445ae95edfcc12db4eadfa433525d3cfac13aaf` 接入下述已冻结的显式 RA/RS/SLAAC、三地址 TCP 和精确地址退休增量，保留 DHCP DNS 的原子绑定、发送撤销门及 UDP4 接收任务归属。原 `f450591` 开发回执只证明自己的源码快照；较新主线是否通过，以[同源集成复核记录](network-ipv6-mainline-verification-2026-12-03.json)的状态和独立复验为准，文件尚未生成时不认领本轮验收或交付。

统一入口为 [ipv6_mainline_acceptance.py](../tools/network/ipv6_mainline_acceptance.py)。先分别运行完整核心及 Service 退休验收，再由统一入口核对原 RA 与较新 DHCP/RX 的测试身份并集、所有必要性反例、no_std/Clippy 和实际裸机 ELF 构建；最后重新执行 UDP4 RX 两次私有 hub 启动和 DHCP DNS 的 INTx/MSI-X 两次完整启动。原历史 JSON 保持原字节，完整命令、原始输出和每份源码身份随新复核记录保留。

~~~powershell
python -X utf8 -B -u tools/network/slaac_tcp_acceptance.py --receipt target/network-ra-integrated-r3/slaac-tcp.json
python -X utf8 -B -u tools/network/tcp_retirement_acceptance.py --receipt target/network-ra-integrated-r3/retirement.json
python -X utf8 -B -u tools/network/ipv6_mainline_acceptance.py
python -X utf8 -B -u tools/network/ipv6_mainline_acceptance.py --verify-receipt docs/network-ipv6-mainline-verification-2026-12-03.json
~~~

四次整机启动只回归既有 IPv4 接线，不能当作自主 IPv6 的 Ring3 ABI、网卡执行或公网证明；默认开机 IPv6 策略、完整 NUD/MLD 和可信熵仍未交付。宿主 socket 用于 UART loopback 控制和 QEMU user 后端连接，不修改 Windows 网络配置。

集成修订：原 RX 预分类接口仅在整个 Runtime crate 中被引用，严格独立网络库构建会报未使用私有接口。本轮将原只读提示方法公开给独立核心调用者，不改变解析/过滤判据；它不授予 Runtime 权限、不消耗帧或预算，实际 ingest 仍重走原授权和计费门。生产 `-D warnings` 保持。

第二轮严格 listener6 裸机构建发现 RX 探针专用导入和费用变量在非 RX feature 下未被使用；仅把专用导入限定到原 feature，并在非 RX 分支显式忽略已处理的费用字段，RX 的归属和费用断言保持。核心入口现先执行设备及用户 ELF 的严格构建，再执行全部核心/反例；同时冻结 src/tests/tools 的实际构建输入，避免只记录网络目录却遗漏探针与构建辅助来源。失败批次不计为通过，第三轮从最终同源源码重新验收。

## IPv4 connected UDP 接收 Socket/任务归属（2026-12-03）

新增接收方向的精确归属：只读预分类与实际UDP入队共用同一核心解析，验证完整InterfaceId、SocketId、地址/端口、校验和、过滤和当前读取权限。合法可读引用优先归属创建者，创建者无可读引用时选择活跃继承进程；外来peer、ARP/控制报文及不确定归属保留接口worker。write-only句柄不提供接收任务身份。沿原Runtime/IoShaper按实际帧字节预留，预算耗尽返回Wait、原帧不消费，补充预算后重试原帧。

接收入口继续保留DHCP DNS的egress_gate和refresh_dns_publications；归属调整不绕过配置撤销。只覆盖未分片IPv4 connected UDP，TCP、IPv6、分片重组成本和多队列/SMP网络调度仍待分别接入。

同源入口为[rx_owner_integration.py](../tools/network/rx_owner_integration.py)，最终状态以[独立集成回执](network-rx-owner-acceptance-2026-12-03.json)及只读复验为准。它执行完整共享harness、no_std、严格Clippy、三项先编译成功再命中指定业务断言的摘门，以及同一镜像初启/重启两次完整双核Ring3。独立wire oracle逐帧核对8帧636字节：creator258、inherited198、control180，其中外来peer60字节不归受害socket；验证真实Wait/唯一Retry及引用清零。旧分支结果不冒充当前DHCP主线同源结果。

~~~powershell
python -X utf8 -B -u tools/network/rx_owner_integration.py
python -X utf8 -B -u tools/network/rx_owner_integration.py --verify-receipt docs/network-rx-owner-acceptance-2026-12-03.json
~~~

本批只使用QEMU私有hubport，不接公网。宿主loopback socket仅用于UART控制；不修改Windows网络配置。修订说明：上批冻结正文“不创建宿主socket”的表述已就地改正；旧DHCP正式JSON的scope_clarification保留了真实UART/QEMU范围，不把旧计数理解为所有宿主socket数量。

## DHCP DNS 与实际 UDP socket 原子绑定（2026-12-03）

在 TCP 生命周期与 Shell/NSS 已合主线的基础上，新增 [DNS-bound UDP 模块](../src/network_runtime/sockets/dns_binding/README.md)。syscall49 op10 同时核对独立 query grant、UDP Policy、完整 InterfaceId、精确 applied publication 和明确选择的 DNS slot；op11 暴露原绑定及锁存的撤销状态。读取快照不再冒充发包授权。原 UDP send/receive、普通/owned/fair egress 都复核该绑定；配置撤回后沿原 close_udp 清退未 handoff 的本 socket 队列，保留其他队列及原 Runtime/IoShaper 费用。已经交给设备的帧不能撤回。

用户态适配器在交付地址前检查仍存活的绑定，再关闭 socket；关闭后只复核原 publication 与绝对 deadline，不再查询已销毁句柄。关闭失败保留原因并阻止交付地址。原生 runner 包含 58 场景/1076 检查、6 项真实 Service/Runtime 绑定测试、原 SDK 与 8192 异常输入回归，以及 17 项严格编译后必须失败的摘门对照。

统一入口为 [dhcp_dns_integration.py](../tools/network/dhcp_dns_integration.py)，实际完成状态以 [同源集成回执](network-dhcp-dns-binding-acceptance-2026-12-03.json) 的 status 与独立复验为准。它在当前主线重新执行原生/全部共享测试、no_std/Clippy，并分别以 INTx/MSI-X 启动完整双核 Ring3 来宾：从无地址启动，经 DHCP DORA 获取配置，实际向所发布 DNS 查询 www.baidu.com，Stop 后旧 send 必须 Stale，最后 close 后 status 必须 BadHandle。独立报文 oracle 核对 DHCP、DNS、撤销窗口，并拒绝三个校验和有效的旧请求插帧反例。旧分支回执不冒充本次同源重跑。

~~~powershell
python -X utf8 -B -u tools/network/dhcp_dns_integration.py
python -X utf8 -B -u tools/network/dhcp_dns_integration.py --verify-receipt docs/network-dhcp-dns-binding-acceptance-2026-12-03.json
~~~

本增量不等于系统 NSS 自动装入、DHCP 后 HTTP/HTTPS、长期租约续租、物理网卡或网络整体完成。固定配置 Shell/NSS 仍由下节自己的历史回执界定。QEMU 只使用进程内 user 后端，宿主 socket 用于 UART 控制及 QEMU user 后端，不修改 Windows 网络配置。
## 受限 IPv6 显式自动配置核心集成（2026-12-03，开发验收通过）

本批以 `f450591` 为基线，精准接入六个历史 RA/RS/SLAAC/地址撤销增量，保留主线 DHCP、TCP 空闲池生命周期、Shell 和 DNS 接线。入口为[RA 路由](../src/network/ipv6/ra/mod.rs)、[RS 驱动](../src/network/engine/ipv6_rs/mod.rs)、[地址身份](../src/network/ipv6/addressing/mod.rs)、[显式数据激活](../src/network/engine/ipv6_addressing/data.rs)、[TCP 地址接线](../src/network/tcp/ipv6/mod.rs)和[用户描述收尾契约](../src/network_runtime/sockets/retirement/README.md)。

RA 必须由可信内核显式启用，依赖既有静态控制地址；最多保留 2 个学习路由器和 4 个 on-link 前缀，仍沿原 8 槽邻居缓存及 4 槽报文队列。RS 最多 3 次真实提交，背压/过滤丢弃不冒充发送成功；时间由原调用者推进，不创建隐藏时钟、线程或第二 Runtime。单个 SLAAC 候选由调用者提供 IID 和初始 DAD 延迟，分别核对 preferred/valid 寿命、候选 DAD、寿命缩减保护及完整 `AddressId6`；候选获取与数据使用之间另有显式激活门。

原 IPv4、静态 IPv6 和一个已激活自主 IPv6 地址可在原 TCP 池中持久同驻。UDP/TCP 绑定保留精确地址代际；deprecated 但 valid 的旧绑定可以继续传输，新连接不继承旧地址选择。有效期到期、策略撤销或链路重验后，旧帧和旧连接不能因地址字节相同而复活。Service 在原 Pool 轮询之前识别精确 IPv6 地址撤销；listener 只回收未 accept 的子连接，已接受流及 dup/fork 引用继续持有原缓冲，最后 close 才释放。本批不把 foreign/stale 后端错误吞成正常退休，也不实现 DHCP IPv4 强制失效后的家族级退休。

[核心验收入口](../tools/network/slaac_tcp_acceptance.py)实际通过 435 项独立核心测试（其中自主 TCP 专项 12 项）、80 项机制摘门及 1 项官方 cap-2 容量对照；[退休验收入口](../tools/network/tcp_retirement_acceptance.py)复用的共享 harness 实际通过 986 项唯一身份（其中退休专项 13 项），另有 11 项退休摘门。各反例都先严格编译成功，再由指定业务断言恰好 0 passed/1 failed、exit 101；编译失败和超时不计通过。最终测试入口修复后的根库 network/user_runtime 回归分别为 589/243 项，和共享集合有重叠，不累加为不同测试。两套实际裸机 ELF、用户 fixture 的构建/Clippy、根库 all-target Clippy、no_std、33 个 Rust 文件局部格式和 7 个 Python 文件编译均通过；原始命令、输出、身份及源码哈希见[聚合开发回执](network-ipv6-autoconfig-acceptance-2026-12-03.json)。

资源分两种口径：整批相对 `f450591`，`Network` 为 144504→146616 字节（+2112），`network::tcp::Service` 为 16904→17144（+240），`network::tcp::channels::Pool` 为 18576→19040（+464）。这些类型存在嵌套，不能直接相加，也不是整个内核的运行内存总量。另以相同集成源码、仅切换官方 cap-2/cap-3 依赖及对应编译期容量断言做成对对照：第三 CIDR 槽令 Interface/TCP Service/Pool 各 +16 字节，Network、512 字节 SocketStorage、4 个连接和原报文队列上限不变；不能把该槽位对照说成整批 RA 零增长。

本批只有进程内报文交换及裸机构建证据：自主地址 Ring3 ABI、真实 NIC 执行、公网 IPv6、开机默认自动 IPv6 联网、完整 NUD/MLD、隐私地址、可信 IID/ISN 熵与 SEND 均未获本批验收。新 QEMU 启动、宿主 socket 和 Windows 网络配置修改均为 0；不改宿主网卡、DNS、路由、防火墙、代理、服务或注册表。整体网络模块继续 in_progress。

修订记录：矩阵下述 IPv6 邻居、双族、路由、TCP 四项不再把已验核心写成完全缺失，状态仍为部分实现；其他章节的历史回执和 65 份既有 JSON 原字节保留。合并冲突保留 DHCP 与 IPv6 的到期/提交/丢弃门，以及 query/retirement 两个模块入口。独立 no_std 测试入口只增加 test-only `extern crate std`，不引入 std prelude。资源工具从固定历史清单重建官方 cap-2 库，不再依赖旧 worktree 遗留二进制；原混用历史状态的资源失败记录不算通过，容量对照不改磁盘生产门、不放宽原资源断言。

## Shell 命令统一 NSS 配置（2026-12-03，固定配置 Ring3 验收通过）

主线已把 `getent hosts` 与有限 HTTP `curl` 接到用户态 NSS 读取路径：按 `hosts: files dns` 先查 `/etc/hosts`，再使用 `/etc/resolv.conf` 中唯一配置的 DNS 地址；配置读取沿现有 VFS 权限门，解析仅允许 UDP/53，不因截断自动打开 TCP DNS。缺文件、拒绝读取、格式错误、超时及 DNS/HTTP socket 拒绝均由同一命令路径处理。

同源原生门报告 63 个场景、2322 项断言、16 项 UDP-only 策略检查及 11 项必要性/回归对照通过，严格 freestanding ELF 已构建。随后4次真实 Ring3/QEMU user-backend 启动覆盖 `www.baidu.com`、`www.youtube.com` 的允许和拒绝组合；允许组分别实际得到 HTTP 200 和 HTTP 301，拒绝组均为0个 NIC 帧。主机网络配置变化为0。独立回执校验通过；本条新增账本文字后会以新源码快照再跑验收门。

此结果仅覆盖来宾镜像内的固定 NSS 配置；`dhcp_dns_integrated=false`、`tls_verified=false`，不证明 DHCP DNS 自动发布、租约/配置变化时旧请求撤销或 HTTPS/TLS。QEMU 使用 `user` 后端，测试目标是已指定的百度与 YouTube，宿主 socket 用于 UART 控制及 QEMU user 后端，不修改 Windows 网络配置。Shell 基础模块和早期 `ip`、`netcfg`、`getent/curl` 能力已在 `main`；本节只记录命令 NSS 接线的能力和同源验收边界。完整覆盖矩阵中的 NAT、桥接/VLAN、VPN/TLS、DNSSEC、RX归属及多队列/SMP等缺项仍按各自里程碑继续推进。

最终源码快照的正式回执为[Shell/NSS Ring3验收记录](network-shell-nss-ring3-acceptance-2026-12-03.json)，独立复验命令：`python -X utf8 -B -u tools/network/shell_nss_ring3_acceptance.py --verify-receipt docs/network-shell-nss-ring3-acceptance-2026-12-03.json`。native及实际启动产物保留在`target/`验收目录。
## TCP 空闲池暂停与 DHCP 地址重绑（2026-12-03）

增加显式的 TCP Pool deferred/suspend/resume 生命周期管理。空闲池保留原 SocketSet、调用方提供的 RX/TX 缓冲、端口与代际历史；暂停或恢复前检查活动/已关闭未释放通道、监听、待发队列、核心收发队列、TCP 分片重组及 Ring3 持有的流/监听引用。只有空闲时才允许切换 TCP transport epoch；旧句柄和 wire 来源在新 epoch 下失效。恢复前核对当前 DHCP 已应用地址、租约期限和强制丢失标记；失败不推进时钟、不替换池、不消费缓冲。实现细节见 [TCP 生命周期说明](../src/network/tcp/channels/lifecycle/README.md)。

正式门为 [tcp_lifecycle_acceptance.py](../tools/network/tcp_lifecycle_acceptance.py)，完整回执为 [network-tcp-lifecycle-acceptance-2026-12-03.json](network-tcp-lifecycle-acceptance-2026-12-03.json)，SHA256 `fa5e11accdce53bdc5c29684a4db109f5241d067cb90ac4e80e83c95cc363a73`。同源执行了 909 项共享测试，其中生命周期专项 30 项；16 项摘门控制均先成功编译，再由指定业务断言失败；网络、Socket Runtime、用户态根库回归分别为 371、121、243 项，全目标 Clippy 与 no_std 编译通过。正式回执确认宿主网络操作、宿主 socket 操作和 QEMU 操作均为 0。

这个增量只提供可信 Service 可显式调用的底层空闲池暂停/恢复能力，不新增 Ring3 ABI，也不自动重建正在使用的 TCP 连接；DHCP NAK/强制地址丢失后的家族级 TCP 资源退休和重建仍未实现。它不证明 DHCP DNS 已供应用自动使用，不证明公网连接，也不把网络模块整体标记为完成。

## Applied DHCP DNS只读用户接口（2026-12-03，原生集成验收通过）

在b84111c已双推的netd基础上集成独立开发提交933cd0ca的[dns_query入口](../src/network_runtime/sockets/dns_query/README.md)、原syscall49 op9及[固定128字节SDK](../src/user_runtime/sdk/net/dns_config/dns_config.h)。查询沿原PID的query grant、完整InterfaceId、provider身份、输出写权限/pin及Runtime/IoShaper，仅投影可信Service的applied DHCP DNS；原slot/index和四项身份逐项复核，Ready/Unavailable/Blocked/Stale/ForeignService显式分开，非Ready清空身份及配置，不采用候选或替换配置。票据不授UDP/TCP或DHCP控制权。

本批入口为[dns_query_acceptance.py](../tools/network/dns_query_acceptance.py)，正式回执为[target回执](../target/network-dns-query-root-r1/dns-query-acceptance.json)，SHA256 `1019e516e15e5d4b37333f03c5090e84f9249ca095cbba0cee15bd2c782e0bd7`，独立回放通过。773项完整执行源码、421项共享/原生输入、42份历史回执保持；18项DNS查询专项、879项共享、356项SDK检查、21次建模调用及严格all-targets Clippy/no_std均通过；13项Rust和3项SDK摘门均先编译成功，再命中指定业务断言。真实SDK程序严格链接为4776字节，4个load segment、无undefined/NEEDED/W+X；仅链接、未执行。

该 op9 增量已由 `6d9afc33cc72e5cde1ee9ad220ad6429b0b13d69` 合入main并推送Gitee/GitHub，两端main均由git ls-remote核对到同一提交。旧 op9 回执只证明原生Runtime/Service查询和SDK建模，不含Ring3/NIC/NSS或新增公网连接。后续适配器在 `4d65486ccf525de924014986cb50e7b80d90fefe` 开发树的56场景/904检查、16项摘门曾明确为 InterfaceId 绑定 UNPROVEN；这是历史边界。当前 op10/op11 及发送/egress 复核接线、真实来宾证据以顶部 DNS-bound UDP 增量和其回执为准，仍不宣称系统 NSS 已自动使用 DHCP DNS。

## 用户态netd与租约DNS发布基础（2026-12-02，2026-12-03验收交付）

在37b8176基线上增加独立[netd程序](../src/user_runtime/apps/net_service/README.md)、原Service内的[applied DNS发布](../src/network_runtime/sockets/dns_publication/README.md)和[保留失败所有权的TCP池挂接](../src/network_runtime/sockets/tcp_attachment/README.md)。netd沿原op8/ticks/sleep驱动共享DHCP租约，默认持续运行，受控--for-ticks只锚定一次绝对边界，退出不Stop；DNS发布只读观察已应用租约的DNS与完整Interface身份，非候选DNS，并在变更/停止/失效时撤回旧身份。TCP挂接使用显式Attached/Rejected返回原Pool及具体错误，尚不包含动态重建或生命周期迁移。

正式入口为[netd集成runner](../tools/network/net_service_integration.py)，独立[报文验收器](../tools/network/net_service_wire.py)检查实际UART。完整门执行1745项用户态模型检查与17项摘门、11项DNS发布/9项TCP挂接及13项摘门、861项共享测试（原841加20，重复执行不累计），并在原双核完整内核中运行实际ip/netcfg/netd。允许/拒绝两种镜像各初启重启，逐次保存原始六键capture并只读重放完整DMA/IRQ/上下文/持久卷/内存门。netd三次进程依次获取、退出重启、Stop后重新获取，报文中必须真实DORA和候选ARP；重启保留租约/XID/期限，Stop撤销地址及路由。

~~~powershell
python -X utf8 -B -u tools/network/net_service_integration.py --full
python -X utf8 -B -u tools/network/net_service_integration.py --verify-receipt docs/network-net-service-acceptance-2026-12-02.json
~~~

正式[netd回执](network-net-service-acceptance-2026-12-02.json)已通过四次完整启动及独立回放，SHA256为ce4e9811776ecc52386c9b6a39b1a81d84eae051dd270ca13a90587e2ead9199；提交b84111c已合main、双推并分别ls-remote核对。允许每次10帧，拒绝每次零帧，真实netd ELF7920字节。历史回执保存原冻结输入，本节现为后续op9集成账本。模型T1/T2不冒充来宾长期续租；本批前台netd仍继承Shell控制grant，尚无独立服务监督、系统DNS查询op9、NSS自动配置、DHCP后HTTP或失效IoOwner全局推进；新增公网连接0。所有来宾帧仅QEMU user backend内DHCP/ARP，Windows网络配置修改0。

## 用户态显式EDNS与原NSS兼容集成（2026-12-02）

在3d86700已交付的受权ip/DHCP基线上，集成用户库的显式EDNS0 parser、one-shot resolver、四槽持久TCP流水线和固定NSS入口。实现及各自native边界分别见[resolver](../src/user_runtime/sdk/net/resolver/README.md)、[pipeline](../src/user_runtime/sdk/net/pipeline/README.md)和[NSS](../src/user_runtime/sdk/net/nss/README.md)；公开类型集中在[net.h](../src/user_runtime/sdk/net/net.h)。原API布局、普通DNS默认值、syscall49和Service权限保持，DO/AD不代表DNSSEC验签。

本批parser为103场景及10项必要性反例，resolver为57场景/15787断言及15项反例，pipeline为94场景/11246断言及12项反例，NSS为60场景/1269断言及10项反例。各runner还会回归重叠的旧模块；这些重复回归不得相加当作不同的新测试。必要性反例须先严格编译成功，再在指定业务断言失败，编译失败不计通过。所有EDNS syscall/报文均来自封闭模型，真实链接probe仍只属构建证据；当前没有EDNS Ring3/wire或公网验收。

集成曾发现原NSS实际程序18320字节，正确触发原16KiB门。resolver在公开入口选择query/answer/truncated回调，NSS在入口选择DNS回调，共用worker不重复且未使用EDNS可以被链接裁剪；另仅对原failed/closed/equal标记noinline，函数体不变，避免多分支重复内联。实际原NSS为16320字节，原pipeline程序15040字节；不提高装载上限、不删除错误或权限分支。统一完整门须在最终同源上重编译、运行原NSS允许/拒绝各初启重启共4次完整内核，并以独立wire检查兼容性；这4次属于普通DNS/NSS兼容启动，不能记为EDNS收发证据。

统一入口为[EDNS集成runner](../tools/network/user_edns_integration.py)。在仓库根执行以下完整门，另一个命令只读验证原始证据。

~~~powershell
python -X utf8 -B -u tools/network/user_edns_integration.py --full
python -X utf8 -B -u tools/network/user_edns_integration.py --verify-receipt docs/network-user-edns-acceptance-2026-12-02.json
~~~

新正式回执只有实际生成、status为milestone_passed且独立只读verify通过才认领本批交付。旧正式回执保持原字节；所有源码、工具、文档和实际执行产物分别绑定SHA。当前仍缺EDNS真实wire、DNSSEC、NSS交互命令接线、DHCP自动DNS发布、完整系统权限及自动联网；整个网络七项和用户态NET继续in_progress。模型域名只用www.baidu.com/www.youtube.com；兼容启动只用QEMU私有hub，不改Windows网络配置。

## Ring3 Shell ip与受权DHCP配置（2026-12-02）

在01abc6d用户态DNS持久流水线基线上接入独立[查询命令](../src/user_runtime/apps/net_config/README.md)和[DHCP客户端](../src/user_runtime/apps/net_dhcp/README.md)。syscall49 op7只读快照为1024字节，op8控制回执为256字节；两种显式grant与普通UDP/TCP权分离，均绑定原Runtime、PID、完整InterfaceId和ServiceKey。先校验并pin可写用户输出，再由原任务/全局IoShaper准入；已准入失败保留成本，错误路径释放已pin页。fork/spawn沿原门继承，退出删除进程grant而不停止共享接口租约，XID跨stop/start不复用。

`ip link`、`ip -4 addr`、`ip -4 route`显示真实原Network状态；`netcfg dhcp status|start|stop|poll|acquire [timeout_ticks]`只操作被授予的接口。每条输出在256字节内构造后只写一次，短写/零写/Again/中断失败不续尾。acquire只获取一次租约，不是常驻续租daemon；DNS仅输出candidate，不自动修改来宾NSS或resolv.conf。

正式入口为[配置整机runner](../tools/network/config_ring3_acceptance.py)：冻结完整源码/工具/账本及历史回执，核对841项共享身份（旧811加30项查询/控制）、原生SDK/命令和必要性反例；在原双核Ring3完整用户内核、Shell、块IRQ/持久卷及DMA回收路径中打包并执行真实ip/netcfg。允许和拒绝两种独立编译镜像各初启/重启。允许镜像从无IPv4/路由启动，经QEMU内建DHCP完成两次真实DORA与候选ARP等待，中间stop必须撤销地址和自有路由；独立逐帧oracle将ACK地址/租期/路由与命令输出对齐。拒绝镜像所有配置命令均须Permission且零NIC报文。原始启动结果每次立即持久化，重放核对完整六键全集和精确构建身份。

```text
python -X utf8 -B -u tools/network/config_ring3_acceptance.py --full
python -X utf8 -B -u tools/network/config_ring3_acceptance.py --verify-receipt docs/network-config-acceptance-2026-12-02.json
```

只有[正式JSON](network-config-acceptance-2026-12-02.json)实际存在、status为milestone_passed且独立verify通过才认领本批Ring3/NIC DHCP交付。该配置镜像只授查询和DHCP控制，不预建会阻止地址epoch变更的TCP池，不把管理ABI冒充普通socket wire授权或DHCP后HTTP可用。长期续租服务、租约持久化、系统DNS发布、租约变更后的TCP池重建、手工地址设置、ping/ss、RA自动配置及完整网络仍待后续里程碑；原静态getent/curl公网回执仅证明其历史源码。全部新帧为QEMU user backend内的DHCP/ARP，新增公网连接0，不改Windows网络配置。

## 用户态DNS持久连接与四槽流水线（2026-12-02）

在e3b885e有界DHCP核心基线上集成[用户态流水线库](../src/user_runtime/sdk/net/pipeline/README.md)及[独立启动夹具](../src/user_runtime/apps/net_dns_pipeline/README.md)。调用者显式持有连接与4个固定槽，沿原syscall49 TCP53授权、原Runtime/Service及1472字节单次传输门，不建线程或第二Runtime；同一连接先发送本批全部问题，再按完整问题身份及ID处理乱序响应，取完结果后可继续下一批。ID在每连接内严格递增；deadline不因AGAIN/部分传输重置；取消只在串行调用之间生效，close为AbortUnconfirmed，失败则保留fd和CLOSE_PENDING供显式重试，不把本地关闭外推为FIN确认。

正式入口为[集成runner](../tools/network/user_dns_pipeline_integration.py)：本批重跑78项用户库native、8项生产门必要性对照、26项夹具/诊断检查与1项拆写诊断反例，并保留旧one-shot20项、原NET5组/8192异常输入。允许与TCP53拒绝镜像各执行初启/重启，四次均须完整原用户内核场景、持久卷、Shell、IRQ、DMA回收及逐帧独立wire复核；允许场景要求同TCP两批三查询、首批两问题先于任何响应、逆序响应、拆前缀及跨DNS帧TCP载荷、取消查询不出线，拒绝场景必须真实-13且零TCP，并单独验证显式UDP对照。合成解码器自测和日志篡改均单独分级，不能充作真实启动或生产实现的反例。

首轮真实拒绝启动发现UDP回复入队后过早close会被原Service撤销，客户端到期；保留原失败观察及构建产物，不认领该轮完整门通过。修复为等待原继承管道确认回复已收到后再关闭，不加sleep、不扩大deadline、不改内核撤销门。另执行4场景/502项真实生产server建模检查及恢复旧关闭顺序的1项必要性反例；正式四启动必须在修复后同源重跑。每次capture结果立即带source/kernel/app身份写后回读，异常仅保存已收UART并明确完整性/退出码未知，不能拼接旧源码启动或以片段代替完整日志。

~~~powershell
python -X utf8 -B -u tools/network/user_dns_pipeline_integration.py --full
python -X utf8 -B -u tools/network/user_dns_pipeline_integration.py
~~~

仅当[正式JSON](network-user-dns-pipeline-acceptance-2026-12-02.json)存在、milestone_passed且独立verify通过才认领本批交付。源码/工具/文档同源冻结并保护38份既有网络回执；此前DHCP的811共享及4次静态兼容启动是历史证据，本批不重复运行或累计为新共享测试。本批夹具使用www.baidu.com/www.youtube.com问题名和明确的203.0.113.7/.8/.9私有答案，全部流量位于QEMU私有hub，新增公网连接0，不改Windows网络配置。该API尚未接入NSS/getent/curl，不含用户EDNS收发、DNSSEC本地验签、可信熵、AAAA、缓存或自动配置服务，完整七项及用户态NET继续建设。

## 有界DHCPv4与原子IPv4租约配置（2026-12-02）

在c7a03ee固定NSS基线上集成DHCP可信核心及交叉审查发现的阻塞候选修复，入口见[模块契约](../src/network/dhcp/README.md)。同一个Network/Service支持DISCOVER/OFFER/REQUEST/ACK/NAK、显式事务身份、有限重试、T1续租/T2广播重绑定和绝对到期。未配置Ethernet接口只开放独立UDP68控制路径，普通IPv4路由/接收不因0.0.0.0启动而放开。入站沿原Session过滤和预算，出站沿原四槽队列、后端接管与Runtime/IoShaper；不创建第二Runtime或读取宿主网络。

新地址只有原后端接受ARP候选探测、下一次新鲜poll锚定并完成等待，且路由容量、手工路由及活动TCP检查通过后，才原子安装地址/前缀/DHCP自有默认路由。ApplyBlocked中的新候选仍监控真实ARP冲突；冲突转DECLINE，不能释放容量后误绑定。linkcycle作废新配置探测证明，必须重新提交并等待。同配置续租明确保留原TCP/UDP；smoltcp缓存尚未支持地址热切换，活动TCP会阻止新地址/前缀应用。NAK/到期/停止仅撤对应IPv4 UDP句柄、队列、邻居、重组和ICMP历史及自有路由，保留同接口IPv6身份/DAD/socket/帧；已交后端的副本仍须遵守原DMA完成契约。

本增量正式门为[集成runner](../tools/network/dhcp_integration.py)：811项原共享身份＝历史782＋28项核心＋1项原Service管理测试（network346/runtime83，其余组保持）；原no_std/严格Clippy/根库同名回归，以及10个严格编译成功后命中指定业务断言的生产门反例。候选探测、绑定后真实UDP往返和双族撤销证据来自真实核心的私有内存帧测试。另重跑静态UDP4/UDP6各初启与重启共4次完整原用户内核、原IRQ/DMA回收及独立wire，属于兼容回归，不能称为Ring3完成DHCP、真实网卡DHCP或自动联网。此前NSS的4启动及782共享等历史回执保持原字节，不重复累计。

~~~powershell
python -X utf8 -B -u tools/network/dhcp_integration.py --full
python -X utf8 -B -u tools/network/dhcp_integration.py
~~~

仅当[本轮正式JSON](network-dhcp-acceptance-2026-12-02.json)实际存在、milestone_passed且独立verify通过才认领交付。全部输入同源冻结；4启动均为QEMU私有hub，新增公网连接0、不改Windows网络配置。当前只保存至多两个DNS候选，不自动发布resolv.conf/NSS；用户态配置服务、租约持久化、系统熵、DHCP认证及完整多轮RFC5227地址防御尚待实现，DHCP类别仍为部分实现，完整七项继续in_progress。

## 用户态固定NSS与原VFS配置权限（2026-12-02）

本增量集成[固定NSS模块](../src/user_runtime/sdk/net/nss/mod.c)和原交叉审查确认的双尾点修复：先验证原始主机名标签结构，再移除一个根尾点，单尾点/大小写正常，双尾点及空标签显式拒绝。显式load只通过原el_open/el_read/el_close读取来宾/etc/nsswitch.conf、/etc/hosts、/etc/resolv.conf；不读取Windows文件、环境或宿主解析器。支持有界files/dns顺序、16条规范名、单IPv4 DNS；VFS每次read至多256字节，scratch为512..4096，权限/格式/容量错误保留不可用配置，禁止带残缺配置继续解析。API、限制与新增42项边界见[模块README](../src/user_runtime/sdk/net/nss/README.md)。

真实Ring3允许镜像依次验证三份原VFS配置、hosts单尾点大小写、数值IPv4零wire，以及从resolv.conf取得真实私有DNS服务后UDP TC→TCP流回退。resolv.conf为不可读的独立镜像必须得到原VFS -13、配置ready=false，NSS操作结束前零NIC帧；随后有单独明确标记的直接DNS API回归，不能把后续帧称为被拒绝NSS发出的请求。两镜像各初启/重启共4次完整原用户内核exit33，原16KiB程序容量门及Runtime/DMA回收保持。

[正式runner与独立验证器](../tools/network/user_nss_integration.py)运行42项native和8项逐个严格编译后指定业务失败的反例（含双尾点、残缺配置、权限、容量、原VFS read上限及旧DNS的身份/容量/权限）。本轮C/SDK增量不改Rust生产源码，因此此前2f6b1ed的782共享是明确标记的历史证据，不宣称再次重跑；当前真实内核仍重新严格构建/Clippy，完整原用户场景和4启动wire重新验证。原35份网络JSON保持原字节；所有实际执行输入前后冻结，正式[同轮回执](network-user-nss-acceptance-2026-12-02.json)实际存在、milestone_passed且独立verify通过才认领交付。

~~~powershell
python -X utf8 -B -u tools/network/user_nss_integration.py --full
python -X utf8 -B -u tools/network/user_nss_integration.py
~~~

本增量是显式装载的固定NSS用户库，尚未替换交互getent/curl中的直接DNS路径；DHCP到resolv.conf发布、自动reload、完整系统配置权限、IPv6 NSS及Linux NSS兼容仍待补。限定私有QEMU hub，新增公网连接0；不修改Windows网络配置，整个七项与完整用户态NET继续in_progress。

集成首启曾正常exit33但独立wire解码失败：旧DNS探针的trace/decimal将一条诊断拆成多次stdout调用，NIC末帧日志插入数字与换行之间，严格行首解码器因而漏帧。该轮不计通过，原失败记录保留；探针全部常量、数字、NSS结果及DNS结果统一经过256字节有界整行缓冲，只用一次原el_write_wait提交，超长、短写或残缺记录使程序失败，不重试尾部。[记录回归](../tools/network/user_dns_records.py)新增9项原生边界；直接取2f6b1ed的未修改旧实现，严格编译成功后必须命中单次完整记录断言失败。它是syscall边界模型，独立于修复后重新执行的4次真实启动；wire正则、包长、checksum及费用门均未放宽。原公网与交互命令的流式stdout未在本次修改，不能把本探针的记录约定外推成通用终端原子性。

## 用户态DNS显式TC到TCP回退（2026-12-02）

在77e2ff8已交付Shell NET基线上，集成[resolver](../src/user_runtime/sdk/net/resolver/mod.c)与[显式配置API](../src/user_runtime/sdk/net/net.h)：原UDP-only入口保持，调用者选择TCP_ON_TC时，只有完整事务、A/IN问题及TC身份核验通过才关闭UDP并连接独立授权的TCP53。两种传输共用绝对deadline；scratch为512..65535字节，TCP两字节长度前缀、分段读写、EOF/容量/错误与关闭结果均有显式返回，close仍是AbortUnconfirmed，不宣称对端FIN确认。nonce由调用者传入，不冒充系统熵。

真实[Ring3程序](../src/user_runtime/apps/net_dns/mod.c)在私有双VirtIO hub发送www.baidu.com问题，服务端先返回合法UDP TC，再经原TCP流分段返回大于512字节的完整DNS响应；203.0.113.7明确是私有夹具结果，不是公网解析。无TCP53权限镜像虽获HTTP80权限，仍由原Service拒绝且实际零TCP帧。两镜像各新盘/重启，共4次完整原用户内核exit33，原Shell、双核、块设备IRQ、DMA及零actor/socket/reference回收同时通过。

本轮集成实跑782项原共享身份、根库Runtime/User回归、no_std/格式/严格Clippy，新增20项native边界及原5组8192畸形输入。三项必要性对照分别移除显式回退选择、完整问题身份门和UDP提前关闭，每项先严格编译成功，再命中指定业务断言。4次启动逐一独立核对真实Ethernet/IP/UDP/TCP checksum、握手、TC先于TCP、长度前缀、完整问题、DNS记录与实际字节计费，并复验删wire/改结果/删生命周期等日志反例。原34份网络JSON保持原字节。

正式[集成回执](network-user-dns-acceptance-2026-12-02.json)由[独立收集与验证器](../tools/network/user_dns_integration.py)保存同轮共享和4启动的原始输出、实际执行source以及后补文档/验证器source；所有生产源码、测试及原执行工具必须逐文件同哈希。收集与verify不重放编译或启动，不将本轮4次加到旧Shell的8次作为新运行。可复现顺序如下；collect拒绝覆盖已有正式JSON，重跑时须显式传入新的--receipt路径。

~~~powershell
python -X utf8 -B -u tools/network/user_dns_acceptance.py --mode intx
python -X utf8 -B -u tools/network/user_dns_integration.py --run-shared
python -X utf8 -B -u tools/network/user_dns_integration.py --run-controls
python -X utf8 -B -u tools/network/user_dns_integration.py --collect
python -X utf8 -B -u tools/network/user_dns_integration.py
~~~

本里程碑仅用户库显式单查询TCP回退；用户态持久/流水线TCP、EDNS/DNSSEC、NSS和系统配置权限尚待后续独立集成，原Rust核心已有能力不能冒充用户库完成。本轮不新增公网连接，不改变Windows网络配置，完整七项与用户态NET继续in_progress。

## Ring3 Shell getent与有限curl（2026-12-02）

在已合main并双端核对的adb4eff父子公平基线上，新增真实[命令程序](../src/user_runtime/apps/net_cli/mod.c)与[有界参数解析](../src/user_runtime/apps/net_cli/arguments.c)，一个multicall ELF提供`/bin/getent hosts NAME`和`/bin/curl [-i] http://NAME/PATH`。命令经过原Shell fork/exec，复用syscall49和原用户NET SDK；静态IPv4、DNS UDP53、HTTP TCP80能力由`network-shell-probe`显式授予Shell，再经原继承门传给真实子进程。默认自动外网probe路径保留，`network-shell-denied-control`真镜像必须使两条真实命令失败且零NIC帧。

`getent`输出实际DNS答复地址；`curl`使用自己的DNS答复建立TCP，发HTTP/1.0 GET，默认输出body，`-i`输出完整响应。限制为QEMU `10.0.2.15/24`、网关`10.0.2.2`、DNS `10.0.2.3:53`、本地UDP53000/TCP54000、原单TCP池、8192字节响应、共用tick+8000截止。交互Shell生命周期不再套自动probe的9000tick总截止，每次网络操作仍有绝对截止及原预算。HTTPS、userinfo、显式端口、fragment和危险路径显式失败且不发网络请求。使用说明见[命令README](../src/user_runtime/apps/net_cli/README.md)。

新增[SDK编译器内存ABI](../src/user_runtime/sdk/compiler_memory/mod.h)，四个hidden weak aliases与原el_memcpy/memmove/memset/memcmp共享同一实现，未复制算法；weak绑定兼容原Shell contract中委托给同一el_mem*的strong包装，原contract/abi.c不改。C聚合清零恢复后实际CLI为13408字节，移除该include的真实旧行为对照为131672字节并出现compiler_rt导出；16KiB生产上限不变。[独立Ring3程序](../src/user_runtime/apps/compiler_memory/mod.c)分别以SDK默认alias及原contract strong包装两种真实ELF执行9类内存与聚合清零检查，不能以静态符号检查代替来宾执行。

正式入口[shell_acceptance.py](../tools/network/shell_acceptance.py)，目标回执文件名为network-shell-acceptance-2026-12-02.json；仅实际存在、status=milestone_passed且独立verify通过才认领。完整门要求782项原共享身份、根库Network318/Runtime82/User208、no_std/格式/严格全目标Clippy、新CLI19项native及原5组8192边界、新ABI摘门真实编译对照；百度/YouTube分别INTx与块设备MSI-X共存共4次Shell启动、无授权镜像1次、原自动外网1次、原UDP4新盘/重启2次，共8次完整exit33。33份历史JSON原字节保持；原六协议26次启动是上轮已交付历史，不宣称本轮重跑。

[独立wire解码](../tools/network/shell_wire.py)按实际Ethernet/IPv4/UDP/TCP bytes核对checksum、每条命令窗口内的独立DNS事务和stdout因果、TCP握手/字节重组、完整HTTP输出、费用及零残留引用，并拒绝删wire、换getent地址、删HTTP stdout、伪造失败退出码、把wire移出命令窗口五类日志反例。内存probe另有缺成功输出和自身非零退出码两门，不能借用后续命令的成功状态。域名只用用户指定的`www.baidu.com`和`www.youtube.com`；200至399 HTTP状态是成功或重定向响应证据，**不代表TLS/HTTPS、跟随重定向或视频可用**。经现有宿主连通环境得到的DNS答复如为198.18网段，只记录实际答复，不外推绕过宿主代理。

本轮未实现ip/ping/ss、NSS、动态配置、并发HTTP、TLS或公网IPv6；DHCP、RA和DNS/NSS独立agent开发须逐项集成验收后才更新矩阵。RX归属、多队列/SMP和剩余七项整体仍in_progress。网络测试只在QEMU进程内user backend，不修改Windows网卡、IP、DNS、路由、代理、防火墙、服务、驱动或注册表。

~~~text
python -X utf8 -B -u tools/network/shell_acceptance.py --full
python -X utf8 -B -u tools/network/shell_acceptance.py --verify-receipt docs/network-shell-acceptance-2026-12-02.json
~~~

## Ring3父子进程持续争用与继承者wire费用（2026-12-02）

在8c7017e真实NIC同进程争用基线上，新增独立[用户程序入口](../src/user_runtime/apps/network/fair_process.c)及[父子控制循环](../src/user_runtime/apps/network/fair_process.h)。原network.c、C SDK、syscall49、Runtime、Network、Service DRR、四槽原队列、发送历史、VirtIO/DMA及IRQ代码均保持上一正式回执原字节。开发首版将夹具追加到原ELF后被16KiB容量门拒绝，因此拆为独立入口；容量门未提高。两用户程序均严格-Werror构建，实际执行映像不超过原16KiB上限。

创建者先通过真实NIC完成邻居/对端握手，再打开控制socketpair并fork。父关闭大包socket，子关闭小包socket，双方交接关闭完成信号后才各排两包；父流使用Creator任务，子流使用Inherited任务。IPC只携带启动、实际ACK已收到、补包许可及退出事件；20/1200字节网络载荷和所有ACK继续通过原syscall49与真实NIC。父协调全局256数据包截止，前253次机会原队列持续各有两包，最后三包显式排空；子收到每份真实ACK、关闭socket后退出81，父实际wait回收后发送网络结束确认，两根程序仍各退出80，最终原引用/物理页回收门保持。

[独立验收](../tools/network/fair_process_acceptance.py)复用上一wire判据的全部tuple/checksum/序号/ACK因果/持续backlog/历史/每前缀2756字节差门，仅增加显式owner回调。默认同进程判据保持原义，精确投影回上一文件SHA256后逐字节核对。新归属门逐帧比对原Service返回的Datagram object、Creator/Inherited分类、Pid以及完整TaskKey namespace/slot/generation，必须与真实Ring3父/子身份一致，两个socket及两个原任务均不同。原Service沿该owner的原Runtime/IoShaper结算，原桶拒绝/等待和继承收费的共享守卫同批回归；不另建Runtime或I/O桶。

必要性采用实际镜像：保留父进程对大包socket的引用时，按原规则该流仍归Creator，此镜像须完成全用户套件再被指定Inherited子任务归属断言拒绝；FIFO镜像仍用真实父子夹具，须完整完成后在原固定字节公平门失败。两类反例均要求build/严格Clippy及完整exit33，不以编译失败、超时或子进程异常代替反例。每个正例及FIFO启动另验缺子身份、伪造继承分类、错误任务槽和缺wait证据四种日志篡改拒绝。

正式目标为[同源JSON回执](network-fair-process-acceptance-2026-12-02.json)，只有实际存在、status=milestone_passed且独立verify通过后认领本里程碑。完整门为782共享及根库Network318/Runtime82/User208、no_std/格式/全目标严格Clippy；32份历史JSON及676份原保护源码保持；本轮父子INTx、块设备MSI-X共存、FIFO及保留创建者引用各初启/重启共8次，原同进程争用与FIFO共6次，原六协议共12次，合计26次完整启动，逐映像均核对同一冻结源码。

~~~powershell
python -X utf8 -B -u tools/network/fair_process_acceptance.py --full --qemu D:/develop/workspace/rust_workspace/elara_os/target/platform-tools/qemu-20260811/qemu-system-x86_64.exe --zig D:/develop/workspace/rust_workspace/elara_os/target/platform-tools/zig-x86_64-windows-0.14.1/zig.exe --receipt docs/network-fair-process-acceptance-2026-12-02.json
python -X utf8 -B -u tools/network/fair_process_acceptance.py --verify-receipt docs/network-fair-process-acceptance-2026-12-02.json
~~~

边界：父子为同一Runtime内真实不同进程及不同TaskKey、同一接口双socket持续争用；不是跨Runtime、多租户权重或优先级证明。NIC仍共享PIC INTx，msix组只指块设备MSI-X共存。沿用上一私有hub测试显式ACK退休历史的策略，不认证UDP ACK，不改变生产32槽/30秒容量或默认背压。RX每socket归属、优先级、多队列/SMP网络分工及其余覆盖矩阵仍待建设，整体七项及完整用户态NET仍in_progress。本轮仅私有QEMU hubport，新增公网连接0，Windows网络配置修改0。

## 真实NIC字节公平接线与Ring3持续争用（2026-12-02）

原SocketProbe默认统一改用[Service transmit_fair](../src/network_runtime/sockets/fair/mod.rs)，保留原Runtime、IoShaper、四槽队列、VirtIO DMA及IRQ。逐流Wait保留期限，SentHistoryFull/BudgetExhausted/WouldBlock显式等待；Denied、其他错误及已付费尝试后的状态重置显式失败，不伪装成空队列。原六协议仍走同一接线，FIFO只出现在明确命名的负例feature。

[Ring3争用应用](../src/user_runtime/apps/network/fair.h)在同一接口、同一进程内打开两个不同socket，分别通过原syscall49发送20/1200字节载荷，实际Ethernet费用62/1242字节。初始各排两包；[测试节拍](../src/user_runtime/baremetal/socket_probe/fair/mod.rs)仅在原四槽均具备两流各两包且真实NIC已空闲时提供发送机会，收到真实接收端UDP ACK才由用户态补同流一包。共256数据包、256 ACK，前253次交付每次均检查持续积压，最后三包显式排空。[独立wire判据](../tools/network/fair_nic_acceptance.py)逐帧检查完整tuple、校验和、载荷、序号、ACK因果、两个不同服务object及每前缀真实字节差，上界固定为1514+1242=2756；同时要求charged=completed，避免把失败尝试费用混入成功字节比较。

容量边界明确保留：原IPv4发送历史32槽、30秒保留不变。首轮开发在SentHistoryFull准确失败，未计通过。私有hub夹具仅保存原SentPacketId元数据，在原ingest接受真实ACK后，使用原Network显式forget接口退休本地数据与ACK记录；每次启动检查256 ACK、512次退休和全部凭据排空。此为测试端显式放弃后续ICMP关联，**不是通用UDP可靠性、可信ACK认证或默认缩短历史期限**。生产历史满时保持显式背压。

正式验收入口为[验收工具](../tools/network/fair_nic_acceptance.py)与[同源JSON](network-fair-nic-acceptance-2026-12-02.json)。完整门要求782项共享、根库Network318/Runtime82/User208、no_std、格式及严格Clippy，31份历史回执及670份原保护源码不变；原六协议12次完整启动，加INTx争用、块设备MSI-X共存争用及FIFO反例各首次/重启，共18次完整exit33。FIFO镜像必须构建及Clippy成功、完成原用户态套件后，在同一真实wire判据准确失败。NIC本身仍共享PIC INTx，未冒充原生NIC MSI-X。

~~~powershell
python -X utf8 -B -u tools/network/fair_nic_acceptance.py --full --qemu D:/develop/workspace/rust_workspace/elara_os/target/platform-tools/qemu-20260811/qemu-system-x86_64.exe --zig D:/develop/workspace/rust_workspace/elara_os/target/platform-tools/zig-x86_64-windows-0.14.1/zig.exe --receipt docs/network-fair-nic-acceptance-2026-12-02.json
python -X utf8 -B -u tools/network/fair_nic_acceptance.py --verify-receipt docs/network-fair-nic-acceptance-2026-12-02.json
~~~

回执不可覆盖；再次执行须指定尚不存在的文件。本节18次历史门边界：已接真实NIC公平入口，争用范围是同进程两socket；不同进程后续增量以顶部新门为准，RX每socket归属、优先级、多队列及SMP网络分工仍待验收。整体七项和用户态NET继续in_progress。全部新测试仅私有QEMU hubport，新增公网测试连接0，不修改Windows网络配置。

## Service字节公平发送核心（2026-12-02）

在813eacc准确选帧之上，新增[原Service公平入口](../src/network_runtime/sockets/fair/mod.rs)、[有界DRR](../src/network_runtime/sockets/fair/scheduler/mod.rs)和[原Session准确候选收费](../src/network_runtime/selection/mod.rs)。复用原四槽队列、Network最终同流/分片重验、原Runtime/IoShaper和共同wire归属统计，不增报文池。按准确socket object/kind/当前IoOwner分组，控制报文独立保守FIFO；quantum为1514字节，按真实下一wire帧费用扣额度，同一turn可连续发送多个小包。

Wait/Denied和原Network预检失败不调用后端、不出队、不计wire费用，可在最多四个候选中选择另一个独立流；全部受阻时保留逐项Wait until、Denied或Network原因。同原生流后包不能绕过前包；一次调用最多一次实际后端尝试，Rejected/Backpressured保留队列但全额扣原任务桶与DRR。创建者转继承者、空队列、旧FIFO夹入后完全换包会清退旧额度；原报文仍在队列时保持连续性。当前流清空必须推进游标结束本轮服务，避免单包流立即refill反复抢占。已经发生的付费尝试不因后续状态清理错误而被隐藏，返回显式FairStateUpdate。

新守卫使用真实syscall49打开的双族socket及原Runtime引用，持续各保留两包竞争，800次逐前缀验证累计wire字节差不超过两个quantum、同socket序号和任务费用；另验单包流立即refill与持续大包backlog的400次服务无饥饿、队头限流、独立流通过、同流保序、全部Wait/Budget、拒绝/背压一次收费、foreign Runtime、继承关闭及控制owner拒绝。六项调度生命周期守卫直接观察原队列候选，覆盖换拥有者、空闲、旧FIFO排空再填、重复等待无额度积累及同组队头不可跳。

正式入口[fair_service_acceptance.py](../tools/network/fair_service_acceptance.py)，目标回执network-fair-service-acceptance-2026-12-02.json；只在实际存在、status=milestone_passed且独立verify通过后认领该核心里程碑。完整门要求原767项加15项共782项共享、根库Network318/Runtime82/User208、no_std/格式/严格Clippy；八项新必要性对照及三项本次提取wire helper的原归属对照，全部在内存中摘门、严格编译后命中指定业务失败；30份历史JSON和663份原保护源码保持。原UDP4/TCP4/listener4/UDP6/TCP6/listener6各新盘与重启，共12次完整exit33只证明旧FIFO路径及资源布局兼容，附原逐帧计费和日志篡改拒绝。

~~~powershell
python -X utf8 -B -u tools/network/fair_service_acceptance.py --full --qemu D:/develop/workspace/rust_workspace/elara_os/target/platform-tools/qemu-20260811/qemu-system-x86_64.exe --zig D:/develop/workspace/rust_workspace/elara_os/target/platform-tools/zig-x86_64-windows-0.14.1/zig.exe --receipt docs/network-fair-service-acceptance-2026-12-02.json
python -X utf8 -B -u tools/network/fair_service_acceptance.py --verify-receipt docs/network-fair-service-acceptance-2026-12-02.json
~~~

该Service核心历史快照只验证入口字节公平，当时SocketProbe仍调用FIFO transmit_owned；真实NIC后续接线与争用验收见上节，不能用本节原单流启动作为争用证据。RX仍worker，多队列/SMP、网络剩余七项和完整用户态NET继续in_progress。只使用私有QEMU hubport，新公网连接0，不修改Windows网络配置。

## 状态、入口与唯一权威

2026-11-30，从 main 的 aef747a5083e6d7d937dc525048d463f167adb8c 创建独立 worktree，在 codex/network-stack 开发。当前已实现范围为**有界 Ethernet/ARP/IPv4/ICMP/UDP/TCP 协议核心、共享资源上的IPv6回环及显式静态Ethernet UDP/TCP、有限NS/NA与DAD及地址族过滤、DNS客户端、Ring3最小用户态DNS/HTTP出网基础，以及独立x86-64/QEMU内核中的现代VirtIO网卡、显式轮询/共享PIC INTx完成门、共享物理页DMA和复位回收**。用户已授权继续补齐完整网络子系统；整体仍为 in_progress，完整范围和当前缺项统一列在下方覆盖矩阵，不把局部验收冒充整个模块完成。

本文件是该模块能力和边界的唯一账本。核心入口为 [mod.rs](../src/network/mod.rs)，运行程序为 [harness.rs](../src/network/harness.rs)，核心验收为 [acceptance.py](../tools/network/acceptance.py)。前轮Socket里程碑入口为[Ring3 UDP4回执](network-socket-acceptance-2026-11-30.json)，复现[socket_acceptance.py](../tools/network/socket_acceptance.py)，该轮回执冻结535项共享测试、原521项身份全部保留加14项新守卫、12项新策略/2项新硬件摘门及58次启动，20a1edd已合main并分别核对两远端。监听历史574项共享测试及77次门见监听节，IPv6历史增量588项/77次门见IPv6节，本轮外网594项/10次门见顶部，TCP通道543项/59次为历史冻结门，该UDP4历史JSON不反填新数量。[统一用户内核IRQ历史回执](network-unified-irq-acceptance-2026-11-30.json)对应已合main并核对两远端的884274a，复现[unified_irq_acceptance.py](../tools/network/unified_irq_acceptance.py)，冻结521项共享源码、根库同名6项路由与17项adapter、7项路由策略和3项新硬件摘门、48次QEMU启动；原Runtime NIC/DMA里程碑c73bcd4已合main并核对两远端，其[历史回执](network-dma-acceptance-2026-11-30.json)，记录515项共享源码（内存53、设备75、网络184、调度策略42、用户运行时144、原接口接线12及新增DMA5）、根库同名17项、原9项加本轮7项策略对照、本轮4项硬件对照及37次QEMU启动。[Runtime共享I/O历史回执](network-runtime-acceptance-2026-11-30.json)对应已合main并核对两远端的903af46，其435/12/9及31次旧硬件启动冻结值不变；当前复现完整数量以顶部IPv6增量和census逐名集合为准，不能把新数量反填旧JSON。[已发包关联历史回执](network-history-acceptance-2026-11-30.json)对应已合main并核对两远端的fbf9b97，其冻结验收为75项设备、184项/105对照核心及原轮询/IRQ NIC、分片、ICMP、待发与旧块设备回归，总计31次启动；其中四次原错误来宾增加发送候选及到期不关联断言，不另加重复启动。[ICMP待发历史回执](network-deferred-acceptance-2026-11-30.json)对应已合main并核对两远端的2aa6a84（168项/88对照、31次启动）；[ICMP错误历史回执](network-icmp-acceptance-2026-11-30.json)对应ae91e75（150项/77对照、29次启动）；[IPv4分片历史回执](network-fragment-acceptance-2026-11-30.json)对应4eb52ae（133项/65对照）；[共享IRQ历史回执](network-irq-acceptance-2026-11-30.json)对应4a5423f（112项/49对照）；[轮询NIC历史回执](network-nic-acceptance-2026-11-30.json)对应f97f3ce，[DNS/TCP回执](network-dns-tcp-acceptance-2026-11-30.json)对应5112615，[TCP历史回执](network-acceptance-2026-11-30.json)对应1350794，此前七份历史JSON及已发包关联JSON均原样保留。[README](../README.md)只维护摘要和入口，不维护第二份能力清单。

## 原队列准确选帧与分片提交核心（2026-12-02）

在已交付18e2cf5之上，[selection核心](../src/network/engine/selection/mod.rs)提供只读`egress_candidates`和准确`transmit_candidate_recorded_with`。仍只有原四深度队列，无新报文池/Runtime/MemoryManager/IoShaper。Queue按逻辑FIFO访问和删除，环绕及中间出队保留其他报文顺序；每个Outbound有独立不回绕u64 ticket，加原分片offset共同定位，不能用旧位置发送替换后的相同字节，也不能重放已推进的片。ticket与16位IPv4 ID独立，耗尽显式返回IdentityExhausted。

选定提交先重验接口实例/代际、当前完整Egress、准确ticket/cursor，并拒绝越过同UDP socket前包（即使目的端不同）、同TCP完整tuple/epoch前包和保守归为单流的所有控制帧。不同socket可以在原队列上交错，IPv4后续片仍从原完整报文取来源。候选观察不耗Budget、不动时钟/history/DAD/cursor；真正提交复用原`transmit_recorded_at_with`和`commit_transmit_at`，旧FIFO接口只是position=0，原预算/时钟/history预检、Accepted提交及ND/DAD、失败保留/撤销门沿原实现。

**此里程碑只完成公平服务所需的安全选帧基础，未实现公平策略。** 原Service、Session、Runtime、ABI、C SDK和真实NIC源码保持原字节，现有SocketProbe仍走原`transmit_owned` FIFO收费；RX仍worker。字节公平、绕过受限owner、优先级、多队列/SMP及覆盖矩阵其余七项继续in_progress。不能把候选数组或非队头发送能力当作DRR、公平吞吐或真实Ring3争用证据。

正式入口[selection_acceptance.py](../tools/network/selection_acceptance.py)，回执文件名network-selection-acceptance-2026-12-02.json；仅实际存在、status=milestone_passed且独立verify通过才认领本核心。完整门要求原751项加16项逐名守卫共767项、根库Network318/Runtime67/User208、独立no_std/指定格式/严格全目标Clippy。十三项新必要性对照加十项原wire/十一项原owner/十项原Egress对照，全部严格编译后命中指定业务失败；包括逻辑环位置、准确删除/分片推进/后端字节、ticket及cursor重放、UDP/TCP/Control顺序、原预算/时钟及DAD提交和ticket耗尽。原六协议各新盘/重启共12次必须完整exit33，保留Shell/块设备/OOM/重启留存及逐帧费用/原wire oracle，48项逐启动归属日志篡改拒绝；29份旧JSON不改。正式回执不覆盖，复现用target/network-selection/下新文件名。

~~~powershell
python -X utf8 -B -u tools/network/selection_acceptance.py --full --qemu D:/develop/workspace/rust_workspace/elara_os/target/platform-tools/qemu-20260811/qemu-system-x86_64.exe --zig D:/develop/workspace/rust_workspace/elara_os/target/platform-tools/zig-x86_64-windows-0.14.1/zig.exe --receipt docs/network-selection-acceptance-2026-12-02.json
python -X utf8 -B -u tools/network/selection_acceptance.py --verify-receipt docs/network-selection-acceptance-2026-12-02.json
~~~

验收只用QEMU私有hubport，无新增公网连接，不修改Windows网络配置。断电周期备份已由用户取消，继续停用checkpoint.py、双盘ZIP及周期任务；普通开发状态照常记录，旧恢复包保留。

## 实际Socket出站wire归属与分账（2026-12-02）

在已交付的39ae69d之上，新增[原Service出站接线](../src/network_runtime/sockets/wire/mod.rs)和[TCP完整来源绑定](../src/network/tcp/channels/wire/mod.rs)。UDP4/6、TCP4/6及listener描述保留真实创建Pid；原syscall49接受连接路径在既有capacity、用户拷贝/pin、权限和metadata预算之后调用accept_for/accept6_for，将独立流记录给实际accept进程。旧无caller的特权accept明确记录UnattributedAccept，不冒充listener创建者；用户ABI与其他provider的原默认行为保留。

Service::transmit_owned只观察原FIFO队头及下一真实帧成本：UDP校验SocketId实例/代际、地址族和完整本地/对端tuple；TCP校验接口、transport epoch、原socket完整tuple，SYN/重传/ACK/FIN均复用原通道，pending子流归属于准确listener。随后复用Runtime::socket_io_owner选择仍持引用的创建者或存活继承者，经原Session::open/transmit、recorded TX及原全局/任务IoShaper实际收费。Wait/Denied不提交或出队，Rejected/Backpressured保留原包且全额收费；不另建Runtime、缓冲池、预算或TCP栈。

ARP/ICMP/ND、未管理报文、无引用流、旧无caller accept及通道退休后尾包均返回带具体原因的Control，而非暗中当作socket费用。WireStats分别记录socket/control的charged/completed。真实Ring3 SocketProbe已走此入口，逐帧打印实际归属并断言两类完成字节之和等于原NIC TX。**当前只完成出站FIFO计费接线；RX仍由原接口worker计费，公平排队、优先级及多队列/SMP网络分工仍未完成。** 创建者桶不足时队头会等待，不把该限制描述为公平服务。

正式入口[wire_charge_acceptance.py](../tools/network/wire_charge_acceptance.py)，正式回执文件名network-wire-charge-acceptance-2026-12-02.json；仅文件实际存在、status=milestone_passed且独立verify通过后认领此里程碑。完整门要求原739项加12项逐名守卫共751项，根库Network302/Runtime67/User208、独立no_std、指定格式及严格全目标Clippy；十项新必要性对照、十一项原owner和十项原Egress对照均须严格编译后命中指定业务断言。UDP4/TCP4/listener4/UDP6/TCP6/listener6各新盘/重启共12次完整exit33，保留原Shell、块设备、OOM、持久重启及独立checksum/完整流/FIN反向ACK/DAD/ND判据；逐帧检查准确接口/费用、UDP/SYN必须为用户socket或listener、控制协议显式分账及总量一致。缺归属、错费用、全部伪装Control及缺汇总四项篡改逐启动独立拒绝；28份旧JSON与原FIFO/分片/Budget/history/Session/owner/生命周期/ABI编码/SDK/NIC/DMA源码原字节保持。

~~~powershell
python -X utf8 -B -u tools/network/wire_charge_acceptance.py --full --qemu D:/develop/workspace/rust_workspace/elara_os/target/platform-tools/qemu-20260811/qemu-system-x86_64.exe --zig D:/develop/workspace/rust_workspace/elara_os/target/platform-tools/zig-x86_64-windows-0.14.1/zig.exe --receipt docs/network-wire-charge-acceptance-2026-12-02.json
python -X utf8 -B -u tools/network/wire_charge_acceptance.py --verify-receipt docs/network-wire-charge-acceptance-2026-12-02.json
~~~

正式回执不覆盖，复现使用target/network-wire-charge/下新文件名。开发阶段751共享、严格Clippy和listener6新盘/重启已通过；初版等待夹具的全局/用户桶同额，无法排除借worker，已改为全局1000000/用户1000/worker100000并增加精确余量断言。指定accept反例已实际触发自定义业务消息，检查器原先误要求包含英文assertion而拒绝；现按准确失败消息、指定测试FAILED及exit101识别，未改生产门或放宽业务预期。只用私有QEMU hubport，新增公网连接0；不改Windows网络。周期断电恢复已取消，旧包保留，不再运行备份脚本或创建周期任务。

## Runtime网络引用归属与继承选择（2026-12-02）

在已交付的6a04297之上，新增[有类型的归属选择](../src/user_runtime/sockets/ownership/mod.rs)及[十项守卫](../src/user_runtime/sockets/ownership/tests.rs)。`Runtime::socket_io_owner`只接受特权调用者提供的真实ServiceKey、服务描述身份、Datagram/Stream/Listener及原创建Pid；校验同provider、准确网络句柄种类、object、owned及至少一项有效读写权限，并复用原`io_owner`的存活检查。创建者仍持引用时优先；否则选择Pid最小的存活持有者，独立于复用后的task槽位。返回Creator/Inherited/Unreferenced，外来或未绑定provider显式拒绝；没有可信worker的隐式回退。

选择只读，不复制Runtime、MemoryManager或IoShaper，不消费预算或保留服务引用。dup/fork关闭最后创建者引用后可由合法继承者接管；exec保留普通引用、清除CLOEXEC；Executing/Zombie、退出清退及TaskKey代际沿原门。通过原`service_io`收费的专项验证覆盖任务预算等待、失败全额保留及继承者自身桶，该选择核心的历史验收本身不证明实际wire计费；新增Service/VirtIO接线、pending listener及尾包费用边界见上节。公平队列和SMP仍未完成。

正式入口[socket_owner_acceptance.py](../tools/network/socket_owner_acceptance.py)，新正式回执文件名network-socket-owner-acceptance-2026-12-02.json；只在其实际存在、status=milestone_passed且独立verify通过后认领此选择核心。完整门要求原729项加十项逐名守卫共739项、根库Network300/Runtime57/User208、no_std/严格Clippy；十一项新摘门和十项原Egress摘门均须严格编译后命中指定业务assertion。UDP4/TCP4/listener4/UDP6/TCP6/listener6各新盘与重启共12次，必须保留原完整Ring3/Shell/块设备/OOM与持久留存验收及独立wire核对；27份旧JSON和原队列/生命周期/预算/ABI/SDK/硬件源码保持原字节。两个原模块仅增加声明与导出。

~~~powershell
python -X utf8 -B -u tools/network/socket_owner_acceptance.py --full --qemu D:/develop/workspace/rust_workspace/elara_os/target/platform-tools/qemu-20260811/qemu-system-x86_64.exe --zig D:/develop/workspace/rust_workspace/elara_os/target/platform-tools/zig-x86_64-windows-0.14.1/zig.exe --receipt docs/network-socket-owner-acceptance-2026-12-02.json
python -X utf8 -B -u tools/network/socket_owner_acceptance.py --verify-receipt docs/network-socket-owner-acceptance-2026-12-02.json
~~~

正式回执不覆盖；复现使用target/network-socket-owner/下新文件名。只用私有QEMU hubport，新增公网连接0，不改Windows网络；用户已取消半小时断电备份，旧恢复包保留，不创建周期任务。后续将Egress来源、真实服务描述、此Runtime选择及原VirtIO逐帧费用接通，再做公平服务和多队列/SMP。

## 原队列出站来源与分片归属核心（2026-12-02）

在已交付的d2d5f77之上，新增[显式来源类型](../src/network/egress/mod.rs)和[原队列只读入口](../src/network/engine/egress/mod.rs)。`peek_egress`从原完整Outbound报文识别IPv4/IPv6 UDP的SocketId实例/代际及完整本地/对端tuple，TCP保留接口实例/代际、当前transport epoch及双族tuple；它们只是可信内核观察，尚不是用户权限或后端发送成功证明。ARP、ICMP4/6、未绑定UDP、未激活TCP及其他控制报文显式分类，不按端口猜用户，也不隐式记给worker。`wire_bytes`为下一真实帧含链路头、padding和当前分片的费用。

IPv4后续分片即使仅剩两字节、已无端口，仍从原完整报文派生同一来源；原队列、分片cursor、过滤、时钟、Budget、history和DAD状态均不由只读观察推进。`transmit_recorded_with_origin`仅给原记录发送回调附加来源，原Budget/history预检、Accepted提交及Backpressured/Rejected保留行为继续沿原实现；原模块只各增加一行声明，不重写发送门。原Runtime/Service/ABI/SDK/VirtIO完全保留，**本轮不认领每socket任务收费、公平排队或多队列/SMP**。

正式入口[egress_acceptance.py](../tools/network/egress_acceptance.py)，新正式回执文件名为network-egress-acceptance-2026-12-02.json；仅实际存在、status=milestone_passed并独立`--verify-receipt`通过才认领此核心里程碑。完整门要求原719加10项逐名共享测试共729项、根库Network300/Runtime57/User198、no_std/严格Clippy及指定格式；十项新摘门与十五项原TCP6对照均先严格编译再命中指定业务assertion。UDP4/TCP4/listener4/UDP6/TCP6/listener6各新盘与重启，共12次原Ring3回归必须完整exit33，保留原Shell/块设备/OOM/留存与独立wire校验。旧26份JSON按原字节保护，不把新增数量反填历史回执。

~~~powershell
python -X utf8 -B -u tools/network/egress_acceptance.py --full --qemu D:/develop/workspace/rust_workspace/elara_os/target/platform-tools/qemu-20260811/qemu-system-x86_64.exe --zig D:/develop/workspace/rust_workspace/elara_os/target/platform-tools/zig-x86_64-windows-0.14.1/zig.exe --receipt docs/network-egress-acceptance-2026-12-02.json
python -X utf8 -B -u tools/network/egress_acceptance.py --verify-receipt docs/network-egress-acceptance-2026-12-02.json
~~~

正式回执不覆盖，复现使用target/network-wire-attribution/下新文件名。开发分片夹具曾误用禁止分片send_udp，读取原门后仅改用已有send_udp_fragmented；peer端口反例的未使用变量及分片锚点歧义均曾被严格工具拒绝，没有计为反例通过。修正反例本身后正式完整重跑，不放宽生产门或测试期望。仅私有QEMU hubport，新公网连接0，不改Windows网络。后续继续同provider/网络类型/活引用的Runtime owner与继承接管，再接原Service/VirtIO按socket计费及公平服务。

## IPv6共享backlog真实Ring3（2026-12-02）

在已合main并分别核对两远端的e0418f5之上，新增[真实C程序](../src/user_runtime/apps/network_listener6/mod.c)及network-listener6-probe feature；复用原4槽Pool、128字节调用者缓冲、TCP6独立授权、原Runtime/syscall49/C SDK、两VirtIO、DAD/ND和原就绪IPC。IPC只传启动状态；两条TCP连接共传512字节含NUL请求和384字节二进制回复。最后listener引用关闭后才允许发送载荷，错误地址族accept不能消费，dup/关闭及退出回收沿原门；原TCP6单流fork/exec另作回归。

正式入口为[listener6_ring3_acceptance.py](../tools/network/listener6_ring3_acceptance.py)，独立[字节与OOM证据校验](../tools/network/listener6_ring3_wire.py)。新正式文件名network-listener6-ring3-acceptance-2026-12-02.json；仅该文件实际存在、status=milestone_passed且独立--verify-receipt通过才认领里程碑。target候选两次exit33和开发反例不替代以下完整门；25份历史JSON原字节保持，不反填719/20到旧回执。

- 719项原同源测试逐名保持，根库Network290/Runtime57/User198、独立no_std、严格全目标Clippy及指定格式检查通过；原核心、Service、用户ABI/SDK及全部旧测试按前轮SHA256逐文件保持。
- INTx/MSI-X块设备共存和max/XSAVE、core2duo/FXSAVE四组合各新盘/重启，共8次真实IPv6共享backlog启动；NIC仍是共享INTx，不外推网络MSI-X或SMP分工。UDP4/TCP4/listener4/UDP6/TCP6各重跑新盘/重启，共10次旧协议完整回归，含原块设备、Shell、OOM与持久重启。
- 两项实际Ring3反例必须先严格构建/Clippy，再分别触发server Code211/213及RING3_SOCKET_PROGRAM、exit35；SDK错误监听族与实际accept6分发缺失都不能以编译失败或超时算通过。完整共20次启动，18个exit33、2个指定exit35。
- 每次独立解Ethernet/IPv6/ND/TCP，核对地址/端口/checksum、两组完整握手、DAD实际handoff后等待1000ms、精确512/384字节及4个FIN的真实相反方向ACK、最后listener关闭后传输、零actor/socket/reference及精确wire费用。12项篡改独立拒绝checksum、有效checksum下的载荷/端口、过早DAD、缺监听就绪/关闭、缺第二流FIN/反向ACK、缺OOM容量/low不足/high仍可容纳/缺实际OOM。

OOM前置判据修订：旧初始free>1088把特定内核链接大小当作压力证明，代码多一页即拒绝。原[program.S](../src/user_runtime/apps/program.S)两段256+250页mmap、逐字填充与checksum、原20MiB/优先级/停止重试和完整回收断言均保留；改在两个low任务已spawn后证明free>=1012，在两low实际checksum完成后第三task已spawn时证明free<506，并打印独立证据。候选实测low_free=1082、high_free=67、victims=1/survivors=2/retries=1、completed=0x7且回收1088页；此为候选数字，正式实际数逐次由回执保留。不是调RAM、缩小负载、加等待或删实际OOM门。此前构造器/cold/分配优化候选均撤销，未进入正式源码。

~~~powershell
python -X utf8 -B -u tools/network/listener6_ring3_acceptance.py --stage full --qemu D:/develop/workspace/rust_workspace/elara_os/target/platform-tools/qemu-20260811/qemu-system-x86_64.exe --zig D:/develop/workspace/rust_workspace/elara_os/target/platform-tools/zig-x86_64-windows-0.14.1/zig.exe --receipt docs/network-listener6-ring3-acceptance-2026-12-02.json
python -X utf8 -B -u tools/network/listener6_ring3_acceptance.py --verify-receipt docs/network-listener6-ring3-acceptance-2026-12-02.json
~~~

正式回执不覆盖，当前源码重跑须为--receipt选择target/network-listener6-ring3/下尚不存在的JSON。仅QEMU私有hubport，公网连接0，不改Windows网络。IPv6公网、RA/SLAAC/完整NUD、每socket wire任务归属/公平队列、多队列/SMP、其余覆盖矩阵及完整用户态NET仍in_progress。

## IPv6 listener 原 Runtime、用户 ABI 与 SDK（2026-12-02）

在已交付的2e5f35c核心之上，原[Service监听器](../src/network_runtime/sockets/listeners/mod.rs)接入open_listener6/accept6；沿用原TcpListen、监听与流描述、四槽Pool、端口历史及引用回收。必须具备独立TCP6授权，TCP4/UDP6授权不借用；本地端口和方向在占用缓冲前核对，accept在发布流前核对完整IPv6 peer前缀/端口，拒绝时释放该流原缓冲。错误地址族返回Invalid且不消费连接，最后listener关闭不关闭已accept流。

原[syscall49](../src/user_runtime/sockets/mod.rs)新增protocol=8共享IPv6监听和op=6 accept6；既有protocol1..7及op0..5的字面布局保留。监听请求为[8,local_port,0,0,rights,cloexec,backlog,0]，backlog仍1..=4；accept6请求沿用[listener,optional_peer_ptr,rights,cloexec,blocking,0,0,0]，peer精确20字节（16字节网络序地址、LE u16端口及零u16）。先预检并pin完整跨页写区和句柄容量，再使用原任务元数据预算；Again阻塞/中断/重启仍核对原provider，等待前释放pin。accepted仍是原NetworkStream，dup/fork/exit沿原引用门。

[原C SDK](../src/user_runtime/sdk/elara.h)新增el_tcp6_listen_backlog、el_tcp6_accept及大小断言的el_socket_address6。新增17项逐名同源测试：7项真实协议provider、1项真实Service经syscall49的双连接二进制收发与退出回收、9项用户内存/权限/预算/阻塞/继承守卫；原702项身份保留，总719项。独立SDK工具对未修改头文件作freestanding ELF64严格编译，并在仅拦截el_call的Windows模型执行50组实际wrapper编码检查；LLP64模型仅替换整数typedef，不模拟网络，不计Ring3。

正式入口为[listener6_runtime_acceptance.py](../tools/network/listener6_runtime_acceptance.py)，新回执为[Runtime正式JSON](network-listener6-runtime-acceptance-2026-12-02.json)。完整门须通过719共享、根库Network290/Runtime57/User198、独立no_std、严格全目标Clippy/指定格式检查；18项新Rust门和2项C编码门、26项原TCP6 Runtime及8项原IPv6监听核心门全部重新严格编译并命中指定断言。24份历史JSON及其余源码原字节保留。只在完整门与独立verify均通过后认领该里程碑；普通运行/--controls仅development_passed。

~~~powershell
python -X utf8 -B -u tools/network/listener6_runtime_acceptance.py --full --zig D:/develop/workspace/rust_workspace/elara_os/target/platform-tools/zig-x86_64-windows-0.14.1/zig.exe --receipt docs/network-listener6-runtime-acceptance-2026-12-02.json
python -X utf8 -B -u tools/network/listener6_runtime_acceptance.py --verify-receipt docs/network-listener6-runtime-acceptance-2026-12-02.json
~~~

不覆盖正式回执；当前源码重跑应给--receipt指定target/network-listener6-runtime/下尚不存在的JSON。本轮fresh_qemu_boots=0；真实IPv6共享backlog Ring3尚待下一里程碑，不能将宿主ABI同源测试或旧TCP6单流Ring3当作本轮硬件证据。IPv6公网、RA/完整NUD、每socket wire归属/公平服务、多队列/SMP及其余覆盖矩阵仍未交付，整体网络和完整用户态NET继续in_progress。所有工具不改Windows网络配置，不使用宿主socket。

开发修订：首次编译的兄弟模块policy可见性和有界长度类型错误已局部修正；测试句柄改用Copy值避免临时快照借用。Clippy只折叠等价嵌套if。曾误跑全仓cargo fmt --check，发现原无关文件既有格式差异，未修改它们；正式格式门继续沿用已有限定文件清单并加入本轮文件，不降低门或重新格式化全仓。首轮完整门在accept6分发变异中因V6未构造而被严格编译拒绝，不计通过；反例仅保留V6构造、仍故意调用V4，开发预检已先严格编译成功再命中指定accept6断言，随后全部重跑。

## IPv6共享listener/backlog核心（2026-12-02，历史702项快照）

在已交付的ead2f22之上，原[Pool监听器](../src/network/tcp/channels/listeners/mod.rs)新增bind_listener6/accept6及Accepted6；与IPv4共用原四组调用者缓冲、端口历史、ListenerId代际、半开和已完成连接共同占用的1..=4 backlog、按首次握手完成序号的FIFO。内部ready只持Channel，按显式地址族和原owner验证后才出队；错族不弹出、不转移所有权。accept后缓冲归独立流所有，listener关闭只清退未accept连接；缓冲耗尽以buffer_wait报告，不另建池或扩大资源。

[六项新增测试](../src/network/tcp/channels/listeners/ipv6_tests.rs)使用真实Ethernet/ND/DAD/IPv6 TCP：扣住并逆序投递最终ACK验证完成FIFO，覆盖含NUL数据、监听关闭后已accept流存活、两侧错族不出队、backlog边界和半开占槽、外来及旧代际、共享端口跨族/legacy绕过拒绝、RST精确清退及原缓冲重装。ACK捕获按真实线包推进，不能用SynReceived推断两最终ACK在同轮产生。

正式入口为[listener6_acceptance.py](../tools/network/listener6_acceptance.py)，回执为[本轮核心JSON](network-listener6-core-acceptance-2026-12-02.json)。完整门要求原696加上述6项逐名通过（合702项，network290），根库Network/Runtime/User同名回归、no_std和严格全目标Clippy/格式通过；8项新摘门及15项原TCP6摘门均须先严格编译，再命中指定业务断言。原TCP6公开程序独立线包oracle及其篡改对照重跑；UDP4/TCP4/listener4/UDP6各新盘/重启8次，加原TCP6 Ring3新盘/重启2次，共10次完整exit33。23份此前JSON原字节保持，未触及原Runtime、用户ABI、SDK、Ring3源码。仅完整命令及独立verify成功才记该核心里程碑验收；--controls仅开发预检，不能替代完整回执。

复现（QEMU/Zig使用已存在的平台工具路径）：

~~~powershell
python -X utf8 -B -u tools/network/listener6_acceptance.py --full --qemu D:/develop/workspace/rust_workspace/elara_os/target/platform-tools/qemu-20260811/qemu-system-x86_64.exe --zig D:/develop/workspace/rust_workspace/elara_os/target/platform-tools/zig-x86_64-windows-0.14.1/zig.exe --receipt target/network-listener6/reproduction.json
python -X utf8 -B -u tools/network/listener6_acceptance.py --verify-receipt docs/network-listener6-core-acceptance-2026-12-02.json
~~~

此历史轮只是IPv6共享监听核心；既有TCP6 Ring3作为回归，不能算新listener6 ABI的Ring3证据。新增Runtime/用户ABI/SDK见顶部；真实IPv6共享backlog Ring3、IPv6公网、RA/完整NUD、每socket wire任务归属/公平服务、多队列/SMP、配置服务、NAT/桥/VLAN、DNSSEC/NSS/权限、VPN/TLS/完整HTTP和Shell诊断仍在覆盖矩阵中。历史JSON原字节保留，在其原源码快照核对；当前源码以顶部新门为准。无公网连接，不修改Windows网络配置，不扩大栈、容量、内存或等待阈值。

## TCP6 真实 Ring3、VirtIO 与 IPC 对象类型隔离（2026-12-02）

在已合main并核对双远端的1e9d8ba之上，新增[Ring3 TCP6程序](../src/user_runtime/apps/network_tcp6.c)和[最小授权探针](../src/user_runtime/baremetal/socket_probe/tcp6/mod.rs)，继续复用原Network、TCP Pool、Service、syscall49、C SDK、Runtime/IoShaper、MemoryManager、IoOwner和两张VirtIO。IPv6静态地址、DAD/ND使用原UDP6 worker；只增加协议标签，旧UDP6日志字面值保持。探针选用128字节调用者收发缓冲验证部分写，不扩大生产容量、内存、等待次数或阈值。

完整入口为[tcp6_ring3_acceptance.py](../tools/network/tcp6_ring3_acceptance.py)，[独立线包校验](../tools/network/tcp6_ring3_wire.py)。正式回执文件名network-tcp6-ring3-acceptance-2026-12-02.json；仅实际存在、status=milestone_passed且--verify-receipt成功才认领完整里程碑。开发probe已实际通过INTx/max两次新盘/重启；不能以这两次代替以下完整门。22份历史JSON保持原字节，之前各节的695/675等数字是各轮冻结历史，不反填新数值。

- 本地IPC只传listen成功的readiness，任何TCP SYN必须在该标记之后；网络载荷全走原ABI与真实Ethernet/VirtIO。主动连接遇DAD Tentative返回Again，用户通过原sleep重试，不绕DAD；独立线包同时核对两端DAD探针实际后端接受后1000ms才Preferred，以及双向NS/NA、完整128位地址、端口和伪首部checksum。
- 用户程序逐个拒绝未授权TCP4、UDP6、错误IPv6地址、本地端口和对端端口，覆盖dup、client fork/exec/cloexec及退出清退。256字节含NUL请求首次实际只写128字节，服务端13字节短读、收到EOF后回复15字节，客户端3字节短读和双向半关闭。FinAcknowledged/ClosedUnconfirmed仅用于本地退场；独立序号流必须证明两个FIN后都有真正反向ACK，不能把ClosedUnconfirmed当对端证据。
- 首次真实启动发现原generic read/write漏掉NetworkStream类型。网络与IPC对象号各有独立命名空间，不能按相同整数互通。[新增隔离回归](../src/user_runtime/sockets/isolation/tests.rs)先在原实现精确构造对象号碰撞，严格编译后真实读到Return(1)，再在[原公共入口](../src/user_runtime/syscall.rs)加入NetworkStream早拒；TCP4/TCP6的0/1/22/23及长度1/0必须在预算、pin和IPC查找前返回Invalid，双向IPC原字节保留。其余原网络核心、Service、Socket ABI/SDK及既有业务守卫保持；测试fixture仅增加可指定对象号，完整集合逐名保留原695项加此1项，总696项。

完整门要求696共享、根库network_runtime49/user_runtime189、no_std/全目标严格Clippy/格式和C严格freestanding构建；TCP6在INTx/MSI-X块设备共存配置各跑max/XSAVE与core2duo/FXSAVE，四组合各新盘/重启共8次。NIC仍走原共享INTx，不能外推为NIC MSI-X或网络SMP分工。UDP4/TCP4/listener4/UDP6各重跑新盘/重启共8次；另2项真实Ring3变异须严格构建后命中RING3_SOCKET_PROGRAM，合计18次（16次exit33、2次指定exit35）。新增IPC类型门摘除另以严格编译后指定Return(1)/Invalid断言验证；7项独立线包篡改分别验证checksum、有效checksum下的载荷与端口、提前DAD、缺FIN、缺反向ACK和缺readiness。超时或编译失败不计必要性。

```powershell
python -X utf8 -B -u tools/network/tcp6_ring3_acceptance.py --stage full --qemu D:/develop/workspace/rust_workspace/elara_os/target/platform-tools/qemu-20260811/qemu-system-x86_64.exe --zig D:/develop/workspace/rust_workspace/elara_os/target/platform-tools/zig-x86_64-windows-0.14.1/zig.exe --receipt docs/network-tcp6-ring3-acceptance-2026-12-02.json
python -X utf8 -B -u tools/network/tcp6_ring3_acceptance.py --verify-receipt docs/network-tcp6-ring3-acceptance-2026-12-02.json
```

本轮仅QEMU私有hubport，没有新IPv4/IPv6公网连接，不改Windows网卡、路由、DNS、代理、防火墙、服务、驱动或注册表。开发修订：新探针曾错假定半关闭发送应EPIPE，读原tcp_ready后纠正为既有精确EIO(5)，生产语义未改；首个线包oracle篡改删除带ACK的server FIN时先触发缺ACK，现先核对双向流结构再核对反向ACK，所有原断言保持。启动IPC在listen-ready后增加客户端开流成功回执，客户端开流失败后服务端读EOF明确退出，避免指定失败对照拖到watchdog；IPC不传网络载荷。后续仍需TCP6共享backlog、RA/完整NUD、每socket wire归属/公平服务、多队列/SMP、配置服务、DNSSEC/NSS/权限、TLS及覆盖矩阵其余项；整体仍in_progress。

## TCP6 原 Runtime、syscall49 与 C SDK（2026-12-02，历史冻结里程碑）

在144cdfd静态TCP6核心之上接入[原Service授权与开流](../src/network_runtime/sockets/tcp6/mod.rs)、[原64字节ABI](../src/user_runtime/sockets/tcp6/mod.rs)和[原C SDK](../src/user_runtime/sdk/elara.h)。完整入口为[tcp6_runtime_acceptance.py](../tools/network/tcp6_runtime_acceptance.py)，正式回执文件名network-tcp6-runtime-acceptance-2026-12-02.json；仅文件实际存在、status=milestone_passed且--verify-receipt成功才认领本里程碑。静态TCP6核心58份文件必须逐字节保持前轮回执，21份历史JSON不修改。整体七项与用户态NET仍in_progress。

- syscall49 open protocol6的八个u64为[6,local_port,IPv6高64位大端整数,低64位大端整数,rights,cloexec,peer_port,0]；protocol7为[7,local_port,0,0,rights,cloexec,0,0]，仅一个被动流，不能当共享listener或accept backlog。原UDP4/TCP4/listener4/UDP6布局不变；原未知协议负例从6改8，继续拒绝未知协议，不能把新增合法6/7当畸形输入。
- Tcp6Open、独立Protocol::Tcp6及PolicySet::quadruple允许每进程显式持有四种互不合并的授权。四个授权槽只存权限，不增加原4个TCP通道、8个数据报描述、缓冲容量或预算；本地/远端端口、完整IPv6前缀、单播、读写方向分别检查。后台poll_tcp和同步tcp_ready复用同一个按族peer门；被拒被动流立即释放通道，继承引用保留拒绝墓碑直至全部关闭。
- 原NetworkStream句柄、send/receive/shutdown/quiescence、原Runtime/IoShaper/用户拷贝、阻塞唤醒/可中断重启、dup/fork/exec/cloexec/exit继续复用。旧provider默认open_tcp6明确NotImplemented，无UDP或IPv4隐式回退。C SDK增加el_tcp6_connect和el_tcp6_listen，严格freestanding编译只算编译证据。
- 20项新增开发测试加原15项TCP6核心已实际通过；新增项含完整syscall49→实际Service→原Network/Pool的256字节部分发送、13/115字节短读、双向EOF/FIN、dup和退出回收，以及两个Ethernet接口DAD/ND/20字节TCP6传输。四协议全部24种授权顺序、原4通道耗尽和释放再用、地址/方向拒绝、pin归还、错误provider及继承失败回滚均有独立判据。后台拒绝先验证原被动端口可重新打开，防止同步拒绝掩盖后台漏门。

完整门要求原675项逐名保留加20项，总695项（network284/network_runtime49/user_runtime182）；根库network284/network_runtime49/user_runtime188、no_std、全目标严格Clippy/格式、真实SDK ELF64编译、26项必要性摘门均须通过。每个变异必须先-D warnings编译成功，再命中指定业务断言；编译失败不算门有效。摘门预检曾错误复用旧IPv4-only依赖缓存，现统一由锁定离线Cargo解析当前feature，不修改依赖版本或历史回执。没有新QEMU启动、TCP6 Ring3或公网证据，旧IPv4公网/UDP6 Ring3结果不当本轮重跑。

~~~powershell
python -X utf8 -B -u tools/network/tcp6_runtime_acceptance.py --full --zig D:/develop/workspace/rust_workspace/elara_os/target/platform-tools/zig-x86_64-windows-0.14.1/zig.exe --receipt docs/network-tcp6-runtime-acceptance-2026-12-02.json
python -X utf8 -B -u tools/network/tcp6_runtime_acceptance.py --verify-receipt docs/network-tcp6-runtime-acceptance-2026-12-02.json
~~~

正式回执不可覆盖，复验须另选target/network-tcp6-runtime/下新JSON。普通/--controls只输出development_passed，运行中冻结README、本账本及源码/工具。新增Ethernet夹具最初在默认测试栈构造大Service临时副本导致栈溢出，改为分离构造再attach原Pool，默认栈35项通过；未修改生产核心、旧业务门、栈、内存、等待次数或阈值。后续接真实TCP6 Ring3、IPv6共享backlog、RA/完整NUD与每socket wire归属/公平服务；绝不修改Windows网络配置。

## 静态 TCP6 原核心与可复用通道（2026-12-02）

在4709e3a真实UDP6 Ring3基线上，[TCP6入口](../src/network/tcp/ipv6/mod.rs)、[双族tuple](../src/network/tcp/flow/mod.rs)、[原引擎接线](../src/network/engine/ipv6_tcp/mod.rs)及[原Pool扩展](../src/network/tcp/channels/ipv6/mod.rs)复用同一个tcp::Service、SocketSet、4槽描述、调用者rx/tx、原端口历史位图和原Network接口代际。IPv4接口继续运行时可懒接静态IPv6地址，初始化路由失败会撤销新地址；不创建第二套Runtime、协议池、宿主Socket或worker。

- connect6/listen6/reconnect6/listen6_reserved/accept6及Pool connect6/listen6/peer6沿原Reno、绝对时钟、过滤、DAD Preferred、ND、MTU及预算门。单个被动通道仍只接一条流；IPv6共享监听/backlog/accept尚未接入。全Service保守地禁止同一个数值本地端口跨族复用；仅原被动槽可重用自身原族原端口，不能换族绕过历史门。
- 双族共用原4槽TCP接收FIFO、4槽staging和接口TX；端点携带显式AddressFamily/IpAddress，Resolving6携带IPv6下一跳。FIN观察、staging/core TX/RX清退和peer隔离均走双族tuple。Closed仍是ClosedUnconfirmed，不把reset/timeout/被动Closed误报为FIN已确认；这也不代表DMA停止证明。
- 开发15项已通过，涵盖真实Ethernet/ND双向流与半关闭、::1、双族共享4槽、Pool并存/释放/再用、跨族端口历史、原身份/缓冲回滚、原过滤/预算及伪源/MTU/陈旧lease拒绝。同源[公开可执行程序](../src/network/tcp/ipv6/harness.rs)使用16字节缓冲，实际20字节二进制请求和15字节回包、5/3字节分段读取，独立Python按16帧复核两端DAD/NS/NA、IPv6伪首部校验和、完整流序号与双方FIN确认，并要求四项oracle篡改被拒绝。

完整门入口为[tcp6_acceptance.py](../tools/network/tcp6_acceptance.py)，[独立字节判据](../tools/network/tcp6_wire.py)。正式回执为network-tcp6-core-acceptance-2026-12-02.json；只有实际存在、status=milestone_passed且--verify-receipt成功才认领本里程碑。要求原660项逐名身份保留加15项，总675项（network284），根库network284/network_runtime39/user_runtime178、no_std、全目标严格Clippy/格式；15项关键摘门均先-D warnings编译成功，再命中指定业务断言。因原smoltcp增加proto-ipv6，同源重建UDP4/TCP4/共享监听4/UDP6四条真实Ring3场景，每条新盘/重启共8次；只用QEMU私有hubport，原块设备与Shell测试也必须完成。20份历史JSON原字节不变，不把旧77/16/10次或旧外网当本轮结果。

~~~powershell
python -X utf8 -B -u tools/network/tcp6_acceptance.py --full --qemu D:/develop/workspace/rust_workspace/elara_os/target/platform-tools/qemu-20260811/qemu-system-x86_64.exe --zig D:/develop/workspace/rust_workspace/elara_os/target/platform-tools/zig-x86_64-windows-0.14.1/zig.exe --receipt docs/network-tcp6-core-acceptance-2026-12-02.json
python -X utf8 -B -u tools/network/tcp6_acceptance.py --verify-receipt docs/network-tcp6-core-acceptance-2026-12-02.json
.\target\network-tcp6\tcp6-stream.exe
~~~

正式回执不可覆盖，重验另选target/network-tcp6/中新的JSON。普通/--controls只生成development_passed。运行中冻结本账本、README及全部源码/工具。修订记录：初版新测要求被动Closed也FinAcknowledged，与原契约不符，现场诊断实际11/6字节已送达、TimeWait/Closed后仅修新判据；reserve占唯一槽后误用要求空槽的free()，改为验证unused_port。新IPv4测试夹具须剥离Ethernet最小帧填充，畸形源/端口夹具须独立修复校验和以命中目标门；没有改原协议门、旧测试、栈、内存、等待次数或业务阈值。

本核心里程碑当时未接TCP6 Runtime权限、syscall49、C SDK，后续接线与正式回执条件见上节；真实Ring3 TCP6、IPv6共享listener/backlog、IPv6公网、RA/SLAAC/完整NUD/扩展头等仍待补。整体七项和用户态NET继续in_progress；绝不修改Windows网络配置。

## 真实 UDP6 Ring3、VirtIO 与 DAD/ND（2026-12-02）

在d4ae2a9原Service/syscall49增量上，仅为原统一用户内核增加network-udp6-probe选择和[受信IPv6接线](../src/user_runtime/baremetal/socket_probe/udp6/mod.rs)，沿用原[SocketProbe](../src/user_runtime/baremetal/socket_probe.rs)、两块VirtIO、同一个Runtime/IoShaper/MemoryManager/DMA及8槽数据报池。[真实用户程序](../src/user_runtime/apps/network6.c)通过原C SDK执行，不使用宿主Socket代替。当前开发双启动已实际通过；正式完整验收入口为[udp6_ring3_acceptance.py](../tools/network/udp6_ring3_acceptance.py)，正式回执文件名network-udp6-ring3-acceptance-2026-12-02.json，仅其实际存在、status=milestone_passed且--verify-receipt成功才认领里程碑。整体网络与完整用户态NET仍in_progress。

- 两个2001:db8::1/64与2001:db8::2/64静态测试地址只用于QEMU私有hub；显式DAD零初始延迟仅是该封闭测试的确定性输入，不代表生产随机熵、RA或自动配置。原worker在同一单调时间批量poll两接口，不由用户调用推进时钟。两个真实多播DAD NS经VirtIO提交后等待至少1000ms，再允许UDP；两边各有真实NS/NA邻居解析，不手填邻居缓存。
- 原syscall49 protocol5、独立IPv6权限、阻塞唤醒、短缓冲不消费、零长度数据报、dup、fork/exec/cloexec、显式close和exit回收贯通。实际程序还拒绝同端口IPv4请求、错误IPv6对端及未授权本地端口；每次成功启动5个双向数据报，11帧，真实收发各1003字节，最后actors/sockets/references均为0，原物理页和VFS描述恢复。
- Python独立按UART记录逐帧复算Ethernet/IPv6/ICMPv6/UDP地址、端口、报文边界、NS/NA选项、单播/多播映射与强制校验和，并检查DAD ProbeQueued/Waiting/Preferred的时序。篡改UDP负载校验和和提前Preferred的两项判据自检必须拒绝，不仅检查日志中的OK。
- 正式门重新执行660项共享原名身份、原根库network_runtime39/user_runtime178、no_std/全目标严格Clippy、格式及C用户程序严格编译。INTx/MSI-X块设备共存路径各跑max/XSAVE与core2duo/FXSAVE，四组合各新盘/重启两次，共8次真实UDP6启动；NIC仍为原共享INTx，不冒充NIC MSI-X或网络SMP分工。另重跑UDP4/TCP4/共享监听各2次，共6次；2项摘门独立严格构建，SDK地址高低64位互换、实际open分发禁用须在Ring3触发RING3_SOCKET_PROGRAM断言。总16次，14正例exit33、2指定反例exit35，超时/编译失败不算通过。
- 原Network/Service/ABI/SDK/策略及既有守卫逐文件保持d4ae2a9正式回执字节，23项旧授权摘门仅引用历史回执，不冒充本轮重跑；19份历史JSON不变。该轮没有IPv6公网、物理网卡或新IPv4公网证据，全部网络backend仅hubport，127.0.0.1 UART仅控制台，不改Windows网络配置。

~~~powershell
python -X utf8 -B -u tools/network/udp6_ring3_acceptance.py --stage full --qemu D:/develop/workspace/rust_workspace/elara_os/target/platform-tools/qemu-20260811/qemu-system-x86_64.exe --zig D:/develop/workspace/rust_workspace/elara_os/target/platform-tools/zig-x86_64-windows-0.14.1/zig.exe --receipt docs/network-udp6-ring3-acceptance-2026-12-02.json
python -X utf8 -B -u tools/network/udp6_ring3_acceptance.py --verify-receipt docs/network-udp6-ring3-acceptance-2026-12-02.json
~~~

复验须另选新的target/回执路径，不覆盖历史正式JSON。probe/controls只能输出development_passed。开发修订：首轮来宾完成全部原场景并exit33，但新工具日志正则在写入时丢失数字转义，故整轮exit1且未生成通过回执；仅将数字模式改成无转义的[0-9]并重新完整执行，未改生产拒绝条件或缩短DAD。接下来继续TCP6/RA/完整NUD、每socket wire归属/公平服务、配置服务、TLS与其余覆盖矩阵。

## Connected UDP6 原服务与用户 ABI（2026-12-02）

当前增量沿原[Service与独立IPv6授权](../src/network_runtime/sockets/udp6/mod.rs)、[用户请求解码](../src/user_runtime/sockets/udp6/mod.rs)、[C SDK](../src/user_runtime/sdk/elara.h)接入。正式验收入口为[udp6_runtime_acceptance.py](../tools/network/udp6_runtime_acceptance.py)，正式回执文件名network-udp6-runtime-acceptance-2026-12-02.json；只有完整门实际成功、status=milestone_passed且源码冻结一致才认领。本节是d4ae2a9共享Rust用户ABI历史证据；本轮真实UDP6 Ring3见上一节，公网仍未验收，完整网络与用户态NET仍in_progress。

- 原syscall49的64字节/八个小端u64请求新增open protocol=5：[5,local_port,IPv6高64位大端整数,低64位大端整数,rights,cloexec,peer_port,0]。C SDK的el_udp6_open接收16个网络序字节；旧protocol1..4及保留字段规则保持。端口1..=65535、rights1..=3、cloexec0/1在backend和计费前校验。
- 显式SocketAddress6/Udp6Open与独立UDP6 Policy验证128位规范前缀、本地/远端端口范围、读写权及单播对端，拒绝未指定/组播/IPv4映射地址。PolicySet增加第三个授权元数据槽和triple，重复族/传输拒绝，不合并范围，不默认扩权；原接口实例及Runtime身份、继承和撤销门保留。
- UDP4/UDP6仍共用原8个数据报description及原Network的8个socket池，没有新增socket池。Peer为显式V4/V6类型，connected receive过滤错误peer，短缓冲不消费合法数据报，支持真实零长度数据报。MTU1500最多1452字节IPv6 UDP载荷，MTU1280最多1232，不隐式分片。
- 原Kind::Network、用户拷贝/pin、原TaskKey/IoShaper、阻塞唤醒/中断重启、dup/fork/exec/cloexec/显式spawn和退出清退复用。可信worker按Service既有单调now_ms批量poll各接口DAD，Tentative返回Again，Duplicate返回Io；不由用户请求隐式推进时钟。

完整门要求原643项逐名身份保留加17项新增，总660项（network269、network_runtime39、user_runtime172等）；根库同名network269/network_runtime39/user_runtime178（含原6项host-only），no_std/全目标Clippy、格式及C SDK freestanding严格编译。23项指定对照须严格编译成功并命中业务断言，覆盖独立授权、前缀/端口/方向、固定peer、地址字节序/ABI、原预算、用户写权限/pin、provider身份、retain和cloexec。实际syscall49双向整链走原Service与Network；可信输入夹具只通过原read/usercopy填充请求，不模拟网络收发。原Network核心52份文件与ND已验收原字节核对；历史70项ND/IPv6/DNS对照仅引用其冻结回执，不冒充本轮重跑。18份历史JSON保持原字节。

~~~powershell
python -X utf8 -B -u tools/network/udp6_runtime_acceptance.py --full --zig D:/develop/workspace/rust_workspace/elara_os/target/platform-tools/zig-x86_64-windows-0.14.1/zig.exe --receipt docs/network-udp6-runtime-acceptance-2026-12-02.json
python -X utf8 -B -u tools/network/udp6_runtime_acceptance.py --verify-receipt docs/network-udp6-runtime-acceptance-2026-12-02.json
.\target\network-socket\shared-tests.exe network_runtime::tests::socket_tests::udp6_tests::udp6_syscall49_uses_actual_service_network_bidirectional_datagrams_and_exit_cleanup --exact --nocapture
~~~

复验指定新的target/回执路径；不得覆盖历史正式JSON。普通门和--controls只产生development_passed；fresh_qemu_boots=0、host_socket_operations=0且不修改Windows网络配置。接下来继续真实UDP6 Ring3/VirtIO/ND、TCP6、RA/SLAAC、每socket wire归属与公平队列/SMP及其余矩阵。C SDK本轮只有严格编译证据，不外推为真实用户机执行。开发修订：测试曾误用没有Debug实现的Kind做assert_eq，改用原枚举的matches断言，不为测试改生产类型或放宽条件。

## IPv6 Ethernet UDP、有限 ND 与 DAD（2026-12-02）

历史643项增量（65d970c，已合main并双推核对）入口为[ND报文与配置](../src/network/ipv6/nd/mod.rs)、[原Network接线](../src/network/engine/ipv6_nd/mod.rs)、[同源测试](../src/network/ipv6/nd/tests.rs)、[公开API程序](../src/network/ipv6/nd/harness.rs)及[完整验收工具](../tools/network/ipv6_nd_acceptance.py)。正式回执文件名为network-ipv6-nd-acceptance-2026-12-02.json；仅其实际存在、status=milestone_passed且冻结一致才认领本里程碑。整体网络和完整用户态NET仍in_progress；本节不表示已经接通IPv6 Ring3或公网。

- 原Ethernet接口可显式configure_ipv6一个静态单播地址、前缀及可选同链路/链路本地网关，MTU须1280..=1500。前缀内直达，前缀外经静态网关；链路本地源不得经网关离开本链路。无隐式地址、RA、SLAAC或配置服务；更换地址须移除/重建接口并更新句柄。::1旧API和默认IPv4 API保留；IPv6返回SendOutcome<Ipv6>，解析下一跳不伪装为IPv4。
- DAD状态显式区分ProbeNeeded、ProbeQueued、ProbeSubmitted、Waiting、Preferred、Duplicate、ClockExhausted。调用者提供0..=1000ms初始随机延迟并主动poll；只发一份NS。探测进入原TX队列不启动等待，Budget不足、backend Backpressured/Rejected均不推进；真实Accepted后，下次poll才用新的单调时钟锚定1000ms等待，避免无时间参数的TX门借旧入队时间提前通过。这里Accepted是后端取得帧所有权，不是物理发包完成证明。
- Tentative地址可bind但不能发送/接收UDP；有效冲突NS/NA将其标Duplicate并清退IPv6待发，时间溢出保持不可用。策略丢弃尚未交付的DAD探测会重置需探测状态；链路断开清原IPv6接收/邻居/待发，重连重新DAD。来自自身MAC的反射不视为远端冲突；不宣称能区分克隆MAC与本地反射。
- IPv4/IPv6共用每接口原8个邻居槽，使用有类型地址区分；共用原8个socket、每队列4项、过滤、Budget和接口生命周期。NS/NA严格检查Hop Limit 255、Code 0、ICMPv6伪首部校验和、最小长度、有效target、非零有界选项及已知LLA唯一/8字节/与Ethernet源一致；未知选项按长度跳过。DAD源::仅允许对应solicited-node目的且无SLLA。只放行本地址solicited-node与all-nodes所需的ND，IPv6目的与33:33映射须精确对应。
- NA只有匹配原live Pending、至少一份NS已实际交付、未过绝对期限、Solicited且目的为本地址并带TLLA时才学习；无请求/未交付/到期广告不污染邻居。回答NS不把对方直接标Reachable。有限重试复用原1000ms/3次策略，Reachable缓存60000ms；负载仍由调用者持有，Resolving后显式重试。probes_sent沿用既有API的探测入队次数，不能当实际物理发包次数。
- 原IPv6 UDP已可通过Ethernet双向交换；按接口MTU检查，不隐式分片。出站IP策略先于ND，禁发目的不会泄露探测；入站过滤、字节/包信用、队列满、短缓冲、按族/端口关闭清退及陈旧代际仍走原门。

完整门要求原620项逐名身份全部保留加23项本增量测试，总643项（network269）；根库同名network269、network_runtime31/user_runtime169、严格no_std/全目标Clippy及格式检查。22项新摘门、原IPv6的24项、EDNS14项与流水线10项，共70项，都须先严格编译成功，再命中指定业务断言；不把编译错误或栈溢出计作必要性成功。Python独立编码并逐字节比较DAD/NS/NA/UDP6的空、奇数二进制、1452字节上限三组向量，另重跑原五组IPv6回环向量。17份历史JSON原字节保留；本轮fresh_qemu_boots=0、host_socket_operations=0，旧百度/YouTube外网结果不算新IPv6公网证据。

~~~powershell
python -X utf8 -B -u tools/network/ipv6_nd_acceptance.py --full --receipt docs/network-ipv6-nd-acceptance-2026-12-02.json
python -X utf8 -B -u tools/network/ipv6_nd_acceptance.py --verify-receipt docs/network-ipv6-nd-acceptance-2026-12-02.json
.\target\network-ipv6-nd\network-demo.exe --ipv6-nd
~~~

正式完整门从锁定依赖重建，不覆盖已有正式JSON；重跑指定target/network-ipv6-nd/下新的JSON。普通/--controls仅development_passed。运行时冻结包含README、本账本及全部既有源码/工具，不在运行中修改它们。修订记录：首次出站误用仅IPv4的过滤入口，已改为原双族解析入口；两个畸形报文夹具分别先被L2目的和Ethernet源门拒绝，按原权威门修正构造/精确错误而未放宽生产门。公开程序原大对象返回产生栈复制，改为借用原对象初始化；第三个独立链路范围场景拆为独立测试，使每个场景独立承担固定对象成本，没有扩大栈或RAM。上述失败轮不计通过。04:45摘门轮的生产拒绝断言已触发，但自定义assert消息缺少验收器要求的assertion标记，故该轮不计通过；仅移除自定义消息，拒绝条件及验收器均不变，完整门重新执行。随后nd-checksum变异的多余外层括号被-D warnings拒绝，失败轮不计通过；仅删除工具变异外层括号，不改生产校验和门或严格编译要求。05:01完整门在旧Runtime分片测试发生栈溢出，70项对照通过仍不认领完整成功。独立旧二进制可复现；根因是Network接口/socket与通用Queue的空数组通过from_fn构造产生额外栈开销，现改为[const { None }; N]静态空槽初始化，不改变容量、对象布局、Runtime或测试栈。原溢出测试及全部643项共享测试在同一严格构建中已通过；最终仍须修正后源码从头完整验收。

RFC4861/4862/8200仅作为本子集设计依据。本轮**仍未实现完整NUD状态机、邻居等待包队列/自动重发、RA/SLAAC/MLD、多IPv6地址及通用路由表、扩展头/分片/PMTU/ICMPv6错误、TCP6、UDP6真实Ring3、实际IPv6 QEMU/物理网卡或公网验收**。原调用者持载荷模式不宣称满足RFC4861每邻居至少一包排队要求。后续沿同一核心继续接入，不另造Runtime或宿主网络路径。

## 原核心 EDNS0 有界增量（2026-12-02）

上一620项里程碑在原Resolver上显式opt-in EDNS0，入口为[EDNS模块](../src/network/dns/edns/mod.rs)、[同源测试](../src/network/dns/edns/tests.rs)及[完整验收工具](../tools/network/dns_edns_acceptance.py)。历史正式回执为[EDNS回执](network-dns-edns-acceptance-2026-12-02.json)，对应cc316cb并已双推核对；当前源码的同源重验以顶部connected UDP6完整门为准。DNSSEC认证、NSS、权限及完整用户态NET仍未完成。

- EdnsConfig::new、Resolver::open_with_edns和edns_status复用原Network/UDP、4查询槽、重试、原单次TCP及4槽持久流水线；默认open仍发原legacy字节。UDP广告容量512..=1472，超过本地广告的应答不接收；TCP仍受65535和调用者借出缓冲双重限制，不扩张池或Runtime。
- OPT须在additional内、唯一且为字面root名称；拒绝压缩、重复、错误位置及未请求OPT。有界检查TLV长度，最多32个选项，未知选项跳过。12位RCODE明确ExtendedServer，不能截成成功。
- EdnsFallback::AcceptLegacy接受缺OPT的512字节内UDP并报告LegacyResponse；RequireEdns明确EdnsRequired。远端接收容量小于512按512处理，只是元数据，不扩大本地接收上限；OPT不进入地址TTL或缓存。DO仅请求DNSSEC记录，远端DO/AD不证明签名认证。远端version是观测值，不表示已协商升级；当前仅发送EDNS0，未实现自适应版本协商。
- 设计核对RFC 6891第6节，但不宣称完整RFC覆盖；本轮没有外部EDNS服务器、Ring3 C用户DNS集成或新QEMU启动。原外网10次和百度HTTP200/YouTube HTTPS跳转仍属于历史外网轮。

完整门要求原608项身份全部保留加12项EDNS测试，总620项；原根库network_runtime31/user_runtime169、同名DNS58、严格no_std/全目标Clippy及格式检查，并要求14项EDNS和原10项流水线摘门均严格编译成功后命中指定业务断言。包含原Network实际UDP的大应答/扩展错误/严格降级及原TCP单次/流水线的握手、分段查询和大应答。16份历史JSON原字节保留；fresh_qemu_boots=0、host_socket_operations=0。

~~~powershell
python -X utf8 -B -u tools/network/dns_edns_acceptance.py --full --receipt docs/network-dns-edns-acceptance-2026-12-02.json
python -X utf8 -B -u tools/network/dns_edns_acceptance.py --verify-receipt docs/network-dns-edns-acceptance-2026-12-02.json
~~~

完整门不覆盖已有正式回执；重跑须指定target/network-edns/下尚不存在的JSON。普通运行和--controls仅development_passed。修订记录：第14项摘门曾把pipeline父模块误写为network，导致变异体编译失败；仅修工具的模块路径，失败轮不计必要性通过，不改生产可见性或判据。断电恢复先读[接续记录](network-resume.md)。

## DNS 持久连接与流水线（2026-12-02，历史608项快照）

上一里程碑是原Rust DNS核心的显式可选TCP流水线，入口为[状态机](../src/network/dns/pipeline/mod.rs)、[同源测试](../src/network/dns/pipeline/tests.rs)和[验收工具](../tools/network/dns_pipeline_acceptance.py)。历史正式回执为[DNS流水线回执](network-dns-pipeline-acceptance-2026-12-02.json)，其608项和源码冻结对应bc687bc；新增EDNS后的当前同源验证以顶部EDNS完整门为准。断电恢复先读[接续记录](network-resume.md)，能力和覆盖范围仍以本账本为唯一权威。

- Resolver::attach_tcp_pipeline与poll_with_tcp_pipeline复用原Resolver的4个查询槽、事务ID禁复用图、UDP TC回退、缓存和绝对deadline，并复用原tcp::Service及调用者借出的rx/tx/响应缓冲；不另建Runtime、网络栈或宿主socket。原单次TCP回退API保持兼容。
- 同一TCP连接至多4个在途请求，完整写完当前两字节长度前缀及消息后才写下一条，支持拆分前缀/消息、合并读取及乱序应答。响应同时核对nonce和原question/type/class；未知ID、错问题和重复响应不完成兄弟查询。读写交替，每次最多min(work_limit,QUEUE_DEPTH)步。
- 完成查询保留连接身份；8次顺序查询只握手一次，后续不给新端口信用仍可复用。连接idle_timeout_ms必须大于0，max_queries为1..=65536；到界后回收，再由调用者提供新端口，复用原缓冲但更新代际。响应缓冲12..=65535字节，过大帧明确Capacity。
- 尚未写入TCP的取消不影响其他请求；一旦目标帧已有字节进入TCP，保守中止整个连接，PipelineCancel::ConnectionAborted明确报告other_failed。原已超时目标保留Timeout，仅其他在途查询改为TransportClosed；尚在等待槽的查询保留自己的deadline。FIN先排空完整应答，半帧EOF不入缓存。close在接口撤销后仍可清退，外来Network和owner/epoch不消费原所有权。

本轮完整门为608项逐名共享测试（原594项全部保留加14项流水线测试）、根库network_runtime31/user_runtime169及同名DNS集合、no_std、严格全目标Clippy、格式检查，以及10项严格编译后指定断言失败的必要性对照。对照覆盖整帧写入、事务/问题匹配、连接复用、取消代价、idle、owner/epoch、响应容量、清退读状态和零工作准入。15份历史JSON原字节及哈希保留。

~~~powershell
python -X utf8 -B -u tools/network/dns_pipeline_acceptance.py --full --receipt docs/network-dns-pipeline-acceptance-2026-12-02.json
python -X utf8 -B -u tools/network/dns_pipeline_acceptance.py --verify-receipt docs/network-dns-pipeline-acceptance-2026-12-02.json
~~~

首次命令不覆盖正式回执；重跑须给--receipt指定target/network-dns-pipeline/下尚不存在的JSON。普通运行或--controls只生成development_passed，使用与上轮正式回执SHA256匹配的协议缓存；完整门重新执行锁定依赖构建。验收冻结包含README和本账本，运行期间不得改源码或文档。测试及字节均走同一进程内原协议核心，本轮fresh_qemu_boots=0；之前外网4次及总10次仍是外网历史轮，不累计为本轮重跑。

修订记录：初版变异体递归内联遗漏engine子模块路径，编译失败不计必要性成功；改用原工具的完整inline_source。两项等待夹具原以panic报告业务超时，现直接断言实际请求字节及已完成QueryId数量，不加等待次数、不改生产门；布尔比较触发Clippy后改为数量核对。partial-prefix夹具把完整应答与下一帧首字节一次发送，避免Nagle/ACK使测试字节尚未到达；未扩大idle阈值。取消已超时目标的other_failed少计问题已修复并有独立回归。

当前仍未交付：Ring3 C用户DNS库的TCP回退/持久/流水线集成、外部持久DNS服务器实测、DNSSEC、系统熵/配置权限与NSS；EDNS核心增量见顶部。不能把本节核心实现外推为完整用户态解析服务；网络整体及七项仍in_progress。

## Ring3 实际外网与用户态 NET 基础（2026-12-02）

最小用户态NET已在真实来宾访问www.baidu.com与www.youtube.com的/robots.txt。整体网络及完整用户态NET仍为 **in_progress**；正式证据见[本轮回执](network-external-acceptance-2026-12-02.json)，只有status=milestone_passed且源码冻结一致才认领此里程碑；单次probe不替代完整门。

实现入口：[PolicySet](../src/network_runtime/sockets/policy_set/mod.rs)、[net.h](../src/user_runtime/sdk/net/net.h)、[DNS](../src/user_runtime/sdk/net/dns/mod.c)、[HTTP](../src/user_runtime/sdk/net/http/mod.c)、[连接与重试](../src/user_runtime/sdk/net/client/mod.c)、[实际Ring3程序](../src/user_runtime/apps/net_external/mod.c)、[裸机adapter](../src/user_runtime/baremetal/external/mod.rs)。每协议至多一条完整授权，接口/端口/前缀/方向不交叉合并；拒绝重复协议、外来接口/Runtime/退出进程和扩大原domain，预检后绑定原provider，继承完整集合。所有传输只用原syscall49、Network、Runtime、IoShaper和PhysicalMemory。

用户DNS为512字节UDP A查询、最多64条记录/8轮CNAME；核对事务/问题/来源，拒绝截断、循环及无关A。该用户库尚无缓存/TCP回退/EDNS/DNSSEC/NSS；原内核DNS支持的能力不自动外推到本库。HTTP为有界HTTP/1.0 GET、Content-Length/EOF，header最多8192字节、声明正文最多32768字节，本轮应用缓冲8192字节；每次传输仍遵守原1472字节ABI门。部分读写、绝对deadline、错误关闭句柄均覆盖。重复长度、溢出、注入及Transfer-Encoding拒绝；chunked、重定向跟随、TLS/HTTPS仍未实现。

开发实测：百度HTTP 200、2814字节正文；YouTube HTTP 301及HTTPS Location，不能当作已访问HTTPS页面。单VirtIO网卡、3页原DMA，来宾10.0.2.15/24、网关10.0.2.2、DNS10.0.2.3，仅用QEMU进程内user backend，无TAP/桥接及Windows配置命令。DNS原始198.18.*返回按实记录，实证是经现有宿主连通性的来宾出网，不声称物理网卡公网直连。

[独立wire decoder](../tools/network/external_wire.py)从实际NIC TX/RX重组DNS与双向TCP，核对校验和、握手ACK、请求字面值、正文/应用计数、远端FIN和IRQ/服务统计；篡改DNS/HTTP计数、移除RX/TX或破坏checksum均须拒绝。本地关闭明确为AbortUnconfirmed，不冒充对端确认本地FIN。

[完整验收入口](../tools/network/external_acceptance.py)要求594项逐名共享测试（原588项加6）、根库同名network_runtime31/user_runtime169、no_std/严格Clippy/格式检查、5组实际C源码模型及8192份hostile输入、6项Rust/8项C编译后指定断言摘门、两个站点各INTx/MSI-X共4次外网启动，以及原UDP4 INTx/TCP4 MSI-X/backlog INTx各首启/持久重启另6次，共10次。旧77次链保留回执和哈希，不算本轮重跑；14份旧JSON原字节保留。模型明确transport=modeled_only，不计真实wire。

~~~powershell
python -X utf8 -B -u tools/network/external_acceptance.py --full --receipt docs/network-external-acceptance-2026-12-02.json
~~~

上述命令首次生成正式回执且不覆盖已有文件。该外网历史轮已由27fa073合main并分别核对两远端；在其原源码快照可运行 python -X utf8 -B -u tools/network/external_acceptance.py --verify-receipt docs/network-external-acceptance-2026-12-02.json，核对完整源码、14份历史JSON、594项身份、指定摘门和独立wire；输出fresh_boots=0，明确只审计已记录证据。新DNS增量使当前源码不同，当前完整源码以本页DNS正式门为准，旧JSON原字节保留。需要在当前源码重新实跑外网完整链时，为--receipt指定target/network-external/下一个尚不存在的JSON；单站点可重复运行--mode intx --host www.baidu.com或--mode msix --host www.youtube.com，结果仍标development_passed。

验收修订：初版组合槽摘门选用了只测重复/拒绝的测试，变异体仍通过，未计成功；改由真实双协议测试直接断言组合授权后的UDP打开成功，不放宽生产权限。初版格式检查和测试访问私有类型的编译失败均不计对照；以修复后的严格编译与指定业务断言为准。正式源码冻结包含README及能力账本，修改文档后旧批次停止，统一冻结重新验收。

超时对照修订：初版模型只在循环间推进时钟，不能触发syscall内部跨越deadline的分支，摘门仍通过，未计成功。新增原syscall返回Again之前时钟跨越绝对期限的场景；正常源码返回Timeout且关闭句柄，将该分支改成成功后必须命中指定断言，不改生产deadline。

七项接续：TCP4 Ring3、共享listener/backlog已有正式交付；IPv6 Ethernet/TCP6/UDP6 Ring3、每socket wire归属/公平队列/多队列/SMP、ND/DAD/RA、NAT/conntrack、桥接/VLAN、DHCP/配置服务、VPN/TLS、完整DNS/NSS/权限及Shell网络诊断仍按覆盖矩阵推进。用户态NET按能力SDK/事件循环与连接管理、配置服务、解析/NSS、TLS/证书、HTTP/诊断拆模块，当前仅接最小DNS/HTTP基础，不能称七项全部完成。

## IPv6 共享资源与回环 UDP（2026-12-01—2026-12-02）

本轮在已交付的TCP4监听基线8f37ebe上继续接入IPv6地址族，核心入口为[ipv6/mod.rs](../src/network/ipv6/mod.rs)、[IPv6字节解析](../src/network/ipv6/wire.rs)和[原Network内UDP6接线](../src/network/engine/ipv6.rs)，运行入口为[IPv6回环程序](../src/network/ipv6/harness.rs)，同源验收为[ipv6_acceptance.py](../tools/network/ipv6_acceptance.py)。这是后续Ethernet IPv6、邻居发现及TCP/UDP6用户能力的前置增量，该历史轮整体网络为 **in_progress**，当时没有外网连通验收；新增外网实证见本页顶部。正式交付以新生成的network-ipv6-loopback-acceptance-2026-12-02.json中status=milestone_passed、完整源码清单相等及下面全部门为准；probe/controls只产生development_passed，不替代完整链。

- bind_udp6/udp_endpoint6/send_udp6/peek_udp6/receive_udp6使用原Network及InterfaceId/SocketId实例和代际；只启用原loopback的::1，Ethernet绑定明确InvalidConfig，入站明确UnsupportedProtocol。没有为IPv6新建网络栈、Runtime、调度器或大载荷池，也不使用宿主IPv6 socket。
- IPv4/IPv6共用8个socket槽，每socket仍为原4深度接收队列，接口仍为原4深度发送FIFO。两族同端口可共存，同族重复绑定拒绝；错误地址族API返回AddressFamilyMismatch，短缓冲不消费，关闭/选择性清退只撤销该族的同端口帧。IPv6关闭不清IPv4未完成重组，同端口IPv4发送历史仍准确归属原IPv4 socket。
- Ethernet按EtherType、loopback按版本统一识别。IPv6基本头与完整128位伪首部、32位UDP长度、强制非零checksum均校验；计算结果零编码ffff。支持空数据报及最多1452字节UDP载荷，原帧/字节Budget、统计、背压、过滤、链路撤销和时钟单调门保持。Hop Limit=0允许本地交付；traffic class/flow label不会被IPv4 ID、checksum或分片逻辑改写。扩展头（含原子分片）、jumbogram显式拒绝，TCP6/ICMPv6尚不交付。
- 原有序接口过滤增加Matcher::Ipv6和规范化Prefix6，不让IPv4规则误匹配IPv6；源/目的128位前缀、协议、端口范围及规则顺序分别检查，策略替换仍清退原共享队列。IPv6后端交接显式返回TransmitTracking::Exempt(NotIpv4)，不能据此称已实现ICMPv6发送关联。IPv6发送最低MTU为1280，不改变原IPv4可用MTU68的契约。
- 本机x86_64开发程序测得Network由监听基线141048字节变为142840字节，增加1792字节，主要为地址族/IPv6过滤元数据；这不是跨平台固定ABI，也没有把共用槽数增加为16。

~~~powershell
python -X utf8 -B -u tools/network/ipv6_acceptance.py --stage full --qemu D:/develop/workspace/rust_workspace/elara_os/target/platform-tools/qemu-20260811/qemu-system-x86_64.exe --zig D:/develop/workspace/rust_workspace/elara_os/target/platform-tools/zig-x86_64-windows-0.14.1/zig.exe --receipt docs/network-ipv6-loopback-acceptance-2026-12-02.json
~~~

完整门为588项共享测试（内存53、设备81、网络220、network_runtime25、调度策略42、user_runtime163、timekeeping4），逐名保留原574项并增加14项IPv6守卫；根库network_runtime25及user_runtime169同名核对、no_std和严格全目标Clippy保持。5组独立Python字节向量分别覆盖空载荷、17字节二进制奇数长度、1452字节上限、计算零checksum及Hop Limit=0/非零flow label，逐字节生成入站并核对原Network实际回送，不拿同一Rust编码器自证。

24项新必要性对照逐项摘除地址族能力门/绑定/demux、强制checksum/checksum核对/UDP长度/版本/扩展头门、回环来源/目的/路由门、IPv4专属header写入及wire cost、typed历史豁免及IPv4历史所有者、按族清退/重组隔离、IPv6五个过滤条件及接收恰一次消费。每项必须严格编译成功、指定测试exit101且命中assertion；原105项核心、4项通道及24项监听对照全部在同一冻结源码重跑。原整链77次QEMU启动（57个exit33、20个指定故障exit35）完整回归，NIC只用内部hubport，UART的127.0.0.1 socket仅为控制台；这些IPv4硬件回归不代表IPv6 Ethernet或Ring3已验收。13份前轮正式JSON保留原字节和哈希，不反填588/220。

开发修订：bind-family摘门首版先触发辅助unwrap，第二版自定义assert诊断没有runner要求的字面assertion，均未计成功；改为直接assert_eq!核对绑定Result和收包Result后，24项对照完整通过，生产门和runner判据均未放宽。原31字节0x65畸形夹具现在按版本识别为截断IPv6，精确预期由Ipv4改为Truncated；错误EtherType/版本仍分别测试，不让畸形包通过。另显式验证Ethernet IPv6尚未启用，避免把回环结果外推为链路接通。

2026-12-02启动顺序修订：前一轮595份源码、SHA256=5978115ba5cc688b563ba059951ccece9954ac93f2b28f58869fa4e7e4f06d8a的full在TCP4 INTx/max重启失败；客户端先于服务端listen发送SYN，原栈正确回RST，最终RING3_SOCKET_DEADLINE，未生成正式IPv6回执，不能记为通过。修复沿用原Runtime双工本地IPC能力：客户端请求并阻塞等待，服务端listen成功后才报告RING3_TCP_LISTEN_READY并回应；两端各自关闭继承的就绪能力，网络载荷仍走原TCP。TCP及backlog两条程序均接此门，父进程退出清退自己的引用，不新增Runtime或固定sleep。独立验收[startup_acceptance.py](../tools/network/startup_acceptance.py)在内存副本上跑原TCP提前连接确实RST且Closed的复现，再用实际C程序和SDK边界跑8个控制流场景、2个指定断言摘门；本机Windows LLP64夹具仅把SDK long宽度映射为8字节，不修改实际SDK。初版C夹具把内联SDK拼到主文件后因未使用函数触发严格编译失败，该轮不计对照通过；现仅标记SDK内联声明unused，实际app和模型仍全部-Werror。此控制流模型不模拟网络传输，不算Ring3或wire证据。TCP/backlog INTx/max的首次启动及重启4次均exit33，独立wire仍检查原载荷、checksum、无RST及FIN，且新增唯一就绪标记必须早于每个SYN，删除/延后标记均须被拒绝；这4次为开发证据，不能替代本轮同源77次完整回归。完整full将上述原栈复现、8场景/2摘门及每次实际TCP来宾的顺序和日志反例一并写入新回执。

仍须继续：IPv6地址/路由与ND/DAD/RA、Ethernet UDP6/TCP6及原Runtime/Ring3、每socket wire TaskKey归属与公平队列/SMP、其余覆盖矩阵和完整用户态NET。当前::1回环不证明能够连接外网；所有实现及验收均不修改Windows网络配置。

## TCP4 Ring3 与共享监听端口（2026-12-01）

TCP4用户能力增量已由f3abefa接入，并经c466c1e合入main；独立listener能力、共享本地端口、有界backlog和accept FIFO已由8f37ebe交付，合main并分别推送Gitee/GitHub，git ls-remote核对两远端main均为8f37ebe73c27e023ed3c6e2230418d8ba7c37a11。整体网络仍为 **in_progress**。历史正式入口为[listener_acceptance.py](../tools/network/listener_acceptance.py)，[监听正式回执](network-listener-acceptance-2026-12-01.json)冻结574项测试、77次启动和589份源码的2100fe6c34ad6ca8f2a0d9da18f67be2eeed9332b196ed838c92eb6150172c76；单独guests/controls/policy/hardware只产生development_passed。下方历史里程碑段落内的测试数量和“当前/尚未”均对应其冻结时点，不反填历史JSON；现状以顶部新增量和覆盖矩阵为准。

实现分别位于[无分配监听池](../src/network/tcp/channels/listeners/mod.rs)、[原Network能力服务](../src/network_runtime/sockets/listeners/mod.rs)和[原Runtime accept准入](../src/user_runtime/sockets/listeners/mod.rs)，对外仍从各模块入口导出。复用同一Network、smoltcp、借用缓冲、Runtime、TaskKey、IoShaper和MemoryManager。

- 每接口最多4对预先登记的TCP缓冲；backlog只能为1..=4，半连接和已完成但未accept的连接共用此界限。accept后缓冲属于独立流，listener仅用剩余空闲对补位；无空闲缓冲时ListenerStats.buffer_wait明确报告，不隐藏分配。一个listener独占端口，不授予SO_REUSEPORT；同一service epoch内close后不能重新bind历史端口。
- accept按实际握手完成顺序FIFO，记录每次入站状态变化；精确四元组先于Listen通配槽匹配，重复SYN不能偷占新backlog。RST、超时清退未接受连接并补位；FIN先于accept时仍保留原载荷和EOF。完成序号溢出明确Capacity，不回绕。
- listener与accepted stream为不同能力类型，普通read/write、transfer、shutdown不能把listener当流。dup/fork/spawn/exec/exit仍走原服务引用门；关闭最后listener引用只撤销未接受连接，已经accept的流继续独立收发。Service::attach_tcp_pool验证原Network实例、接口和重复登记，避免构造链反复搬运大对象。
- 共享流清退按本地端口、peer地址/端口撤销staged TX、核心完整TX/RX及发送历史；TCP SentOrigin增加peer。Ambiguous ICMP按原quote四元组筛选，保留兄弟流和UDP通知FIFO。尚未完成的IPv4片段缺少端口信息，仍保守清空该接口TCP重组槽；不宣称兄弟分片完全隔离。
- 不回绕代际耗尽的缓冲返回Release::IdentityExhausted，并在Pool/ListenerStats中单列；后续连接和补位跳过耗尽槽。不能把Closed映射成“缓冲一定可复用”。
- TCP4 connect/type2与单被动流/type3保持原ABI；新增syscall49 open/op0请求[4,local_port,0,0,rights,cloexec,backlog,0]，accept/op4请求[listener,optional_peer_ptr,rights,cloexec,blocking,0,0,0]。peer为8字节：IPv4四字节、LE u16端口、zero u16。SDK为el_tcp_listen_backlog、el_tcp_accept、el_socket_address。新增quiescence/op5请求[stream,0,0,0,0,0,0,0]，同样要求写能力与原TaskKey的一单位元数据预算；返回0 Pending、1 FinAcknowledged、2 ClosedUnconfirmed。
- accept出队前检查能力类型/权限、句柄容量、输出范围及写权限、最多跨两页pin和原TaskKey元数据预算；等待不调用backend，阻塞前unpin。interrupt/restart重验原ServiceKey。最后stream close仍是AbortUnconfirmed语义，可能取消未确认发送；应用须在关闭前完成协议交换；收尾查询观察本地FIN状态、本四元组staged/core完整帧及原协议poll_at/ack_delay，不能证明DMA完成、对端应用接收或未来无重传。Closed可能来自RST/超时，因此显式返回ClosedUnconfirmed，不承诺POSIX graceful close。

完整命令（只使用已有工具和QEMU内部hub）：

~~~powershell
python -X utf8 -B -u tools/network/listener_acceptance.py --stage full --qemu D:/develop/workspace/rust_workspace/elara_os/target/platform-tools/qemu-20260811/qemu-system-x86_64.exe --zig D:/develop/workspace/rust_workspace/elara_os/target/platform-tools/zig-x86_64-windows-0.14.1/zig.exe --receipt docs/network-listener-acceptance-2026-12-01.json
~~~

完整门逐名要求574项共享源码测试（内存53、设备81、网络206、network_runtime25、调度策略42、user_runtime163、timekeeping4），根库25项network_runtime及163+6项user_runtime须同名相等；no_std与全目标严格Clippy通过。19项新增监听及收尾守卫、此前TCP ABI/通道守卫和4项时间依赖测试均由[census.py](../tools/network/census.py)逐名登记，不只比较数量。

24项新必要性对照分别摘除backlog界限、完成FIFO、精确tuple优先、端口所有权、兄弟流清退隔离、RST历史清退与同轮直接响应清退、ICMP歧义隔离、耗尽槽隔离、accept所有权、peer策略、dup引用、accept权限、完整写权限门、unpin、预算时钟、restart服务身份及句柄预检，并独立摘除收尾staged/core TX/core RX、协议待发ACK、原ACK时延窗口与provider写权限门。写权限有check_access和pin_access两道门，必须一起摘除才能证明完整权限契约；单摘一道仍被另一道拒绝不是生产缺陷。旧105项核心对照及4项通道对照完整保留；重构后abort/timeout只摘权威helper的staged purge，保留core purge及原控制身份。

完整门要求77次QEMU启动：原通道/Socket/IRQ/DMA/协议/块设备59次，TCP4 Ring3两种块配置×两种CPU×首次/重启8次，backlog同矩阵8次，真实accept及quiescence系统调用摘门各1次；57个正例exit33、20个指定反例exit35。新双流分别从21000/20998连接21001，每流96字节、两条流和两个方向载荷不同；先dup listener并关闭原引用，accept两条流后关闭最后listener，继续双向载荷、FIN/EOF，再验证域/Socket/引用全部归零及原Shell/IRQ/DMA回收。新探针每对128字节、固定原内核堆和栈；旧探针仍用原4096字节缓冲。

独立Python校验Ethernet/ARP、IPv4/TCP checksum、每个四元组连续seq、单调且不越过已发送字节的累积ACK，最后必须确认双方FIN、逐字节匹配不同载荷并核对全部wire字节及最终引用。TX日志早于对端实际接收，不能要求每个ACK都覆盖日志内最新发送；每次还在内存中重算checksum后注入未来ACK、另破坏TCP checksum，两者必须命中各自拒绝门。真实accept摘门副本必须先build/Clippy成功，在原Ring3/异步块/OOM之后观察server Code(213)和指定RING3_SOCKET_PROGRAM断言，不能拿编译错误、超时或OOM当反例。

开发修订：半连接同轮SYN→RST→新SYN测试没有复现猜测的额外staged残留，保留测试而未添生产补丁。provider默认测试栈的真实构造溢出通过分离构造/原地attach解决，没有扩大线程栈。时间模块合入后独立harness缺少crate::timekeeping接线，补齐原模块依赖而不改时间实现。首个4×4096缓冲探针超出固定堆，改用仍大于96字节载荷的128字节借用缓冲；首个探针立即close取消了尚未排出的回复，改为完成双流交换并让原worker处理最终ACK后再归还最后引用。这些失败均不记作通过。

恢复与验收修订：本轮执行期间network-stack工作目录及worktree登记消失，原因尚未确认；用户确认未操作。按本会话35份成功补丁、原命令中的字段补写与格式步骤恢复39份文件，另同步两份入口文档；恢复预检首次发现漏回放的3处ListenerStats字段，已按原记录补齐，失败不计通过。接入main的931ae6d后重新冻结源码，旧开发结果不替代本轮完整验收。RST必要性对照初版使network形参未用、被严格编译拒绝；改为保留不可执行引用后，编译成功并命中旧peer历史未撤销的指定断言，没有修改生产判据。恢复源码另有Git内部refs/codex/network-listener-recovery树保护，不作为已验收提交。

恢复后首轮完整链通过573项共享测试及原Socket/Runtime对照，随后在NIC格式门退出1：递归rustfmt沿来宾跨模块path进入main已有的Shell signals.rs/signal_tests.rs，因其原有排版差异拒绝，尚未执行该轮硬件矩阵。设备格式门现参照原设备quality入口，逐名枚举全部43份src/device Rust源码并用skip_children=true独立检查，保留所有设备子模块与测试，依赖仍全部参加严格编译；监听入口前置执行同一门，避免深层才发现格式问题。43份真实文件检查exit0，实际网卡源码副本移除常量空格后以文件输入检查exit1；stdin检查虽打印diff却exit0，未当作有效反例。两份Shell源文件保持与main逐字相同。修订后重新冻结完整链，不将本轮失败计入76次门。

后续顺序保持用户授权：监听增量已交付，从IPv6回环基础继续实现Ethernet TCP/UDP6、每Socket wire归属/公平排队/多队列及SMP分工；继续IPv6/ND/DAD/RA、NAT/连接跟踪、桥接/VLAN、DHCP/配置服务、DNS持久与流水线TCP/EDNS/DNSSEC/NSS及权限、VPN/TLS/HTTP/Shell网络诊断。用户态NET随后分能力SDK、事件循环与连接管理、网络配置服务、解析/NSS、TLS/HTTP应用及诊断工具逐模块建设，每个里程碑单独验收和交付；没有把这些计划标为实现。尚无外网连通验收，不能称已能上网。

恢复后第二轮完整链通过原48次IRQ/DMA矩阵，但在首个UDP4 Ring3来宾得到双方Code(103)，整轮退出1且未生成监听通过回执。读取实际Policy::allows与C程序第103号拒绝检查后，确认TCP4探针此前共用20000..21000本地端口范围，误授权原UDP的port+2；没有改原拒绝断言。探针现按UDP4与单流TCP4使用精确本地/远端端口，仅backlog客户端本地及服务端peer开放20998..21000。监听新增对照、TCP/backlog及真实accept摘门前置，原UDP矩阵也移到其递归核心链之前；全部原命令、身份与76次门保持，执行顺序改变以尽早暴露跨协议回归。前轮结果不转抄为修复后证明，必须重新冻结并完整执行。

端口修复开发预检首版因不同函数项放进同一元组而被严格编译以E0308拒绝，改为独立选择原Policy构造器与端口基数后重跑；编译失败没有记作守卫通过。定向INTx/AVX首次与重启两次均得到双方Code(80)、tx=rx=576、fork/exec/CLOEXEC及最终引用归零，命令输出NETWORK_SOCKET_DEVELOPMENT_OK boots=2；这只证明定向回归恢复，不能替代新的76次正式门。

## 可复用 TCP 通道与外部缓冲（历史里程碑）

当前增量入口为[channels/mod.rs](../src/network/tcp/channels/mod.rs)，可执行流程序为[harness.rs](../src/network/tcp/channels/harness.rs)，完整复现为[stream_acceptance.py](../tools/network/stream_acceptance.py)，正式证据为[TCP通道回执](network-stream-acceptance-2026-11-30.json)。这是原TCP Service和Network上的外部借用缓冲池；不分配内存、不新建Runtime、不读取隐藏时钟、不接宿主网络。用户TCP ABI及监听backlog仍继续开发，整体网络仍为in_progress。

- 调用者一次提供1..4份SocketStorage及同数量的可选Buffers，每份RX/TX均须非空且不超过65535字节。open先验证全部数量和存在性，失败不取走任何缓冲或抢占原接口；成功才逐份reserve原传输缓冲。Stats.buffer_bytes记录仍由调用者借出的容量，不冒充DMA物理页已回收。
- 槽位明确区分Unused/Free/Active/Revoked。Channel保留原接口、Service epoch、slot和generation；release后旧通道立即不能收发，重开必须取得新代际。接口/传输撤销后只清本实例所有权，release显式返回Reusable或Revoked；AbortUnconfirmed不当作对端确认或DMA已停止。
- connect/listen先验证原传输，再分配空槽，保留Closed/StaleInterface真实失败。预留缓冲可转为被动连接，失败仍保留；相同被动端口只能重用其原槽，优先找到原端口槽而非误选更早的空槽。不同端口仍经过原never-used-port保护，重新建立Reno状态。每个通道仍只对应一条被动连接，尚无共享监听端口、accept队列或POSIX backlog。
- 真实NIC程序已改用同一Pool：原512字节RX和32字节TX、80字节含0请求及19字节回复保持，轮询/INTx两模式在原VirtIO DMA/过滤/预算/发送历史链路完成握手、短写、FIN/EOF，再验证两个通道归还、旧令牌拒绝及原监听缓冲重开。原外部帧检查器继续逐字节校验，不以新增日志代替真实链路。

复现命令：python -X utf8 -B -u tools/network/stream_acceptance.py --qemu D:/develop/workspace/rust_workspace/elara_os/target/platform-tools/qemu-20260811/qemu-system-x86_64.exe --zig D:/develop/workspace/rust_workspace/elara_os/target/platform-tools/zig-x86_64-windows-0.14.1/zig.exe --receipt docs/network-stream-acceptance-2026-11-30.json 。[census.py](../tools/network/census.py)统一校验Socket历史535项身份加精确命名的8项TCP守卫，总543项（网络192、network_runtime22、user_runtime153、内存53、设备81、调度42），禁止只改数量让新测试混入；根库同名网络192和Runtime/用户集另按各原门核对，不重复加总。

新可执行流程序用16字节TX发送20字节含0请求、回收15字节回复，分别以5/3字节短读并验证双向EOF、旧身份拒绝和被动重开。独立Python检查10帧TCP的Ethernet/IPv4/伪首部checksum、握手序号、ACK、完整二进制流和双向FIN确认。四项严格编译摘门分别针对open容量原子性、Active身份、原被动槽选择及历史端口保护；新增真实IRQ反例摘除通道send，须严格build/Clippy成功并在原UDP/ICMP通过后命中NIC TCP write Err(InvalidState)，不接受超时或无关崩溃。完整门要求重跑原58次并新增该反例，共59次（41个33、18个35），十二份历史JSON哈希不变，新回执逐字段往返、源码前后一致。TCP通道已接独立NIC，但尚未接Ring3 TCP用户ABI；保留原8次UDP Ring3结果，不能将它们改称TCP用户验收。

开发修订：候选192项与no_std先通过；原被动槽摘门已在明确PortUsed处失败，但自定义assert消息未含验收器要求的assertion字样，改用相同条件的assert_eq后严格重跑，未放宽判据或改生产端口保护。正式证据以本轮JSON状态为准。

开发修订：首轮完整递归链在核心默认rustfmt门拒绝新加channels/device声明顺序，尚未进入该层QEMU启动；已按默认顺序修正。随后提前验证旧控制组内联装载器，真实严格编译暴露其手写模块清单漏掉channels及显式path的reserved_tests；中止本会话重跑进程，改为按实际模块树与path递归展开，并将默认格式门、严格内联编译及精确192项测试身份前置到整轮入口。两种失败均不计为验收通过，修正后重新冻结全部回归。

开发修订：后一轮完整链已通过543项共享、核心192项及105个对照，但在NIC硬件对照的busmaster副本生成过程中退出1，未生成新回执，未报告通过。最初控制台截断未保留下层首因；随后补判发现外层把整套NIC链固定为1800秒，而核心本身已用1359.235秒，且旧超时只杀父Python会留下Cargo/QEMU后代。持续输出对照复现了旧总限时误杀，后代标记对照复现了旧单进程清退残留；不把该验收器缺陷归为网络栈故障。独立重验reset-ack来宾命中NIC_RESET_STATUS_ZERO，busmaster副本严格构建/Clippy及映像生成通过。全部递归阶段统一改为连续300秒无输出才超时，单条编译及QEMU仍分别保留180/45秒硬截止；超时有独立Deadline类型，不能被预期非零退出当通过，且只清退本runner拥有的进程树。公共runner把完整失败命令、预期/实际退出、截止类型及输出逐字段保存到target/network-nic/failures。正式入口先执行[runner_tests.py](../tools/network/runner_tests.py)，验证持续进度、两类硬截止、静默清退、旧后代残留、真实非零退出及线程回收，证据绑定同一runner源码哈希；随后重新冻结全链，之前失败结果不作正式证据。

开发修订：统一递归截止后，下一轮越过旧超时点并完成IRQ、分片、ICMP及待发来宾，但history_acceptance仍把“当前核心”硬编码为历史184项，实际192项因此被拒绝，整轮退出1且未出新回执。保留该失败命令及完整下层输出；当前门改由census逐名验证实际执行输出、摘要及全部105个原始对照的名字/文件/守卫身份，不把184改成另一个易过期常数。正式入口先跑六个计数门对照，明确拒绝旧184摘要、同数量换名、重复身份、输出换名、缺原对照和编译失败；旧历史JSON与专用521项历史回执修复门保持原样。重新冻结完整链后才生成本里程碑证据。

## Ring3 connected UDP4 能力与原 Runtime 生命周期

入口为[用户能力及ABI](../src/user_runtime/sockets/mod.rs)、[原Network服务](../src/network_runtime/sockets/mod.rs)、[真实内核接线](../src/user_runtime/baremetal/socket_probe.rs)、[C SDK](../src/user_runtime/sdk/elara.h)和[Ring3程序](../src/user_runtime/apps/network.c)。这是同一Runtime、Scheduler、IoShaper、MemoryManager和原6页VirtIO DMA上的协议服务；服务在boot栈构造，trap/idle只推进既有对象，不另建默认Runtime、页池或宿主Socket。

- Elara syscall 49，rdi为op、rsi为64字节LE请求、rdx为64。open=0的8个u64依次为UDP4类型1、本地端口、IPv4大端数、固定peer端口、read/write位1/2、CLOEXEC布尔及两个0；send=1/receive=2依次为能力句柄、用户地址、长度、blocking布尔及四个0。沿用原ABI，不声明Linux/POSIX网络兼容。数据报上限1472字节；普通read/write拒绝Network句柄，不能静默改变为字节流。
- 内核显式给活Pid分配Policy：精确InterfaceId、本地端口闭区间、远端IPv4前缀/端口闭区间与收发方向；默认拒绝。Policy不隐式授予DNS或宿主网络。最多16个进程域、8个UDP description、每description最多128个引用；对象ID全局原子递增、耗尽拒绝而不回绕，用户不能以backend SocketId代替能力。Pid同时校验原Runtime实例/代际。root授权即绑定精确ServiceKey并登记退出清退，未open也不能遗留域。
- 收发先复用原用户地址和访问权限校验，最多跨两页短期pin，再在内核副本上访问服务；所有返回路径unpin，睡眠期间不保留pin。成功、失败、零长度均经原TaskKey桶，空数据报至少收费1；Wait不调用服务，失败保留本次全额reservation。copyout意外失败显式返回Partial的external/completed。短接收返回TooBig并保留整条报文；0字节是实际一次报文，不能当EOF或免收费。固定peer过滤最多处理原QUEUE_DEPTH=4个队头，陌生peer丢弃有独立计数。
- syscall阻塞保存原Call，唤醒重新copy/授权/准入；retry不重复登记睡眠，interrupt/restart沿用原框架且退出不重放。dup、fork、显式spawn继承、装载失败回滚、exec staging/CLOEXEC及exit分别保留/归还原服务引用；文件和网络对象可同为数值1却不能串用。flush_io先核对两个provider身份，再消费任何文件/网络清退队列；错误provider不能先清掉另一类资源。最后close清退原UDP队列及相关历史再释放端口，Retirement显式区分Closed/Retained/AlreadyRemoved。
- 用户enqueue/copy费用与可信接口worker的真实Ethernet尝试费用分层结算；两者均使用原IoShaper。本轮不把整个接口wire费用伪称按具体用户Socket自动归属，重传/ARP成本分摊、优先级与公平排队仍待补。worker在原Kernel Guard下串行运行，原100Hz tick显式乘10转协议毫秒；双核跑用户程序不等于网络多队列或跨CPU分工。

复现命令：python -X utf8 -B -u tools/network/socket_acceptance.py --qemu D:/develop/workspace/rust_workspace/elara_os/target/platform-tools/qemu-20260811/qemu-system-x86_64.exe --zig D:/develop/workspace/rust_workspace/elara_os/target/platform-tools/zig-x86_64-windows-0.14.1/zig.exe --receipt docs/network-socket-acceptance-2026-11-30.json 。该轮冻结535项共享源码与严格no_std；当前同一脚本按census.py逐名要求543项，并要求根库22项network_runtime逐名相等，user_runtime为153项共享加6项原有宿主测试共159项；原521项逐名保留，新增14项分别为9项Runtime服务/生命周期和5项真实Network授权/队列测试，根库结果不重复加总。

正式验收门要求完整重跑原IRQ/DMA/协议/块设备48次启动，再加块设备INTx/MSI-X两种配置、AVX/SSE两种CPU、各首次/重启8个Socket正例及2个真实ABI摘门，总58次（41个33、17个35）。每个Socket正例保留原20项Ring3/异步块/SMP/动态链接/OOM/Shell场景，新增数据报场景；真实client先dup、fork，parent关闭自己的引用，child exec后验证CLOEXEC句柄失效而另一句柄仍能通信。Python逐字节独立检查每次2帧ARP、双向96字节含0载荷、双向零长度及最终1字节ACK，共7帧、TX/RX各576字节；域/description/引用归零后再跑原交互Shell，最后reset且禁busmaster后归还原6页DMA。

12项策略必要性分别摘除显式Policy、固定peer、原预算时钟、零长度收费、用户写权限、unpin、provider身份、网络retain、fork失败回滚、CLOEXEC、root provider绑定和root退出清退。两项硬件对照分别摘除open及transfer的49号实际入口，必须先严格build/Clippy成功，再以RING3_SOCKET_PROGRAM指定断言退出35；编译失败、超时、无关崩溃均拒绝。十一份历史回执只核对哈希，不反填新测试数。新JSON逐字段往返并保留同轮源码及二进制摘要。

开发修订留痕：大Network曾在64KiB idle栈构造，反汇编帧0x676b8且真实来宾状态损坏；移至boot构造Box，未扩大trap栈或RAM。global_asm模块顺序使SAVE宏不可见，process_trap改为原顺序15次push自包含。原独立535项通过后，根库serde_json带入额外PartialEq实现，使空Vec断言类型推导失败；将测试期空缓冲显式为Vec<u8>，不改判据。首个固定peer摘门导致data未使用，被-D warnings拒绝，未计为必要性成功；保留数据读取、仅解除peer比较后重验。首个正式格式检查只报新探针排版差异，修正后重跑。根库原有6项host_tests由memory-host启用，独立夹具不含它们；修订为逐名校验153项共享加这6项，且冻结host_tests源码哈希，未放宽任意额外测试。MSI-X正例与传输摘门曾在UDP前同样发生supervisor fault；保存帧诊断为cr2/rip=0x171055、error=0x11，反汇编确认device_message_0位于rodata，根因是IRQ汇编继承context尾部段状态。两处改用显式64位text及成对pushsection/popsection，常量仍在只读NX段，不扩大栈或放宽W^X。新ELF门已对修复前实际映像拒绝device_irq_entry；每个新映像逐名检查52个IRQ/context入口在只读可执行text、MXCSR常量在只读NX段，真实MSI-X重新启动验收。实际能力以正式回执状态为准，整体网络仍in_progress；TCP/UDP6、每wire Socket归属、公平排队、IPv6及覆盖矩阵其余项继续实施。

## 原 Runtime 共享 I/O 的可信接口 worker

接线入口为[network_runtime/mod.rs](../src/network_runtime/mod.rs)，可信同步服务门为[io_service.rs](../src/user_runtime/io_service.rs)，测试为[tests.rs](../src/network_runtime/tests.rs)，独立no_std/共享源码入口为[harness.rs](../src/network_runtime/harness.rs)。从原Runtime取得IoOwner，Session::open借用这个Runtime、Network及原InterfaceId；不新建Runtime、IoShaper、MemoryManager、线程或隐藏时钟。IoOwner持有原Pid/主TaskKey，跨Runtime、退出、回收复用或exec替换窗口均拒绝；这是内核可信归属API，不是给用户的设备或socket权限。

- TX先经原接口/时间/FIFO/帧Budget/发送历史预检，再在同一次原后端回调内向原IoShaper准入。Wait/Denied不调用后端、不出队、不扣帧Budget、不新建发送历史；真正调用后端后，无论Accepted、Backpressured还是Rejected都保留该帧全额共享I/O成本，结果枚举逐项返回charged，不能免费重试。只有Accepted走原commit_transmit和记录门。仍继承32槽严格历史满时SentHistoryFull、阻塞队首的代价，不静默绕过。
- RX先复用同一个核心preflight_ingest做接口/链路/时间/帧额度检查，然后在原IoShaper准入后解析；畸形输入也收费。Processed明确转移本次输入所有权，即使内部result为解析/过滤错误；Wait/Denied保留调用者输入和帧Budget。空畸形输入收1个service byte，completed仍为0，避免零额度请求路径。ARP和其他历史豁免帧仍收真实Ethernet字节；三片实证82+82+60=224，包含末片padding。
- 核心预检在预算拒绝前仍推进调用者逻辑毫秒，保留原ingest语义；Wait也可能推进协议时钟，TX预检可使旧历史到期，不承诺所有状态不变。共享桶只用原scheduler.now()的tick；网络毫秒不能补充Runtime额度，两种时间单位不暗中互换。Wait.until为Runtime tick提示，不创建自动重试或睡眠worker。
- service_io同步执行一次并立即结算，失败/部分完成保留完整reservation，复用既有syscall和ManagedBlock规则。IoShaper.completed在这里指同步字节交接，TX Accepted不是物理used完成，RX也不是应用已接收；本层不持有异步permit或用户pin。回调不得重入、在发布后unwind或保留借用帧给DMA。
- 全接口流量记给明确的可信worker，尚无每socket用户任务归属或共享worker公平排队；owner退出只拒绝新的service调用，不自动清退Network队列，也不停止或回收DMA。独立NIC映像已将真实DMA/收发记到原Runtime；统一用户内核已另验原始Ethernet/块设备IRQ共存；本层不代替下节connected UDP4的Ring3继承、阻塞和退出验收；每wire Socket归属及网络SMP分工仍待补。

复现命令为 python -X utf8 -B -u tools/network/runtime_acceptance.py --qemu D:/develop/workspace/rust_workspace/elara_os/target/platform-tools/qemu-20260811/qemu-system-x86_64.exe --zig D:/develop/workspace/rust_workspace/elara_os/target/platform-tools/zig-x86_64-windows-0.14.1/zig.exe 。原里程碑冻结435项共享源码与根库12项；当前入口补入设备81（含6项统一路由）和DMA5后，先独立严格no_std构建、当前543项共享源码、9项严格编译后指定断言转红的必要性对照，再在根库比较同名22项；这些不重复相加冒充独立覆盖。随后完整重跑历史关联/待发/ICMP/分片/IRQ/NIC与9次块设备，共31次QEMU，设备与网络核心另按原层记录，历史75及184/105冻结数不反填当前81及192项；这些启动仍为原独立NIC/块设备兼容回归，不冒充新Runtime硬件接线。

本轮再冻结原共享I/O JSON，合计九份历史回执原样保留。新正式JSON必须同源前后相等并逐字段往返；开发探针不生成正式回执。草稿最初只加独立RX预检，摘除adapter预检后严格编译暴露helper未使用；现将原ingest也提取到同一个预检门，不加allow、不把编译失败算必要性通过，再跑435项正例和指定断言反例。网络整体仍in_progress。

## 原 Runtime 内存池中的真实 NIC/DMA

入口为[memory/dma_memory.rs](../src/memory/dma_memory.rs)、[MemoryManager委托](../src/memory/virtual_memory.rs)、[Runtime受限门](../src/user_runtime/io_service.rs)和[真实来宾](../src/device/baremetal/network/runtime_dma.rs)，策略测试为[dma_tests.rs](../src/network_runtime/dma_tests.rs)。DmaMemory是sealed safe trait，仅原PhysicalMemory和MemoryManager能够实现；Runtime::dma_memory返回其原MemoryManager的受限借用，不返回私有pool、VMA/task页令牌、映射、CR3或Backend。设备Dma和VirtIO probe/shutdown借此接口，原地址/实例/代际/pin/发布/停止检查保留，不新建页池或Runtime。

- 设备页与进程页共享原free/pinned统计和容量。五项策略测试覆盖进程装载/退出后仍留DMA页、外来Runtime归还保留原lease及双方统计、已发布及Pending停止保留pin、128页DMA占满后spawn失败回滚/释放恢复，以及run/address/split/pin/unpin/release的外来令牌保留。spawn按原lazy规则用页；exit后须dispatch证明off-CPU再reap，不假设整个栈预分配或exit立即回收。
- 两块真实VirtIO直接从同一Runtime取得共6页pin。Polled和Interrupt各完成ARP/UDP往返；原120字节worker额度耗尽时不得调用发布后端，补原Runtime tick才继续。收发仍走Session和原IoShaper；completed计同步交接，不表示物理完成或用户读取。
- 再发布60字节retire帧后取消并退出两个worker，仍保留6页。只有原reset确认、PCI busmaster关闭读回、停止门和ring退休后才归还；重新probe须换DeviceId，第二次shutdown回到初始physical统计。任务退出拒新service不等于清退协议队列或停止设备。
- 外部检查器逐字节核对5个60字节帧（ARP2、UDP3，含retire发布）的MAC/IP/端口/载荷/checksum/padding。最终completed=540（TX300+RX240），charged=120初始reservation+真实TX尝试字节+RX240；无背压时为660，背压尝试全额收费并有attempted计数，取消不退款。日志体现后端拥有副本，不当作retire已送达应用。
- 来宾是独立BSP supervisor映像。Paging先映射APIC页，再复用原smp::initialize_bsp；INTx沿用原用户内核ExtINT设置后才开IF。AP入口复用原SMP符号，但本映像不启动AP，AP heap命令明确拒绝。尚未执行网络Ring3 ABI或接入现有统一用户内核的网络睡眠/唤醒/IRQ分发。

复现命令为 python -X utf8 -B -u tools/network/dma_acceptance.py --qemu D:/develop/workspace/rust_workspace/elara_os/target/platform-tools/qemu-20260811/qemu-system-x86_64.exe --zig D:/develop/workspace/rust_workspace/elara_os/target/platform-tools/zig-x86_64-windows-0.14.1/zig.exe 。产物写target/network-dma，默认不覆盖历史JSON。整轮包括515项共享源码、根库同名17项、原9项Runtime策略、本轮7项DMA策略对照、外部伪造分配器在sealed门E0277拒绝、原31次启动及本轮2个正例/4个硬件摘门，总37次（25个退出33、12个退出35）。硬件摘门分别屏蔽CPU IF、保留ISR确认但禁止第二来源计数、抹掉原completed结算、改变原池分配成本，必须命中各自指定断言；编译失败或无关崩溃不算通过。原184/105核心及75项设备分列，不重复累计。

九份历史网络JSON和设备平台回执保留；新回执源/二进制哈希、命令输出和JSON逐字段往返同轮冻结。开发期摘门inliner把无关模块也内联，导致pub(crate)路径编译失败；修为仅内联被摘门的祖先，其余用原绝对路径后重跑，编译失败未算通过。中断摘门先触发原3000毫秒NeighborTimeout而非5000毫秒末端守卫，现保留原时间规则并给该来宾失败标明RUNTIME_NIC_ROUNDTRIP，不把无关unwrap当指定守卫，也未降低超时阈值。测试只用QEMU内部hub，不改Windows网络配置。

## 统一用户内核的多来源 IRQ 与原始帧共存

入口为[路由策略](../src/device/interrupt/routes.rs)、[原设备IRQ边界](../src/device/baremetal/irq.rs)、[统一trap接线](../src/user_runtime/baremetal/main.rs)、[原上下文汇编](../src/user_runtime/baremetal/context.S)及[原始帧探针](../src/user_runtime/baremetal/network.rs)。本轮复用同一个Runtime、MemoryManager、共享块设备与完整原Ring3程序，不用独立supervisor网络映像替代用户内核。

- Routing从实际已登记原子来源表重建快照；INTx取线路并集、共享线可重复，MSI/MSI-X向量映射到确切slot，重复消息slot与保留线拒绝。两PIC掩码保留调用方timer IRQ0，slave来源自动包含cascade IRQ2；移除来源重建视图不撤销其他共享线。
- 35..47及96..103各有实际向量入口，进入原process_trap并沿用GPR、FS及XSAVE/FXSAVE保护。按实际INTx线扫描其全部共享者，读取ISR再分别登记queue/config；消息只给对应slot信用。退休向量只发相应EOI，不挪用其他来源事件。原独立设备兼容入口保留；本轮并非通用热插拔中断迁移接口。
- 两现代VirtIO网卡从原Runtime借同一个dma_memory，固定共6页且pin；普通用户trap和idleloop在原Kernel Guard下串行poll原驱动。每NIC发一帧60字节EtherType 0x88b5，载荷ELARAIRQ加来源字节，双向接收必须逐字节一致并消费各自真实IRQ epoch。PIT 100Hz下300tick前完成，早于原5秒ring超时；全套用户程序退出前仍保留DMA，最终status=0/reset/busmaster关闭后归还原池并验证块设备路由未丢。
- QEMU实见两个NIC共享IRQ10；INTx块设备在IRQ11，消息配置的块设备使用一个MSI-X slot。判据核对实际NIC来源、PIC并集/消息来源及每来源epoch；不错误要求两个PCI功能必有两条物理线。全部8个消息slot的精确分发有策略测试，真实多消息slot同时活跃尚未验收。
- 真实用户内核双CPU继续完成原20项场景（含异步块读）、动态装载/TLS、线程、OOM回收、Socketpair和交互Shell。每次仅新增原始帧共存及reset回收两项；这不是Ring3网络Socket、每socket权限/预算、协议服务或网络SMP分工。NIC仍为ExplicitUnisolated，不借块设备VT-d历史证明网络DMA隔离。

正式命令：python -X utf8 -B -u tools/network/unified_irq_acceptance.py --qemu D:/develop/workspace/rust_workspace/elara_os/target/platform-tools/qemu-20260811/qemu-system-x86_64.exe --zig D:/develop/workspace/rust_workspace/elara_os/target/platform-tools/zig-x86_64-windows-0.14.1/zig.exe --receipt docs/network-unified-irq-acceptance-2026-11-30.json 。同轮重跑DMA及完整原37次兼容启动，增加INTx/MSI-X块设备两种配置乘AVX/SSE两种CPU路径、各首次/重启，共8正例；3个新硬件摘门均须严格build/Clippy成功并命中UNIFIED_NIC_IRQ_ROUNDTRIP退出35，总48次（33正例退出33、15指定反例退出35）。8个新正例共16帧，由Python独立逐字节核对，不把重复的根库6/17项加到521项共享覆盖中。

七项策略对照分别摘除线路并集、精确消息slot、cascade、timer、消息独占、线路归属与保留线门。硬件对照恢复仅首PIC线、错误首来源确认或仅禁止第二NIC完成计数；最后一种仍读取ISR清除电平，避免风暴。完整source快照补入C/h夹具及全部tools脚本，旧兼容快照单列；十份历史网络JSON及设备平台JSON哈希保留，写出新JSON后逐字段往返。

开发修订：首次Probe::open内联使kernel_main栈帧超过8MiB，真实来宾页故障并退出0，未计成功；隔离构造边界#[inline(never)]后实测主帧从0x858f18降到0x6c7ed8，未增加栈或物理内存。共享线首个判据错误假设两个NIC必须不同IRQ，读实际路由后改为核对两个来源及块设备线路并集，未改生产中断门。第二来源反例曾因嵌套if被严格Clippy拒绝，另一个跳过ISR版本虽会转红也弃用；正式只保留读ISR但不增加第二来源计数的版本。首次同源整轮在旧绝对路径反例装载器的routes子模块解析处编译失败；给原interrupt.rs明确同一源码的相对path后，先重跑原12项NIC反例，再重新冻结整轮。编译失败未记为守卫转红，旧冻结保留供修订追溯。

## 已实现的本轮范围

| 能力 | 实现与语义 |
|---|---|
| 接口 | 回环与 Ethernet 接口；地址/前缀/MTU 校验、link up/down、增删；ID 同时绑定 Network 实例、槽位与不回绕代际 |
| 资源 | 固定数组，核心无堆分配、无 unsafe、无 std；不创建任务、线程、宿主 socket、默认 Runtime 或后台计时器 |
| 报文 | Ethernet II 编解码，最短发送帧补到 60 字节；不含 FCS/preamble；输入检查目的 MAC 和单播源 MAC |
| ARP | Ethernet/IPv4 ARP，核对 sender MAC 与 Ethernet 源；只学习发往本地的有效请求及匹配未过期 pending 的回复；支持重试、绝对截止期和邻居到期 |
| IPv4 | 固定 20 字节头、总长/版本/TTL/头校验和/来源校验；本地单播目的过滤；默认发送 TTL=64、DF=1；显式UDP/Echo入口允许分片，本地重组上限1500；保留标志位、矛盾DF及options仍拒绝 |
| 路由 | 接口绑定的 connected 路由和显式静态路由；最长前缀优先、同前缀较小 metric 优先；网关必须在链路内；不转发 IP 包 |
| ICMP | Echo Request/Reply、端口/协议不可达与重组超时错误回复；保留Unverified输入并按原后端接受历史生成有界候选/未匹配/歧义通知，不自动修改路由、PMTU或TCP；全Network共用限速 |
| UDP | 固定接口/端口绑定、冲突拒绝、长度与伪首部校验和；生成非零校验和，计算值零编码为 0xffff；IPv4 接收允许 checksum=0、source port=0；支持空 datagram |
| TCP | 固定版本smoltcp可靠字节流，真实握手、重传、乱序/重复处理、窗口背压、Reno拥塞及FIN半关闭；通过原Network收发门，无宿主socket |
| 队列 | 接口发送、端点接收、Echo 接收均为有界 FIFO；满时返回显式错误；短输出缓冲不消费原 datagram |
| 包过滤 | 每接口16条顺序规则，首条匹配；入站/出站默认动作分别显式配置；Any、ARP、IPv4前缀/协议及TCP/UDP源/目的端口范围。所有自动回复复用出站门；替换策略清退禁止的旧帧，保留存活帧FIFO次序 |
| 时间 | 调用者传入单调毫秒，倒退和 deadline 加法溢出明确拒绝；ARP 重试由调用者再次调用驱动，无隐藏 worker |
| 计量 | 调用者持有同一 Budget，按入站/出站 frame 字节和包数扣减；畸形输入也扣入站成本；额度不足不出队、不增加 frame 计数 |
| 失效 | 删除接口清退对应 socket、route、邻居及队列；旧 ID 无效；link down 丢弃排队发送并记数、清空邻居，已收到的数据可继续读取 |

协议收发位于 [engine.rs](../src/network/engine.rs)，报文字段和校验位于 [wire.rs](../src/network/wire.rs)，资源和结果类型位于 [types.rs](../src/network/types.rs)，FIFO 位于 [queue.rs](../src/network/queue.rs)。外部只从 mod.rs 导出公共 API。

## 资源、成本与失败分支

- 同一 Network 最多 4 接口、8 UDP socket、8 显式路由；每接口 8 邻居；每发送/接收队列深度4。TX的每槽拥有一份完整数据报及独立分片游标，至多31帧逐个交接，不要求一次占满帧队列。
- MTU 上限 1500、Ethernet frame 上限 1514（不含 FCS）；接口可显式设 68..1500 的 MTU；最大UDP/Echo payload为1472字节；默认发送仍受接口MTU约束，显式fragmented入口及有界接收重组可跨较小MTU。
- 所有缓冲和元数据内嵌于 Network；实际结构字节数由运行程序输出，不将静态容量上限当性能或硬件规模验收。按固定槽数扫描，报文复制成本为 O(frame bytes)，不会随运行时间积累隐藏列表。
- ARP 最多三次请求，最早间隔 1000 ms；首次请求起 3000 ms 为绝对截止期，调用延迟不能延长。Reachable 邻居有效期为 60000 ms。live 表满不驱逐其他 live 记录。
- SendOutcome::Resolving 明示 next_hop/retry_at/probes_sent，**不保留 payload**。调用者仍持有原始数据，在学习邻居后显式重试。成功入队和实际发出是不同阶段；Queued.bytes 是 IP 长度，链路 Budget 按包括 Ethernet padding 的真实 frame 长度扣减。
- take_transmit 只把 frame 所有权交给调用者，tx_frames/tx_bytes 统计该交接；不冒充硬件发送成功。transmit_with 在回调前检查接口和包/字节额度；后端返回 Backpressured 或 Rejected(E) 时保留队首、额度和统计，Accepted 才复用原出队计费路径，恰好提交一次。Accepted 仅表示可信后端已拥有副本，不是物理完成；回调不得在拒收时发布请求，不得在发布后 unwind，也不能将借用 slice 保留给异步 DMA。独立VirtIO后端现已验证轮询/共享INTx used完成与DMA回收；统一用户内核另已验证原始Ethernet IRQ共存及UDP4/TCP4能力协议睡眠唤醒；核心不持有硬件指针。
- RX 校验失败、非本地、未绑定端口、队列满均保持可观察结果。rx_rejected 包括错误和显式 Ignored；不是“成功交给应用”的计数。
- 核心Budget仍是独立API调用额度，不会自动计入Runtime。新增可信接口worker接线须显式借用原Runtime、IoOwner和Network，通过原TaskKey/IoShaper准入；原MemoryManager留在同一Runtime内，不新建默认Runtime、调度器或页池。独立真实NIC已显式归属可信worker且DMA复用原MemoryManager，统一用户内核已有connected UDP4/TCP4协议服务及用户Socket能力，TCP6/真实UDP6 Ring3仍待接（共享Service/用户ABI已接）；原始Ethernet IRQ共存本轮另验，不据同步接线宣称这些集成完成。
- Network管理API仍在调用者内部可信域内使用；用户UDP4/TCP4能力已接原Runtime权限、跨进程继承及ServiceKey，管理配置权限、逐Socket wire归属和网络SMP仍未交付，不能外推为完整OS网络隔离。

### 有界 IPv4 分片、重组与撤销契约

- 策略实现为[fragment.rs](../src/network/fragment.rs)，测试为[fragments.rs](../src/network/tests/fragments.rs)，外部向量入口为[fragment_harness.rs](../src/network/fragment_harness.rs)。仍无分配、无unsafe、无宿主socket，不创建Runtime。完整IPv4报文上限1500（含20字节头），每Network全局4个重组槽；资源不足返回ReassemblyFull，不驱逐其他live元组。
- 原send_udp/send_echo仍DF=1并在ARP前拒绝超MTU；send_udp_fragmented/send_echo_fragmented为明确选择，保留原Resolving不持有载荷语义。出站先按完整数据报执行原端口策略和路由/ARP，再占一个原FIFO槽；每次后端接受只交接一片，非末片payload向下对齐8字节。68字节MTU下最大UDP分成31帧，末帧的Ethernet padding从零缓冲生成。
- 每队列项保留完整原载荷和独立游标。Backpressured/Rejected、无字节或包额度时不前进；Accepted才经公共commit_transmit路径逐帧计量，recorded和原API共用该门。当前同步API会为预检/接受提交分别构造有界帧副本，不冒充零拷贝。purge/close/set_filter仍按完整原端口/载荷清退全部尚未交接的分片，并保留其他项及其游标/FIFO；已交后端的片不能撤回。
- 接收每个物理帧先经原Budget收费和rx_frames/rx_bytes，再校验Ethernet目的/来源、IPv4头checksum/版本/总长/TTL、接口MTU、IP来源/本地目的及分片形状。非末片长度必须是8的倍数，空片、保留位、DF与分片矛盾、偏移末端超过1480拒绝。明确的L3/default Drop在占槽前生效；先前可能匹配的端口规则返回Buffer，不能因暂时看不到端口而越过首条匹配语义。
- 重组键为原InterfaceId（实例、槽、代际）及source/destination/protocol/identification；同元组还核对Ethernet来源与完整DSCP/ECN字节。本轮不同DSCP/ECN的片直接拒绝，不实现ECN混合规则。逐字节位图记录覆盖，无空洞、首片与唯一末端全部成立才组出canonical IPv4头，重新计算头checksum；原UDP/TCP完整checksum、长度、端口规则及接收队列继续拥有最终投递权。
- 支持首片最后到、其他乱序和不同元组交错；任何重叠（包含逐字重复片）、冲突末端或来源/流量字节不一致都把该元组置poison，保留原期限至到期，后续片不能复活。是保守安全策略，不声称接受所有IPv4重叠/重复组合。未完成返回FragmentBuffered，received_bytes含传输头，不表示数据已交应用。
- 首次收到该元组时建立60000ms绝对deadline，后到片不延期；ingest仅在原额度成功扣减后扫描最多4槽，空闲时由调用者显式expire_fragments推进，返回ExpiryReport逐槽记录错误回复/抑制/限速/失败。倒退或加法溢出明确拒绝。reassembly_stats的completed只表示拼齐，不代表通过传输过滤或投递；rejected为冲突/poison尝试，头部错误仍由原rx_rejected观察。
- set_filter、link down、remove清退原接口所有重组；close_udp清退该接口所有UDP重组，TCP purge/abort/shutdown清退该接口所有TCP重组，避免看不到端口的后片越过端点复用门。此保守清退可能影响同接口同协议其他未完成报文，discarded单独记数；不声称可撤销外部链路上仍在飞行的片或提供UDP防重放。完成但接收队列满时返回ReceiveFull、释放重组槽，不覆盖旧数据；短应用缓冲保留已完成datagram。
- 所有非atomic（DF=0）出站报文，包括未实际分片的小包，由内核/进程全局AtomicU64分配16位ID，跨Network/接口重建不回绕，65536个耗尽后IdentityExhausted；不会静默复用而混合尚在链路上的报文。该显式容量上限不是安全熵、定时安全复用或长期无限可用性验收；这些扩展仍在矩阵待办，不靠换Network实例绕过。
- 出站过滤allowed/rule_hits按入队数据报预计的真实帧数记，dropped/drop_bytes按被清退剩余片数及其真实帧字节记（含Ethernet padding）；purge和set_filter返回的仍是数据报槽数。入站完成过滤按累计物理片数/字节记，未完成时不记allowed；L3提前Drop只记本片。以上均为规则/所有权交接计数，不冒充物理发送成功。重组ICMP Echo自动回复仍经原出站门并按需分片；重组TCP进入原Service，未另建TCP栈。

### 现代 VirtIO 网卡与 DMA 契约

- 无unsafe所有权策略位于 [device/net/mod.rs](../src/device/net/mod.rs)，硬件实现位于 [device/baremetal/net.rs](../src/device/baremetal/net.rs)，独立内核入口为 [network/main.rs](../src/device/baremetal/network/main.rs)及其[独立Cargo清单](../src/device/baremetal/network/Cargo.toml)。设备匹配复用Registry，明确要求现代1af4:1041及network class；PCI发现、BAR/capability检查、UC/NX映射、固件MSI/MSI-X关闭均复用原设备框架，不复制一套PCI或物理页分配器。
- 当前至多两块网卡，共享同一Registry、Dma及原PhysicalMemory。每网卡一份3连续页的DMA lease，配对共6页并全部pin；Dma::publish先于queue地址发布。每个方向使用8-entry split ring但同时仅发布一个descriptor/buffer；RX/TX各有独立队列状态和ticket。现代头12字节，帧上限1514字节，queue地址、avail/used与payload区不重叠；无IOMMU，不能据边界校验宣称可限制恶意设备任意DMA。
- 明确协商VERSION_1、MAC及MRG_RXBUF，可选STATUS/MTU；不协商checksum/GSO、control queue、event_idx、packed ring或多队列。当前单缓冲可容纳本栈完整MTU帧，num_buffers必须为1，其他VirtIO多buffer/GSO拆分或巨帧拒绝并隔离（不拒绝完整Ethernet frame内的IPv4分片）；checksum仍由原核心校验。初次未协商MRG时QEMU写0，严格门实际转红；改为协商MRG后头为1，未放宽头部校验，另有摘掉协商的真实QEMU反例。
- TX先由共享策略检查未开GSO时的协商MTU上限及帧界限，再复制到本设备已pin缓冲，再按内存屏障发布descriptor/avail并notify；Accepted仅代表后端拥有副本。used index须恰好前进1、head须为0、TX written须为0，满足后才释放发送信用；正常超时5000ms，绝不通过超时或取消提前复用DMA。出站现通过Network::transmit_recorded_with复用原过滤、FIFO和Budget接受门，再登记已接受报文；原untracked API仍可用，其失效代价见发送历史契约。
- RX校验used/head/26..1526长度和头部后再复制，完成状态保留到显式consume_receive；短输出、额度不足不会重新发布或覆盖原帧。独立内核把同一帧交原Network::ingest，扣除真实帧成本后才消费RX并补回信用；包解析错误仍按原核心收费。每轮每方向至多4次，空RX不误判超时。旧normal/irq入口仍用独立API Budget；runtime/irq-runtime另已显式接原TaskKey/IoShaper和MemoryManager，范围见上节，不外推用户socket预算。
- 配置generation采样有界，MAC/MTU变化、needs-reset、畸形used/header及TX超时显式失败；Protocol/Timeout或取消后禁止新发送，保留页和claims。shutdown先等待device status=0，再禁PCI busmaster并读回，然后Registry::Stopped、ring退休、unpin/release/remove。失败初始化保留Stack所有权供显式shutdown；复位失败保留lease，不用Drop回收。受控重新probe生成新DeviceId，旧ID和旧ring ticket失效。
- probe为显式Polled；probe_mode(Interrupt)要求真实PIC INTx，初始化失败直接返回错误，不回退轮询。两分支都关闭MSI/MSI-X。独立QEMU仅用内部hubport连接两块网卡；不使用user/NAT、socket、TAP、桥接、宿主虚拟网卡或Windows网络管理命令。

### BSP共享INTx与完成事件门

- 复用原[IRQ边界](../src/device/baremetal/irq.rs)和原汇编入口；原initialize(line,isr)保留，委托最多4个来源的initialize_many。预检IRQ范围、非零且不重复的ISR地址后才接管PIC；同一线路可登记多个来源，PIC mask为线路并集并包含slave cascade。ISR逐一读取设备ISR以清中断，只记录queue/config事件，全部来源确认后再EOI；不在ISR里借用协议栈、DMA buffer或Runtime。
- 网卡IRQ配置保留INTx disable，且暂不发布RX描述符；完成ISR登记、epoch快照和PCI INTx使能读回后，才置为active并发布首个RX，避免初始化清状态时丢掉已完成的RX。失败时保留原lease/claims供显式shutdown，不以旧used值冒充中断完成。
- 每个NIC每个方向各持有InterruptEpoch；有新来源事件才检查对应used ring，已完成但未消费的RX仍可反复短拷贝/重试。重复epoch无检查信用，倒退/饱和显式拒绝，计数不回绕；新提交/补回RX前采样本来源epoch，旧事件不继承为新请求信用。VirtIO ISR只区分queue/config，合并事件允许同一新epoch分别检查RX和TX，不伪称每包或每queue一个独立硬件中断。
- transmit_state明确Idle/InFlight；仅通过原完成校验才归还信用，TX deadline在没有IRQ时也继续维护。夹具先发送单独一帧并等待本地TX归还，再开始接收，以隔离证明TX通知必需；之后复用原ARP/UDP/ICMP/TCP路径。当前QEMU两NIC实际共用IRQ 11，两个来源均记录事件；17是本次流量的观察值，不是固定中断/包数关系。
- shutdown先mask并撤销全部来源，再逐NIC reset/status=0、禁busmaster读回、Stopped与DMA回收。已撤销来源返回NotRunning；重新probe采样新的基线，旧DeviceId/ticket仍拒绝。IRQ下的超时保留6页，畸形完成场景先用对端触发真实RX中断，再由探针篡改used head并走原校验；后者是显式测试注入，不是QEMU自发坏DMA。
- 该PIC域由独立BSP内核独占。完成检查由真实IRQ门控，但夹具主循环仍负责协议定时和有界推进，没有把它写成已接统一Runtime的睡眠/唤醒、SMP、MSI/MSI-X、多队列、热拔插或Ring3。旧块设备的单来源入口另外做9次启动兼容回归，不据此声称网卡与块设备已在统一运行内核并发服务。

### 无状态过滤契约

- 类型与匹配在 [filter.rs](../src/network/filter.rs)，公共导出仍只走 mod.rs。Policy::new 显式给入站/出站默认动作；现有可信核心接口初建使用 Allow/Allow 保持原 API 语义，这不是面向用户的安全默认配置。Rule 按插入顺序首条匹配，不按前缀长短重新排序。Prefix 必须是0..32位的规范网络地址；PortRange 包含两端，0为真实端口值而非通配。端口条件支持明确的TCP协议6或UDP协议17，其他组合显式拒绝。TCP解析先验证头长/非零端口/伪首部checksum，允许规则不能绕过协议门。
- 入站先由原 Budget 扣实际收到的帧字节/包额度，再校验可解析字段和过滤；Drop 返回 Ignored(Filtered)，不向 socket 投递、不学习 ARP、不自动回复。字节额度不足连规则计数也不执行。报文校验门复用原解析器，不因规则允许而绕过校验。
- 主动 IP 发送先检查出站规则，禁止目标不会产生 ARP 探测或 pending 邻居。所有真正排队的帧统一经过 enqueue 出站门，包括 ARP 探测、ARP 回复和 ICMP 自动回复。拒绝返回 Error::Filtered；ARP回复排队失败仍遵守原来的先排队后学习门。
- set_filter 在唯一 &mut Network 权威内替换整个策略，重置该策略计数，并在固定队列上至多检查QUEUE_DEPTH个旧帧：禁止帧立即清退并增加tx_discarded，允许帧保持FIFO。返回实际清退数量；不会按新规则重新发送已经交给可信后端的副本。接口删除销毁策略；down/up保留原策略，不能借重连恢复默认放行。实例/代际门与其他接口API相同。
- FilterStats 的 ingress_allowed/egress_allowed 是通过规则的接收/成功入队次数，不代表应用收到或网卡已发送；egress_dropped/drop_bytes 计排队时或策略替换时被禁止的真实帧，包含Ethernet padding。blocked_sends 单列在构造链路帧前被拒绝的IP发送尝试，不能相加成物理包数。rule_hits只计实际入站/入队及旧帧清退的规则命中，不重复累计IP发送预检。所有计数饱和，不增长日志或分配内存。
- 过滤覆盖当前实现的ARP/IPv4（含TCP/UDP）及新增IPv6回环UDP入出站链路，是无状态规则；尚无IPv6 Ethernet交付、转发、连接跟踪、NAT及用户配置权限门。后续协议和转发必须接同一策略权威，不能据本轮结果宣称这些路径已受保护。

### ICMP 错误、原始引用与限速契约

- 入口为[icmp/mod.rs](../src/network/icmp/mod.rs)，专项为[icmp_errors.rs](../src/network/tests/icmp_errors.rs)。自动回复仅在原入站过滤及IPv4/UDP校验之后生成：未绑定UDP端口为Type3/Code3，未知IPv4协议为Type3/Code2；TCP仍由原Service拥有RST等传输行为，不另造TCP处理器。Receive::ErrorReply保留原拒收原因并返回明确ErrorReply，不把错误发送失败当应用投递成功；rx_rejected也计这些拒收。
- 重组完成前保存首片原头和前8字节；即使首片最后到，错误引用也不使用改写过的canonical头。60000ms绝对期限的过期扫描仍最多4槽，逐槽取走后才尝试Type11/Code1。ExpiryReport含expired和4个Idle/Removed条目，Removed明确携带原接口及ErrorReply；poison、无首片和ICMP错误首片分别抑制，不发递归错误。ingest成功扣接收额度后执行同一扫描，结果计入同一icmp_stats；额度不足不执行扫描，不额外创建后台计时器。
- 自动错误为最小28字节原引用（20字节固定IPv4头及8字节传输前缀），加8字节ICMP和20字节IPv4；最终仍经原send_ip路由、ARP、出站预检、enqueue、发送FIFO、后端接受和真实帧Budget。无路由、过滤或下链为Failed(Error)；邻居未就绪、TX满或邻居表满转入下述4槽有界待发，成功取得所有权才返回Deferred。没有用收到的MAC另开旁路，也不把ARP探测或Deferred计作ICMP已发送。初始限速拒绝仍为RateLimited，不保留payload。
- 全Network共享一个令牌桶，接口删除重建/down-up不能重置。这是单Network内共享，不是跨Network重建的全局桶，栈实例创建仍须未来Runtime授权门。初始4个令牌，每250ms补1个，容量4；每个合格错误尝试先消耗令牌，再走路由/过滤/队列，失败和ARP解析也消耗，以限制故障路径成本；抑制错误不消耗。RateLimited返回相对retry_after_ms，临近u64::MAX不伪造绝对deadline；原单调时间门拒绝倒退。自动错误队列仍须原发送Budget，令牌不是I/O额度。
- 不对非首片、短于原头加8字节、ICMP错误、无效源/目的生成错误；现有入口已在此之前拒绝非本地/链路广播/多播/无效源及以太网loopback源。后续增加广播、多播或forwarding时必须扩展同一抑制门，不能因本轮只收本地单播就宣称那些新路径已受保护。
- 错误输入仅接Type3/Code0..15（含Code4的next-hop MTU）、Type11/Code0..1、Type12/Code0..2；共同ICMP checksum先核对，再查至少28字节引用、固定IPv4头/checksum/非首片/原source为本接口。引用允许TTL=0，不要求原完整数据报都在错误消息内，不试图验证缺失的传输payload。保留字段不作为认证。每接口4个UnverifiedIcmpError FIFO，满时ReceiveFull且保留旧通知；通知仅读原28字节，不保留任意长输入。
- 引用与报文来源正确不等于对端身份认证。公开错误仍为Unverified，receive_icmp_notification增加原后端接受历史的候选关联；不按此改变接口MTU、路由、邻居或TCP状态，尚未向socket/用户ABI派发错误。receive_icmp_error保留为返回原error的兼容入口；两者消费同一接口FIFO。set_filter/down/remove清退未消费通知并累计notifications_revoked；UDP关闭和TCP purge只撤销原发送者的已关联候选，歧义保守清退代价见下节。icmp_stats的error_attempts只记初始自动候选，queued累计直接及延后入队；deferred/retry_attempts及deferred_queued/expired/cancelled/revoked/failed分账，通知/溢出/撤销另计，排队不代表设备已完成。
- IPv4 options引用、完整ICMP扩展/redirect、发送记录关联与PMTU应用、ICMPv6均仍列为缺项；ARP解析后重试见下一契约。未实现的Type/Code不能被声称为完整RFC合规。

### ICMP 待发所有权与显式维护契约

- 实现在[engine/deferred.rs](../src/network/engine/deferred.rs)，专项为[deferred_errors.rs](../src/network/tests/deferred_errors.rs)。每Network固定4槽，原28字节引用在Deferred前复制，绑定原接口实例/代际；DeferredErrorId另含Network实例、槽位和不回绕代际。容量满、代际耗尽、时钟溢出分别明确失败，不覆盖已有槽，也不另建默认Runtime、线程、socket或宿主计时器。
- 初始尝试仍先过抑制/令牌/原send_ip；仅Resolving、TransmitFull、NeighborFull进入保留。Deferred明确携带id/retry_at/expires_at，原ErrorReply::Resolving被拥有载荷的Deferred取代，普通send_udp/send_echo的SendOutcome::Resolving仍不保留载荷。若保留门容量或时间失败，此前原send_ip已接受的共享ARP探测可能仍在原队列，Failed不表示这些探测已撤回；错误引用没有隐藏保留。
- poll_icmp_errors(now,work_limit)先固定扫描4槽期限，再轮转执行最多min(work_limit,4)次尝试；零work仍清理到期载荷，但不发包。绝对期限为取得所有权时起5000ms，背压、限速、ARP或流量均不延长；到期先于可发送条件判定。时间必须走Network原单调门，溢出不制造假deadline。
- TX满和邻居表满最短退避1ms；ARP保留原retry_at/probes与原3次/3000ms邻居期限，若原邻居失败则该ticket显式Failed(NeighborTimeout)，不擅自无限重启。权威ARP学习成功可在原retry_at之前唤醒待发；不会从来帧MAC造旁路，也不会绕过原ARP来源/请求/到期门。
- 每次重试重新检查原接口、路由、过滤及共享限速桶，再走原send_ip/enqueue。重试耗令牌；RateLimit作为拥有载荷的等待原因保留原期限。其他终态是Queued、Expired、Cancelled、Revoked、Suppressed或Failed，全部通过枚举区分；接口策略替换、link down或remove只撤销该原接口仍拥有的ticket，down/up和槽位重建不能复活。
- deferred_errors返回固定Vacant/Occupied快照，包含id、原接口和状态，因此ingest顺带触发的重组超时即使随后拒收输入，其ticket也可发现；deferred_error_status精确查询。take_deferred_error在Pending时WouldBlock、Complete时取走并释放槽；终态元数据在take之前仍占槽，不自动丢失事件。cancel重复调用不重复计数；外来或旧ID不能查询、取消或取走别人的所有权。调用者须持续poll并take，不声称已有Runtime睡眠唤醒。
- Queued仅表示转交原TX FIFO，之后由原真实帧Budget及可信后端完成门拥有；取消ticket不能撤回共享ARP或已转交的帧。原队列满和后端拒收不消耗另一个副本，队列/FIFO和Ethernet padding按原门验收。策略、下链清退原TX仍走原权威。
- 待发计数和元数据均有界；未接TaskKey、用户ABI、SMP或跨Network授权，不把可重建Network的限速桶称为全系统限速。与未关联输入通知完全分开，仍不凭UnverifiedIcmpError改PMTU、路由或TCP。

### 已发包历史与候选关联契约

- 策略与固定历史位于[history/mod.rs](../src/network/history/mod.rs)，原收发接线位于[engine/history.rs](../src/network/engine/history.rs)，公开API测试位于[sent_history.rs](../src/network/tests/sent_history.rs)，独立向量程序位于[history/harness.rs](../src/network/history/harness.rs)。每Network最多保留32份28字节原引用及固定元数据，SentPacketId绑定实例、槽位和不回绕代际；绝对有效期为后端Accepted起30000个调用者毫秒，不因收包、重试或查询延长。
- transmit_recorded_with先复用原接口/时间/FIFO/真实帧Budget预检，预留可记录的元数据，再调用可信后端；只在Accepted后经原commit_transmit计费/推进游标一次，并提交历史。Backpressured/Rejected不记录、不消耗历史代际，也不移走原帧。deadline溢出、代际耗尽或32槽全live时在调用后端前明确失败，满表返回SentHistoryFull，**不会驱逐live历史**；代价是该队首须等待过期、显式forget或撤销后再试，不能把该严格选项当成无限吞吐。
- 记录原UDP SocketId、原TCP lease epoch及本地端口，或Echo的kind/identifier/sequence。首片保留实际ID/MF/原长度和精确8字节传输前缀；非首片、ARP及自动ICMP错误等按TrackingExemption显式豁免，即使历史已满也不占新槽。不把豁免结果包装成已记录；其余源端点不存在的输出明确UnsupportedOrigin。原UDP/TCP生成与过滤门未旁路。
- ingress校验、原预算和过滤均通过后，按原InterfaceId、version/IHL、总长、ID/flags、协议、源/目的地址及全部8字节传输前缀查live记录；TTL、IP头checksum及DSCP/ECN不作标识相等条件。结果在ingest时固定为Unmatched、Candidate或Ambiguous，后发同键报文不能追认旧通知。重复的多次Accepted形成歧义，不能擅选一份。Candidate仅表示**保留历史内恰有一个候选**，既不是报告者身份认证，也不证明历史时间窗外或未记录输出中不存在同键报文；不自动改PMTU、路由、邻居或TCP状态。
- 接收时的快照可在历史后续到期后保留于有界通知队列，不能把它当作现在仍live的证明；需要当前有效性时用sent_packet(id, now)重新校验。先查实例/代际再推进时钟，外来或stale ID不能借查询推进另一Network的时间。过期检查发生于记录准备、错误关联及有效ID查询；调用者没有推进这些入口时不承诺后台定时清理。forget_sent_packet释放指定历史，并把已排队的同ID Candidate降为ExplicitlyForgotten。
- 混用旧take_transmit或transmit_with的Accepted会撤销该接口所有保留历史，将其已排队Candidate/Ambiguous降为UntrackedEgress；拒收或背压不触发撤销。后续错误若无live记录仍返回NoRetainedPacket。UDP关闭、TCP purge/retire/shutdown只撤销原origin的记录和Candidate；由于歧义通知不保存所有候选ID，相关origin撤销会保守清退该接口全部Ambiguous，其他通知保留FIFO。接口策略替换/down/remove撤销该接口记录和通知，不影响其他接口。通知清退累计notifications_revoked，历史recorded/expired/revoked/forgotten/untracked_invalidated由SentStats分账。
- 独立VirtIO夹具的公共pump和原首片发送均改走recorded API，可信后端复制/DMA发布、原used完成门、IRQ及reset回收均保持原链。收到端口错误时核对Udp(SocketId)、原接口和原引用；60000逻辑毫秒重组超时到达时，30000毫秒历史已到期，必须Unmatched，不伪造仍关联。该入口不等于统一Runtime、用户错误投递或完整PMTU发现已完成。

### DNS 客户端与缓存契约

- 入口为 [dns/mod.rs](../src/network/dns/mod.rs)，编解码在 [dns/wire.rs](../src/network/dns/wire.rs)，失败路径与实报文测试在 [dns/tests.rs](../src/network/dns/tests.rs)。Resolver::open 在原 Network 绑定独占 UDP socket；begin/poll 仅走原 send_udp/receive_udp，全部真实帧仍经过原过滤、实例代际和收发 Budget。没有第二套 UDP 栈、宿主解析器或隐藏 Runtime；尚未获得 TaskKey/用户权限集成验收。
- 服务器数值地址/端口、临时源端口、超时、重试间隔、次数和缓存上限全部显式提供，不读取或修改 Windows DNS，也不在失败后切换公共服务器。Name 接口支持 ASCII 标签、大小写归一与单个尾点；非 ASCII/IDNA、搜索域、hosts/NSS、服务发现及 DNS 服务器配置权限尚待接入。
- 无分配固定容量：4个未消费查询、8个缓存键、每答案8个去重地址、512字节经典UDP DNS报文、32个资源记录、最多7跳CNAME及128步名字解码。超容量拒绝，不把截掉的地址集当完整答案。支持IN A/AAAA，AAAA只表示解码IPv6地址，不代表已经能够通过IPv6连接。未知IN记录按有界长度跳过，不把Additional胶水记录当查询答案。
- 应答须来自明确服务器的地址和端口，匹配原事务ID、问题名字、类型、类和响应标志；不匹配或畸形报文只计ignored，不能提前完成请求或填缓存。压缩指针必须指向消息头之后的更早位置；循环、前向指针、越界、截断、错误RDATA长度及尾随垃圾拒绝。CNAME按owner追链，顺序独立，限制循环/冲突；缺少最终答案的别名明确返回IncompleteAlias。
- 正缓存TTL取整条CNAME/地址链的最小值与本地上限；TTL为0或高位非法的值不缓存。负缓存区分NameError与NoData，仅相关后缀SOA存在时使用min(SOA TTL, MINIMUM, CNAME TTL, 本地上限)，无SOA则不缓存；过期键不返回旧值。并发同名结果替换同一个键，优先于较低空槽，防止旧长TTL结果复活。缓存失效/策略变更可显式clear_cache，当前不提供持久化缓存。
- 时间由调用者提供，回退/溢出明确报错；绝对查询期限不因重试或队列背压延长。poll给入总工作上限，另有固定4槽期限扫描；ARP Resolving不冒充DNS已发送，也不保存调用者之外的隐式载荷。单独poll仍明确返回TcpRequired；attach_tcp和poll_with_tcp提供自动回退，服务器RCODE错误明确返回。EDNS/DNSSEC仍未实现，不称完整现代DNS协议支持。
- 事务ID与临时端口必须由未来受信运行时的安全熵源提供；本层不内置可预测PRNG或默认固定ID。每Resolver用65536位图阻止本实例生命周期内ID复用；不能把它外推为跨新socket周期的全局不复用保证。运行程序的固定0x1234仅用于可复现夹具，不用于真实服务器。未获安全熵及用户权限验收之前，不对不可信网络宣称完整抗伪造保障。
- QueryId也校验Resolver实例和不回绕代际。cancel、超时和完成清退仍由本栈拥有的该事务UDP副本，其他查询FIFO保留；Network::close_udp统一清退该socket仍排队的UDP，避免端口复用后旧包继续发出。已交给后端的副本不能撤回，链路级共享ARP也不伪称可按DNS查询撤回。close释放socket并清空查询/缓存；接口已移除返回AlreadyRemoved，外来Network不能消费该Resolver所有权。调用者必须在所属Runtime退出门显式close，Drop不持有Network也不创建后台回收线程。
- 内联答案与结果枚举体积固定且按值返回；局部large_enum_variant豁免带有禁堆分配的原因，不通过Box把未计量分配藏入核心。内存上界和调用栈仍需在裸机集成时纳入原MemoryManager预算。

### DNS 自动 TCP 回退契约

- 状态机在 [dns/stream.rs](../src/network/dns/stream.rs)。Resolver::attach_tcp借用调用者**原有**tcp::Service的一个预留槽和RX/TX缓冲，响应缓冲另由调用者提供，长度12..65535字节。每Resolver同时一个TcpChannel，每Channel串行服务原4槽pending；不新建协议栈、Runtime或宿主socket。
- poll_with_tcp核对Resolver/Network/Service/接口身份，处理UDP TC，调用一次Service::poll，再执行至多min(work_limit,QUEUE_DEPTH)次流操作。PortCredit::Backpressured明确表示缺少端口信用；Ready要求端口>=1024且该Service生命周期从未用于出站连接。安全随机端口由未来受信调用者提供，本层不使用固定默认或伪造熵。等待端口、排队和握手均计算在原查询绝对deadline内。
- 查询和响应使用两字节网络序长度前缀；部分写、拆分前缀、分段报文和早EOF均显式处理。TCP parser上限65535字节，UDP仍限制512；两者共用原来源/事务/问题/类型/类、32个RR、8个地址、有界CNAME和TTL门。TCP上再收到TC为终态TcpRequired，不无限回退。大于调用者响应缓冲返回Capacity；错误不缓存。
- Udp/WaitingTcp/Tcp/Done枚举约束传输阶段，回退后不继续重发或接收旧UDP答案。完整TCP应答经原TTL上限后写同一缓存。每次完成执行明确本地AbortUnconfirmed，清退仍由本栈拥有的TCP副本，再擦已用查询/响应区；保留缓冲供下一个fresh port。未实现持久连接、流水线、多查询复用或服务端FIN确认，不声称这些能力已完成。
- active TCP查询用TcpChannel::cancel原子清退后才释放QueryId；普通cancel拒绝TcpChannelRequired。若单独UDP poll触发active TCP超时，take也先拒绝，须poll_with_tcp清退后取结果。先TcpChannel::close，再Resolver::close；Channel关闭将未完成非UDP请求置TransportClosed，保留其他UDP请求。接口移除或Service先shutdown后，close仍验证原实例/epoch/代际并以AlreadyRemoved清理本地状态；外来Network/Service不得消费所有权，不关闭其他TCP连接。Drop不代替显式退出门。
- [独立运行夹具](../src/network/dns/harness.rs)两轮复用同一对客户端/服务端缓冲：真实UDP TC、真实TCP握手/分段查询与响应、原TTL缓存命中、显式清退和重新监听。Python独立构造692字节压缩CNAME/A应答（大于UDP上限），核对两轮IPv4/UDP/TCP checksum、seq/ack、精确长度前缀和无空洞双向字节流。该夹具未打开宿主socket。

### TCP 可靠流与生命周期契约

- 入口 [tcp/mod.rs](../src/network/tcp/mod.rs)，无宿主后端适配 [tcp/device.rs](../src/network/tcp/device.rs)，同源测试 [tcp/tests.rs](../src/network/tcp/tests.rs)。协议引擎固定为smoltcp 0.14.0（0BSD，Cargo.lock记录来源及checksum）；只启用medium-ip/proto-ipv4/socket-tcp/socket-tcp-reno及其socket子feature，禁用默认、std、alloc、raw socket和TUN/TAP功能。上游来源为 https://github.com/smoltcp-rs/smoltcp ，对应版本文档为 https://docs.rs/smoltcp/0.14.0/ 。本轮不修改第三方registry源码。
- 该依赖要求Rust 1.91，根Cargo.toml的声明从1.89提升至1.91；本机实际使用1.92.0验收，未将此写成已运行1.91工具链。独立no_std严格编译也链接同一Cargo构建的精确rlib，验收从compiler-artifact读取真实feature及库SHA256，避免误选同名旧产物。
- 一个接口独占一个Service，调用者提供1..4个SocketStorage槽及每socket的RX/TX借用缓冲（各1..65535字节）。Service内嵌4帧staging、65536位本地端口使用图和最多4个退休socket描述符；出站本地端口在同一Service内不复用，被动端点可显式relisten原监听端口。不能外推为跨Service重建的全局TIME-WAIT或旧SYN全局防重放保证。所有元数据和缓存容量固定，无隐藏分配。
- Service::open显式提供非零ISN种子、单调毫秒和1..600000ms协议超时；真实网络的种子必须由可信安全熵源提供。夹具固定种子仅用于重现，不能冒充安全熵验收。所有操作核对Network/接口实例及代际、TCP服务epoch、socket代际；open的失败时间检查先于发布服务注册，避免失败后占住接口。
- listen/connect/state/accept/send/receive/close_write/remove提供监听、连接、部分写、读取、FIN半关闭和清退。Read区分Bytes/WouldBlock/EndOfStream；FIN后另一方向仍能发送。accept针对该listener自己的一条连接，不存在通用POSIX backlog或监听端口多连接accept队列；用户socket ABI仍未接入。
- reserve在无tuple/无包的Closed状态绑定缓冲；retire清退仍由本栈拥有的副本而保留缓冲；reconnect要求Closed并使用fresh本地端口，relisten只允许原被动端点的原端口。两者先检查路由/身份/代际和容量，再发布新代际，旧Id立即失效，代际耗尽拒绝。连接复用显式重建Reno控制器，避免继承旧cwnd/恢复状态；不只清RX/TX。重连后的实际初始双向发送窗口以连续三轮真实报文验证，分别摘掉主动/被动重置会使同一断言转红。
- smoltcp只看到Medium::Ip及本地源地址；原Network继续独占静态路由、ARP、Ethernet封装、接口过滤和最终TX/RX队列。SYN、数据、ACK/FIN/RST均通过同一包门，过滤禁止的发送不会先产生ARP。传输校验通过不表示已获得TaskKey/用户授权。
- poll每次至多min(work_limit,QUEUE_DEPTH)个入站、协议输出及原队列提交；协议计时另有最多4槽的固定维护。staging仅在原Network接受后出队，ARP Resolving/TransmitFull保留原副本；Rejected返回实际错误，不冒充发送成功。PollReport.queued表示进入原队列；真实帧仍须经过take_transmit/transmit_with的原Budget计费与可信后端接受门，不能重复计费或把staging当硬件完成。
- 超时维护无输出token，不因原队列背压停摆。维护时先将最多4个socket描述符移出原集合，再逐个单独访问计时器，最后恢复；借用缓冲和协议状态不复制。这个Medium::Ip适配不使用smoltcp的邻居延期元数据，恢复集合不会另建ARP权威。把已经Closed的socket移到Service退休数组，清退本端口的staging/原TX/未处理RX，留下Owned::Closed状态，state仍可读Closed，普通收发显式ConnectionClosed；原借用缓冲仍在，可显式reconnect/relisten，remove/shutdown则释放描述符。
- remove的OnlyClosed分支不得强制中断；AbortUnconfirmed明确不声称对端已确认RST。两分支均清理仍由本栈拥有的副本并拒绝旧ID；共享ARP及已经交给后端的副本无法按连接撤回。shutdown清退全部传输副本并归还接口注册，接口已移除返回AlreadyRemoved；外来Network不能消费此Service。Drop不持有Network，调用者须在未来Runtime退出门显式shutdown。
- next_wake仅暴露协议引擎的下一计时提示；调用者还必须处理收包、原队列信用恢复、ARP retry_at和背压事件，不是已经接好的系统睡眠/唤醒调度。已有独立VirtIO轮询/共享INTx NIC和DMA回收，但尚无统一Runtime IRQ服务/Ring3、完整ICMP关联/PMTU或安全熵/权限接入，因此不据本轮进程内结果声称互联网部署完成。

## Windows 安全边界

历史核心/内部NIC验收只在本worktree与target中运行，进程内链路和QEMU hubport不连接宿主网络；该历史闭合命令集不使用user/TAP/bridge。顶部新增外网验收单独允许QEMU进程内user backend，经已有宿主连通性访问用户指定站点；UART的127.0.0.1 socket仅为控制台。两类路径均不调用Windows网络管理工具，不修改网卡/IP/DNS/路由/代理/防火墙/服务/注册表，不安装TAP或驱动。Git同步只用已有HTTPS连接；此说明不等同于整台Windows主机网络活动监控。

既有文件系统 [network_fs.rs](../src/filesystem/network_fs.rs) 使用宿主 TCP，本轮没有替换或调用该传输，也没有将其计入自有协议栈结果。既有 user_runtime 的 socketpair 仍是本地流式 IPC。

## 复现与证据

在本 worktree 执行：

~~~powershell
python -X utf8 -u tools/network/acceptance.py
~~~

该命令依次执行锁定的离线协议依赖构建、限定文件格式检查、同源 no_std 严格编译、全部网络专项测试、独立运行程序、Python 独立编解码报文/压缩CNAME应答/TCP流及DNS自动TCP回退、逆序分片及真实padding核对、65项必要性对照、根库网络测试、全目标严格 Clippy 和默认宿主程序构建。首次编译仍取决于本机 Cargo 离线缓存；脚本不自行联网安装工具或依赖。--core-only仍构建依赖，仅跳过后续Cargo集成回归，不等于完整验收。

快速重跑已经构建的程序：

~~~powershell
target/network/network-demo.exe
~~~

程序的回环路径实际传递 IPv4/UDP 和 ICMP frame；两独立 Network 的虚拟链路实际交换 ARP 请求/响应、UDP 请求/响应、ICMP 请求/响应。Python 另按 struct/独立 checksum 生成含 NUL/非 ASCII payload 的输入，并逐字节核对 Rust 发出的 Ethernet/ARP/IPv4/UDP frame，避免只靠同一编解码实现互相证明。

必要性对照在内存中摘除一个生产校验，以 stdin 交给 rustc，原文件不改动；每项必须先编译成功，再在指定断言得到恰好一项测试失败。对照涵盖IPv4/UDP/ICMP校验和、保留标志位、实例、代际、字节/包额度、ARP sender 绑定、最长前缀、过期槽位归属、发送背压，以及驱动拒收保留、回调前额度门和接受后实际出队；新增过滤入站门、自动回复出站门、ARP前预检、旧队列清退、源前缀和目的端口匹配6项。编译失败或非预期 panic 不计对照成功。

DNS运行程序实际经本栈UDP查询/应答后再次命中缓存；Python独立构造CNAME加压缩A记录并逐字节核对Rust查询及最终canonical名字。新增8项摘门对照分别针对来源、事务ID、问题、缓存过期、压缩指针、负TTL、查询取消和统一UDP关闭清退；均要求编译成功后指定断言单独转红。

TCP运行程序输出实际交换的Ethernet frame，Python独立核对IPv4/TCP伪首部checksum、MAC/IP/端口绑定、三次握手seq/ack、包含NUL的完整请求、EOF后响应及双方FIN被确认。新增7项摘门分别验证TCP checksum、服务epoch、staging接受后恰好出队、abort清退、timeout清退、TCP端口策略和多连接计时公平；不摘第三方协议源码。

DNS/TCP历史轮相对1350794新增8项测试与12项必要性对照，合计112项与49项；本轮分片后为133项与65项，增量另见下节。新增对照分别摘掉自动回退、长度前缀、停止UDP重试、TCP TTL上限、取消清退、退休缓冲保留、复用代际、fresh端口、主动Reno重置、被动Reno重置、Channel实例门和撤销后清退分支；对照只修改内存副本，要求指定断言恰好0通过/1失败。该历史轮冻结只认DNS/TCP历史JSON，不借旧104/37结果；当前源码以本页当前正式入口为准。

回执记录命令/退出码、对照结果、源码 SHA-256 和前后冻结；JSON 写出后重新解析并逐字段比较。专项与根库的网络测试是同一组测试，不重复累计为两倍覆盖。未运行整树历史功能回归，不借用旧模块验收数量。

## VirtIO NIC 独立验收入口

~~~powershell
python -X utf8 -u tools/network/nic_acceptance.py
~~~

该命令默认查找项目target/platform-tools中已有的QEMU和Zig；独立worktree可显式传入--qemu与--zig的现有可执行文件路径。不下载或安装驱动，不创建宿主网卡。--development-probe或--controls-only仅做开发检查且不生成正式回执，不能当作完整里程碑通过。

轮询NIC流程为共享策略no_std严格编译、当前53项device测试（原47项、5项NIC及1项IRQ epoch）、12项内存源码摘门、完整150项/77对照网络核心回归、宿主全目标严格Clippy及默认构建、独立裸机严格构建/Clippy、4次正例QEMU和3次硬件反例。f97f3ce历史JSON冻结的是52项；当前重跑默认输出target/network-nic/acceptance.json，不覆盖历史JSON。正常来宾实际交换ARP/UDP/ICMP及3段TCP请求、EOF后响应和双方FIN确认；另验RX零额度/短缓冲保留、取消后保留DMA、复位读回/禁busmaster及重新probe。其他3次正例分别为无网卡不降级、故意不notify的TX超时、注入坏used head后的隔离，均要求出口33和对应标记。畸形used由测试探针合成，不称QEMU设备主动产生坏DMA。

12项策略对照逐一摘掉owner、namespace、used index、head、长度、RX保留、取消隔离、deadline、Stopped复位门、头部num_buffers、序列及DMA发布门；必须编译0、指定断言恰好0通过/1失败。3项硬件副本只在target内移除MRG协商、reset调用或busmaster关闭，各自严格构建/Clippy成功后真实来宾退出35并命中对应头部/状态/读回拒绝，不把编译失败或普通正常出口当作对照。

Python独立核对实际接受到网卡的17帧：Ethernet/ARP字段及padding，IPv4/UDP/ICMP/TCP checksum与地址端口，TCP流无空洞、重复一致、80/19字节二进制双向载荷以及两个FIN均被ACK。帧数是本次夹具实测，不是驱动吞吐或固定包数保证。设备测试与150项网络测试是不同过滤组；已有77项核心对照与12+3项NIC对照分别记账，不借历史回执重复累计。本轮未运行完整原用户内核或Linux来宾回归；旧块设备的独立启动兼容性由下述IRQ流程单列。

源码/构建清单/工具/两个权威账本在运行前后冻结。当前正式JSON内嵌同轮核心回执、所有命令输出、每个对照、来宾退出及原始帧，写后再解析逐字段往返核对。该JSON的Windows安全说明来自审阅过的闭合命令集和源码边界，不伪称监控了整台主机的所有网络活动。

## 共享IRQ正式验收入口

~~~powershell
python -X utf8 -u tools/network/irq_acceptance.py
~~~

[irq_acceptance.py](../tools/network/irq_acceptance.py)接受同样的已有--qemu/--zig路径参数。先完整重跑上面的NIC/核心流程到target并嵌入本轮回执；再跑irq、irq-missing、irq-timeout、irq-poison四个正例（均33），对正常IRQ流量做同一独立字节核对。新增4项策略对照摘掉fresh/monotonic/saturation及协商MTU门，要求严格编译0、指定断言恰好0通过/1失败；新增5项真实来宾反例依次屏蔽CPU中断、停止第二来源分发、抑制RX通知、抑制TX通知、遗漏来源撤销，均须严格构建/Clippy通过后以指定TX/RX deadline或撤销断言退出35，超时杀进程不计成功。

共享IRQ边界变化还触发原设备runner的严格构建/Clippy和9次独立块设备启动：VirtIO/ATA各初启与重启、只读及取消/超时/坏完成/无盘。证据完整嵌入同轮IRQ回执并由当前分片JSON内嵌，未借原17阶段回执宣称重新运行用户内核或Linux。--development-probe和--controls-only不生成正式JSON；只有默认全流程完成、源码前后相等且JSON往返一致后才能认领本里程碑。IRQ默认写target/network-irq/acceptance.json；旧IRQ/NIC/DNS/TCP JSON原样保留，当前账本不累计历史测试冒充新增覆盖。

## IPv4 分片正式验收入口

~~~powershell
python -X utf8 -u tools/network/fragment_acceptance.py
~~~

[fragment_acceptance.py](../tools/network/fragment_acceptance.py)接受已有--qemu/--zig路径，先将上面的IRQ、轮询NIC、核心与9次块设备全流程重跑到target，再用同一冻结二进制跑fragments/irq-fragments两次来宾。各次新来宾为127帧：1个原RX信用探针、2个ARP、124个分片；在68字节MTU上，UDP请求/响应与ICMP请求/响应各31片、1472字节应用载荷。Python逐帧核对MAC/IP/协议、offset/MF/DF、总长、所有checksum、末帧padding及精确二进制payload，另核对真实IRQ来源、原取消/reset/busmaster/DMA回收及reprobe门。共27次QEMU：19正例退出33、8指定故障断言退出35；不将watchdog强杀算通过。

核心从112/49增至133项/65对照（新增21测试、16摘门），包括最大payload逆序、洞/首片/唯一末端、重复/重叠/poison期限、全元组、来源绑定、容量、不刷新绝对期限、时钟/溢出、L3提前拒绝及完整端口过滤、原TCP Service、ICMP自动回复、真实片预算/FIFO/后端拒收、原载荷撤销、接收队列满、ID跨实例不复用与显式耗尽。原“所有分片拒绝”守卫修订为保留位/非法形状拒绝，合法分片由新正反例覆盖，未降低校验和或预算门。外部向量另用Python生成31片反序输入，并逐字节核对31片输出。

开发检查--development-probe只跑两个新来宾，--controls-only只跑16个新摘门，均不产正式回执。正式JSON保存同轮完整来源、工具/命令/退出、原始帧及嵌入回归，写出后逐字段JSON往返；历史4份JSON保持原样。本轮没有运行原用户内核整合或Linux网络来宾，不借其他模块旧数量。

## ICMP 错误增量的实跑验收

```powershell
python -X utf8 -B -u tools/network/icmp_acceptance.py --qemu D:/develop/workspace/rust_workspace/elara_os/target/platform-tools/qemu-20260811/qemu-system-x86_64.exe --zig D:/develop/workspace/rust_workspace/elara_os/target/platform-tools/zig-x86_64-windows-0.14.1/zig.exe
```

[icmp_acceptance.py](../tools/network/icmp_acceptance.py)先把原分片、IRQ、轮询NIC、核心及旧块设备全流程重跑到target，不覆盖5份历史JSON；同一冻结二进制再跑errors/irq-errors两次来宾。每来宾11帧：1个原信用探针、4个ARP、1个关闭端口UDP、1个只发首片的数据报、2个Echo及2个ICMP错误。Python独立构造全部11帧并逐字节核对，包括两种错误checksum、原UDP及分片头/ID/MF和精确8字节传输引用；同时核对IRQ两来源、reset/busmaster/DMA回收及reprobe门。超时通过调用者逻辑毫秒推进，明确不是等待60秒真实PIT。总计29次QEMU：21正例退出33、8个原硬件摘门反例退出35且命中指定失败点。

核心同源150项（原133加17），77项必要性对照（原65加12），Cargo测试和独立rustc为同一组不重复累计。新对照覆盖错误checksum、引用checksum/本地source/片偏移、递归错误抑制、令牌消耗/补充、无首片/poison超时、通知容量/撤销及首片原始引用；编译错误不算对照成功。Python另从独立字节输入核对端口错误、Code4未关联通知及超时错误输出；全目标严格Clippy、no_std严格编译、默认宿主构建及裸机严格构建/Clippy共同通过才生成正式JSON。核心局部回执不声称硬件或整体完成。

## ICMP 待发的整轮冻结验收

```powershell
python -X utf8 -B -u tools/network/deferred_acceptance.py --qemu D:/develop/workspace/rust_workspace/elara_os/target/platform-tools/qemu-20260811/qemu-system-x86_64.exe --zig D:/develop/workspace/rust_workspace/elara_os/target/platform-tools/zig-x86_64-windows-0.14.1/zig.exe
```

[deferred_acceptance.py](../tools/network/deferred_acceptance.py)将原ICMP、分片、IRQ、轮询NIC、核心及9次块设备全流程重跑到target，再用同一冻结二进制跑deferred-errors/irq-deferred-errors。每个新来宾9帧：1信用探针、4ARP、1关闭端口UDP、1原首片和2ICMP错误；两端旧邻居均过期，后一次ARP由错误持有者发起，无Echo刷新。Python独立构造并逐字节比较全部帧、原首片28字节引用、checksum和padding，另查IRQ两来源各9次、原reset/busmaster/DMA回收与reprobe门。逻辑时间推进不冒充真实等待60秒。共31次QEMU：23正例退出33、8个原硬件摘门退出35且命中指定失败点。

当前同源168项（原150加18）、88项必要性对照（原77加11）；原TX满测试改为明确拥有载荷并在原FIFO空出后重试，未放宽旧FIFO或预算断言。新对照逐一摘除引用复制、容量、到期边界、绝对期限、工作上限、轮转、实例、撤销、重试限速、代际和终态所有权；严格编译0且指定断言101才计通过。开发期重试限速对照曾先触发辅助函数panic，改为明确的Pending前置断言后重跑，未放宽验收门。另覆盖接收预算不足不创建ticket、隐式重组超时ticket可发现、邻居满/路由删除/取消/各撤销、真实70字节Ethernet预算和后端拒收。

正式回执含完整源码与二进制哈希、命令退出及原始输出，JSON写出后逐字段往返；全目标严格Clippy、no_std、默认宿主和裸机严格构建共同通过才落正式回执。6份历史JSON原样保留；本页历史里程碑的150/77、133/65等是各自冻结时数量，不累计冒充当前新增覆盖。--development-probe与--controls-only不生成正式回执。

## 已发包关联的整轮冻结验收

~~~powershell
python -X utf8 -B -u tools/network/history_acceptance.py --qemu D:/develop/workspace/rust_workspace/elara_os/target/platform-tools/qemu-20260811/qemu-system-x86_64.exe --zig D:/develop/workspace/rust_workspace/elara_os/target/platform-tools/zig-x86_64-windows-0.14.1/zig.exe
~~~

[history_acceptance.py](../tools/network/history_acceptance.py)重跑待发及全部下层流程到target，核对同一冻结源码和NIC二进制；184项核心（原168加16）、105项必要性对照（原88加17）、75项设备（含设备平台新增的22项）和31次QEMU启动。新增守卫复用同轮errors/irq-errors/deferred-errors/irq-deferred-errors四次原启动：每个来宾必须恰好一次通过原UDP代际候选和已到期不关联断言，不重复增加启动数量。整轮仍为23正例退出33、8个原硬件摘门反例退出35；其中9次旧块设备启动明确禁用网络，各硬件反例使用各自变异二进制，不把31次笼统称为同一网卡二进制。

新增对照摘除后端接受记录、背压不记录、满表不驱逐、到期边界、deadline溢出、实例/代际/接口门、IP键/传输前缀、重复歧义、ingest时固定、旧API失效、UDP/TCP撤销、非首片豁免和forget通知降级；逐项要求严格编译0、指定断言恰好0通过/1失败且退出101，编译失败不计。独立Python向量从ARP学习起提供原引用、途中TTL/DSCP变化及传输前缀错配，逐字节核对已记录原帧/引用，再验证发送前通知不追认、唯一候选、歧义、错配和到期五次结果；不借内部编码器生成期望值。

全目标严格Clippy、独立no_std、默认宿主构建和裸机构建/Clippy共同通过后写新的正式JSON，JSON逐字段往返；七份历史JSON逐份哈希前后核对且不覆盖。开发检查--development-probe只跑四个关联来宾，--controls-only只跑17个新摘门，均不生成正式回执。开发期双回环接口测试曾向另一地址发包而触发原本地路由拒绝，修正为各自地址后重跑，未放宽引擎；外部向量程序误用crate-private Frame::empty的编译错误改为公共from_bytes后重跑，不计入验收。首次整轮在旧driver-budget-preflight摘门副本因未使用budget参数而严格编译失败处停止；副本保留参数消费但移除预算检查后，严格编译退出0，指定断言退出101，随后重新冻结并重跑整轮，编译失败不算对照通过。第二次整轮通过核心与分片/IRQ回归后，在原errors来宾发现新增过期计数判据错误：原ARP刷新先down/up，按既有生产门已撤销两份历史，因此expired为0。夹具改为在down之前按原ID和逻辑时钟明确触发并断言两份到期，保留原down/up及完整11帧向量；终态仍须expired=2、原ID失效和Unmatched，未降低计数或改生产失效门。四个关联来宾重新局部通过后，再重新冻结重跑完整验收。网络整体仍in_progress。

### 设备平台合入后的兼容验收

交付前在本独立worktree接入设备平台e40b2d2；旧基线53项设备/31次启动的开发验收仅留target，不作当前同源证据。当前原IRQ来源已改为代际RouteId分发，mask只撤销网络登记来源，保留其他设备路由；本网络内核仍是独立BSP探针，不据控制器可共享就宣称统一Runtime网络服务已接好。来源摘门沿用设备平台已验证的门：继续读取ISR确认电平中断，只禁止第二来源计数；不再使用已删除的EVENTS数组，也不跳过ISR读取导致中断风暴。策略摘门通过实际mod声明定位所有新增设备文件，严格编译后仍须命中原断言；不把模块路径编译失败当成必要性通过。交付前重新冻结并重跑184/105、75项设备和31次启动。合入后首轮在格式检查发现设备入口保留的声明顺序与网络runner的默认自动排序不一致；沿用原设备验收的reorder_modules=false，只保留原声明顺序，未改设备生产源码或放宽其他格式检查。随后重新冻结完整重跑。源码快照同时绑定用户运行账本；七份历史网络JSON及设备平台正式JSON保持原样。

设备平台另已验收82540EM E1000原始Ethernet收发和VT-d隔离，证据见[设备账本](device-model.md)及[平台回执](device-platform-acceptance-2026-11-30.json)；它尚未与本协议栈、用户网络ABI贯通，不再把该驱动本身列为完全缺失。

## 完整网络范围与覆盖矩阵

范围来源为[模块总览第14章](operating-system-modules.md#14-网络子系统)及[命令账本4.4](ubuntu-style-commands.md#44-存储设备网络服务与维护)。总览标为可选的项目也登记在此，不用“可选”掩盖缺项。每项只有真实入口、失败路径、生命周期、预算和对应验收都成立才可改为已验收；下表不是兼容所有硬件及全部 RFC 扩展的承诺。

| 范围 | 当前实证与剩余工作 | 状态 |
|---|---|---|
| 物理、虚拟、回环接口 | 回环、进程内Ethernet及独立QEMU现代VirtIO网卡注册/轮询收发/受控移除已验收；设备平台另有E1000原始Ethernet/VT-d，尚待与本协议栈及统一Runtime贯通；其余网卡待接 | 部分实现 |
| 包缓冲与生命周期 | 固定帧/FIFO及实例代际、共享物理页DMA及停止后回收已有；UDP4/TCP4用户能力和listener/accepted独立生命周期已实现；IPv6回环/静态Ethernet UDP复用原载荷队列且按族清退，有限DAD及链路重验见顶部；共享流分片完全隔离待接 | 部分实现 |
| 收发队列、批处理与 CPU 分工 | 原四槽队列、准确非队头提交及同流/分片保序已接Service DRR与真实NIC，新增Ring3同接口同进程两socket持续积压及FIFO反例；每轮最多4次、原共享PIC INTx与块设备MSI-X共存；父子进程争用新增验收条件见顶部，多CPU网络分工及多队列待接 | 部分实现 |
| Ethernet 与其他链路封装 | Ethernet II 已有；VLAN 等封装仍未实现 | 部分实现 |
| ARP / IPv6 邻居发现 | ARP重试/到期及共享8槽的有限IPv6 NS/NA已有；新增显式RA/RS、单候选SLAAC和静态/自主地址DAD核心，限定验收见顶部；完整NUD/MLD、自主地址用户ABI/NIC和默认自动配置策略待接 | 部分实现 |
| IPv4 / IPv6 | IPv4固定头本地单播及1500字节内分片收发/重组已有；IPv6固定头/完整伪首部、::1、静态Ethernet UDP/TCP和显式激活的自主地址UDP/TCP核心已接；自主地址Ring3/NIC与公网IPv6尚未验收，通用多播、options、大报文及定时安全复用ID待实现 | 部分实现 |
| 路由与转发 | IPv4静态最长前缀及IPv6静态前缀/显式网关已有；新增显式RA学习的最多2路由器/4个on-link前缀、寿命撤销及原队列最终路由复核；通用IPv6路由管理、转发与跳数/MTU错误待实现 | 部分实现 |
| ICMP 控制与诊断 | IPv4 Echo、端口/协议不可达及重组超时错误、ARP/TX/邻居满有界待发重试、后端接受历史与有界候选/歧义通知及实例内限速已有；有限静态/loopback单播Echo6 Request/Reply已由Echo6 r9（33f6c780）正式回执及独立复验交付；本批用户态ping6尚待正式验收；安全错误应用、PMTU、redirect及其余ICMPv6待实现 | 部分实现 |
| TCP | 可靠流/Reno/FIN及借用缓冲已有；新增IPv4/静态IPv6/自主IPv6三CIDR持久同驻、精确AddressId6撤销和Service用户引用/缓冲收尾，限定核心及进程内验收见顶部；新增显式空闲Pool暂停/恢复、保留原SocketSet与RX/TX缓冲、验证DHCP已应用租约并切换transport epoch，边界见顶部回执；活动连接和用户引用会阻止空闲暂停；新增NAK/expiry/Stop后的IPv4家族退休与原池恢复，旧句柄不复活并保留IPv6，当前交付须满足顶部同源1027项/四正一反来宾及独立复验门；Ring3 IPv6 sibling存活与一般自动管理策略仍未由本批证明。TCP4 Runtime/Ring3用户能力、共享端口、1..=4 backlog与accept FIFO已实现；TCP6核心/Pool/Runtime/ABI/SDK及真实Ring3完整门条件见顶部；TCP6共享backlog核心/702项10次回归及新增Runtime/ABI/SDK的719项门见顶部；真实IPv6 backlog Ring3由d2d5f77交付，719项/20次门见顶部历史；安全熵和更广规模仍待补 | 部分实现 |
| UDP | IPv4数据报及connected UDP4能力生命周期已有；UDP6已接原8槽、::1及静态Ethernet，原Service/用户ABI已有；真实UDP6 Ring3完整门见顶部；组播应用和通用Socket选项待接 | 部分实现 |
| Socket / Runtime / Ring3 | connected UDP4、TCP4和独立listener已接原权限、用户拷贝、可中断/重启阻塞、继承和退出清退；UDP6/TCP6共用服务/ABI及真实Ring3门；NetworkStream与IPC对象号隔离、双族来源/分片、Runtime归属、原任务桶实际wire费用和NIC DRR已接；同进程及父子进程双socket持续争用验收条件见顶部；未分片connected UDP4的RX按精确socket/活跃可读TaskKey归属已接，真实来宾状态见顶部；established TCP4数据/纯ACK及未分片connected UDP6的RX归属已交付，限定范围见顶部；TCP6 Established data/纯ACK及首个精确纯FIN+ACK已分别正式交付，首FIN为ecbb40f及16次来宾；FinWait1/纯ACK与FinWait2/data已由def5f5c正式交付并有24次来宾证据，Echo4 Reply的RX归属与费用已由2f61ca3及正式r2回执/10次来宾交付；有限Echo6 Reply reader归属与全帧计费已由Echo6 r9（33f6c780）正式回执及独立复验交付；其余TCP状态/分片归属待接 | 部分实现 |
| 包过滤 | 已有有界规则、显式默认动作、当前ARP/IPv4及IPv6回环/静态Ethernet UDP/TCP/ND入出站、计数与旧队列清退；转发/其他协议和用户配置权限待接 | 部分实现 |
| 连接跟踪 / NAT | 元组/代际、超时回收、地址/端口转换和校验和 | 未实现 |
| QoS / 整形 | 实际socket出站沿原任务桶按真实帧/失败尝试收费；Service DRR按wire字节公平并可绕过独立受限流，已接真实NIC及同进程两socket Ring3争用/FIFO必要性对照；父子进程Creator/Inherited争用验收见顶部；未分片UDP4 RX复用原IoShaper按真实帧收费，耗尽保留原帧等待重试；控制/不确定来源仍记接口worker，established TCP4数据/纯ACK及未分片connected UDP6 RX收费已交付；TCP6 Established data/纯ACK及首个精确纯FIN+ACK读者收费已正式交付；FinWait1/纯ACK与FinWait2/data已由def5f5c正式交付并有24次来宾证据，Echo4 Reply的RX归属与费用已由2f61ca3及正式r2回执/10次来宾交付；有限Echo6 Reply reader收费已由Echo6 r9（33f6c780）正式回执及独立复验交付；其余TCP状态/分片、优先级及SMP待接 | 部分接入 |
| 网桥 / 虚拟接口 / 隔离视图 | 有界转发表、环路/广播边界、接口路由端口可见域 | 未实现 |
| 隧道 / 特定加密协议 | 封装、MTU、端点授权、密钥/重放及断线回收 | 未实现 |
| DHCP 客户端 | 可信核心有界请求/租期/T1续租/T2重绑定/NAK/到期及原子IPv4配置、候选ARP检查与双族选择撤销已接；现有op8/netcfg和netd基础按顶部回执验收；受控真实T1/T2/NAK/到期及applied-DNS UDP旧绑定撤销恢复已有正式五启动回执；真实getent/curl通过显式selector逐命令读取applied DNS的本批正式门见顶部，未获回执前不认领；长时间常驻运行、租约持久化与NSS文件自动发布待接 | 部分实现 |
| 网络配置服务 | 已有独立受权op7只读查询/ip及op8 DHCP管理/netcfg；真实Shell同源执行以顶部正式配置回执为准。netd基础已接；显式启动profile的独立服务身份/DHCP授权、就绪、退出清退、有界重启退避已有顶部正式14启动及独立往返回执；默认发行启动、长期运行、接口事件、NSS自动发布、手工配置及统一回滚未完成 | 部分实现 |
| DNS / 缓存 / 策略 | 自有UDP客户端及自动TCP回退、A/AAAA/CNAME、有界解析、来源/事务/问题核对、正负TTL、原deadline和缓冲复用已有；原核心显式4槽持久/流水线TCP及EDNS0 typed legacy策略见顶部；Ring3用户库显式TC到TCP53回退、固定NSS及原VFS读取权限已接；用户态显式4槽持久/流水线TCP的独立同源正式门见顶部；用户EDNS parser/resolver/pipeline/NSS已有显式native入口；resolver与持久pipeline的真实Ring3 wire已通过顶部同源正式回执，seeded EDNS NSS已由c6e7759及正式4次来宾回执交付；默认CLI seeded EDNS已由99c75d8及正式6次来宾/独立复验交付，DNSSEC验签待实现；固定配置交互NSS已接；applied DHCP DNS绑定UDP已有正式验收，交互命令显式选择applied DNS的本批门见顶部；公共getent/curl的DNS事务ID已由e6ce01b及正式17次来宾回执接入受权熵种子；固定源端口53000、其余DNS调用方可信熵、通用CSPRNG、NSS文件自动发布/更新、DNSSEC及完整配置权限仍待接 | 部分实现 |
| 无线管理 / 认证 | 驱动能力、扫描连接状态机、凭据授权与失败恢复 | 未实现 |
| VPN 管理 | 隧道及密钥生命周期、显式路由策略与断线恢复 | 未实现 |
| TLS / 证书库 | Mbed TLS freestanding provider、固定NSS ServerAuth根库进入普通启动归档、显式TLS时间授权门、Ring3证书callback及HTTPS外层SDK已有正式验收；顶部2026-12-11完成真实Ring3 Shell TLS 1.2/1.3 loopback fixture 与证书/权限/坏握手拒绝矩阵。该握手使用fixture根和fixture时间，生产根库/可信时间参与的请求、公网HTTPS及联网闭环仍待验 | 部分实现 |
| HTTP 等应用协议 | 原Ring3 TCP4有界HTTP/1.0 GET、Content-Length/EOF及指定站点出网已接；HTTP/1.1 chunked、成功FIN/EOF/ACK及同次启动有界连续请求按顶部新同源正式门交付；HTTPS Shell/Ring3路径已在隔离fixture完成TLS与HTTP响应验证，生产信任/时间、公网目标、重定向、keep-alive及长期端口安全重用仍待补 | 部分实现 |
| Shell / 网络诊断 | 真实Ring3 getent hosts及有限HTTP curl、受权ip link/ip -4 addr/ip -4 route和netcfg dhcp已接入；命令固定NSS及有限IPv4静态私有网关ping已有正式回执；Shell HTTPS helper和真实TLS handshake已通过loopback fixture，不能外推为公网HTTPS；交互命令显式DHCP NSS的本批门见顶部；有限受权IPv4 ss -tun已由8b483e8及正式6次来宾回执交付，有限IPv6字面量ping6本批待正式native、30次同源来宾及独立复验；完整ss、公网IPv6/更广ping与受权抓包待补 | 部分实现，正式交付以顶部Shell和配置回执为准 |

## 后续连续接入顺序

1. 设备框架及轮询NIC f97f3ce已合main并核对两远端；本轮在原IRQ边界扩为有界来源分发，补独立BSP共享INTx及原轮询分支回归。统一用户内核多来源IRQ及原始Ethernet/块设备共存已补；继续接协议睡眠唤醒、SMP网络分工及用户Socket扩展，不将原始帧探针外推为这些集成完成。
2. 可信接口worker的原TaskKey/共享IoShaper及真实NIC的原MemoryManager/DMA接线已落地；connected UDP4已接统一用户内核服务、能力、阻塞/取消、退出清退及ABI，TCP4及listener已完成，Ethernet TCP/UDP6及其用户能力、真实Ring3和每wire出站Socket归属已按顶部里程碑逐项交付或验收；继续RX归属、公平服务与多队列/SMP，逐项做真实后端验收。
3. Shell 会话接查询与诊断命令；本轮不增加 ip/ping 等交互命令，不把宿主命令结果当自有协议结果。
4. TCP剩余系统集成、IPv6、IP分片的大报文/选项/ID持续复用、IP forwarding、ICMP安全错误应用/PMTU及解析扩展、广播/多播、DHCP、DNS剩余项、TLS、其他真实网卡、统一IRQ服务和Linux执行均属于用户已授权的连续补齐范围，按矩阵依赖逐项实施和验收，不再用“另行立项”排除缺项。

本阶段分片限无options且完整IPv4报文至多1500字节，已有重组超时ICMP的有界原始引用、抑制及后端接受历史候选关联；安全错误应用/PMTU等仍未完成，不宣称完整 RFC 1122 host 合规，更不宣称网络子系统整体 complete。ARP 的来源一致性和 pending 门不能抵抗链路上的主动伪造者，不是密码学认证。

## 规范溯源与修订

字段与语义核对使用 IETF 原始规范：RFC 791（IPv4）、RFC 792（ICMP）、RFC 768（UDP checksum 及零值语义）、RFC 826（ARP）、RFC 1071（checksum 算法）和 RFC 1122（主机行为边界）。官方正文入口为 https://www.rfc-editor.org/rfc/rfc791 ，其他编号按同一入口替换；规范范围大于本轮实现，以上能力表和未实现项优先界定本模块。

VirtIO网络头、MRG_RXBUF协商及num_buffers语义按OASIS官方规范源码核对，固定版本为 https://github.com/oasis-tcs/virtio-spec/blob/bb1dd2e1fe89b862f38f15873d835a698b196f89/device-types/net/description.tex 。现代头12字节；协商MRG后单缓冲接收要求num_buffers=1，未协商checksum接收feature时flags必须为0。当前驱动额外限定无GSO、单缓冲和1514字节帧，不据规范全貌扩大本轮验收范围。

| 日期 | 修订与实证 |
|---|---|
| 2026-11-30 | 统一IRQ正式执行已完成521项测试、48次QEMU及全部指定摘门，最后JSON往返比较因re.findall元组写成列表而失败，未将退出1报告为成功。wire证据现统一返回JSON原生列表；verify-receipt核对保存的全部启动、原场景、独立原始帧、指定断言和历史哈希，且只允许本校验器与此修订账本变化，所有生产源码及其他执行输入必须逐文件同哈希。回执source/compat_source保留实际执行快照，verification记录修复后快照及replayed_commands=0；不重写旧执行结果、不冒充修复后的整链重跑。 |
| 2026-11-30 | DMA里程碑c73bcd4已合main并分别推送、ls-remote核对两远端；在其上补实际向量的统一用户trap、PIC线路并集/精确消息slot及原始Ethernet与块设备共存。当前以521项共享源码、7项新策略/3项新硬件摘门及48次启动回执为准；十份历史JSON保留。原始帧共存不外推为用户网络Socket或协议服务完成。 |
| 2026-11-30 | Runtime共享I/O里程碑903af46已合main并分别推送、ls-remote核对两远端；在其上新增sealed DmaMemory，使原Runtime的MemoryManager/IoShaper驱动两VirtIO。五项DMA测试、7项新策略及4项新硬件摘门与37次启动以新冻结回执为准；九份旧JSON保留，515项已含原12+新增5，不外推统一用户内核服务、Ring3或SMP。 |
| 2026-11-30 | 已发包关联里程碑fbf9b97已合main并分别推送、ls-remote核对两远端；在其上接可信接口worker的原Pid/主TaskKey和共享IoShaper，同步失败/部分完成保留全额成本，RX复用原预检门。新回执以435项共享源码、12项接线、9项必要性对照及31次旧硬件兼容启动冻结为准；八份旧JSON保留，不外推为用户socket ABI、统一Runtime NIC/DMA或IRQ/SMP完成。 |
| 2026-11-30 | 待发里程碑2aa6a84已合main并分别推送、ls-remote核对Gitee/GitHub；在其上新增32槽/30000毫秒已发包历史、可信后端Accepted原门记录、ingest时固定候选/歧义及各撤销。原untracked API明确失效代价，候选仍不当认证或自动改PMTU/TCP；关闭origin清退通知补回原撤销计数。正式以184项/105对照、31次启动和关联JSON冻结为准，七份历史JSON保留；完整网络仍in_progress。 |
| 2026-11-30 | ICMP里程碑ae91e75已合main并分别推送、ls-remote核对Gitee/GitHub；在其上将无载荷Resolving升级为4槽拥有原引用的Deferred，补原ARP/TX/邻居表重试、轮转和绝对到期、显式完成/取消/撤销及终态取走；普通应用发送的Resolving语义未变。原限速摘门的辅助panic改成Pending断言后重跑，未降低验收门；当前以168项/88对照、31次启动及待发JSON冻结为准。完整网络仍in_progress。 |
| 2026-11-30 | 分片里程碑4eb52ae已合main并分别推送、ls-remote核对Gitee/GitHub；在其上补有界ICMP错误通知/回复、原始首片超时引用及全实例限速。原expire_fragments计数接口升级为逐槽ExpiryReport，未关联输入不用于改PMTU或TCP。开发期裸机Clippy指出非最简布尔表达式，改用is_none_or保留原到期边界；原始引用摘门副本曾因丢失数组类型推导编译失败，固定原始引用为显式28字节数组后重跑，编译错误不计通过；正式以150项/77对照及29次启动冻结回执为准。完整网络仍in_progress。 |
| 2026-11-30 | 共享IRQ里程碑4a5423f已合main并分别推送、ls-remote核对Gitee/GitHub。在其上补1500字节内IPv4分片/重组与原过滤/预算/撤销，正式入口切至分片JSON；原IRQ JSON保留。开发测试先暴露非本MAC分片误入旧拒绝门，前置链路目的检查后恢复；QEMU独立检查器将ARP广播误判为单播，判据读帧后纠正，不放宽引擎。摘门副本曾因未使用变量及整数类型不明确编译失败，分别保留变量消费及显式u16后重跑，必须严格编译成功并命中指定断言才计通过。133项/65对照及2个新真实来宾以正式冻结为准；完整网络仍in_progress。 |
| 2026-11-30 | f97f3ce轮询NIC已合main并分别推送、ls-remote核对Gitee/GitHub；GitHub握手中断后仅重试命令，未改Windows或持久Git配置。在其上新增共享PIC INTx、每来源RX/TX epoch门和撤销，当前正式入口切至IRQ JSON。开发探针实见两NIC共用IRQ 11；首RX延后到来源登记后发布，避免初始化清状态抹掉完成事件。新增1项设备测试、4项策略及5项硬件对照，原块设备9次启动单列，网络整体仍in_progress。 |
| 2026-11-30 | 5112615的DNS/TCP增量已合main并核对两远端；在其上补现代VirtIO轮询NIC、原物理页DMA和独立QEMU网络链路。新增5项设备测试、12项策略与3项硬件反例，旧回执保留；MRG未协商导致num_buffers=0先在真实来宾转红，协商后严格要求1，未放宽门。完整网络仍in_progress。 |
| 2026-11-30 | 在1350794上新增DNS自动TCP回退、TCP缓冲复用与撤销清退，当前正式回执改为DNS/TCP文件；前轮104/37回执原样保留。读上游reset/connect/listen确认Reno不会随reset重建，修复后以真实窗口及两项摘门约束；运行夹具的Network大元组产生额外调试栈副本，改为分别构建，保持默认线程栈验收，不扩大宿主/协议线程栈掩盖问题。 |
| 2026-11-30 | 在DNS d0d3f7b基础上接固定版本的无分配TCP及原Network统一门；1350794的104项、37项必要性对照和独立TCP字节核对见TCP历史回执，该提交已合main并核对两远端。新增多连接背压夹具先证明后槽超时会被首槽待发阻塞，再逐socket维护修复；摘除修复后同一断言转红。首次乱序夹具未形成多个段，读Reno/Nagle门后用真实1460字节收发及ACK预热再做重排，没有改生产窗口或放宽断言。原unsupported-protocol输入从6改为99，保留原不支持断言，因为6现为TCP。 |
| 2026-11-30 | DNS里程碑d0d3f7b已合main并分别推Gitee/GitHub，均以ls-remote核对。该轮88项和30项必要性对照为历史冻结证据；当前JSON更新为TCP轮。旧“另行立项”已改判为已授权连续范围，DNS的TCP回退、现代扩展与系统权限仍未验收。 |
| 2026-11-30 | 过滤里程碑463aa95已合main并推Gitee/GitHub，两个远端main均经ls-remote核对；该轮62项及22项必要性对照为历史实证，不冒充后续源码的全量冻结结果。 |
| 2026-11-30 | 用户授权直接补齐网络模块；新增完整覆盖矩阵。同步发送门候选先通过内存同源 48 项测试和16项必要性对照后落地；正式磁盘源码、Cargo 集成和冻结结果以本页 JSON 回执为准。旧41/13回执为前轮历史，不重复累计。 |
| 2026-11-30 | 首轮 35 项专项为 34 通过、1 失败：过期 ARP pending 槽位复用于另一地址时继承旧重试次数。读状态机后判定为引擎缺陷，按地址与有效期共同约束继承，未修改测试阈值；增加必要性对照锁定该门。最终结果以本页 JSON 回执为准。 |
| 2026-11-30 | 补验先在内存源码中复现显式直连静态路由被 ARP 来源门拒绝：断言得到 Packet(Source)，不是测试阈值问题。统一 on_link 判定为 connected 子网或本接口显式无网关路由，加入双栈 ARP/UDP 实测和第 13 项摘门对照；前轮冻结随源码变化失效，最终重新验收。 |

TCP收尾修订：端口政策修复后，第三轮完整链通过17项新必要性对照，但首个TCP Ring3来宾虽双方Code(80)，独立wire检查仍发现RST而退出1；未生成通过回执。读最后引用close的AbortUnconfirmed门确认可能提前清退ACK。新增有类型quiescence查询，原TCP与backlog探针共用状态等待，替换固定tick等待；ClosedUnconfirmed仍不是交付成功证明，原wire无RST、完整载荷与双方FIN确认门保持。新测试先在错误地预期外来Network返回StaleSocket处失败；读取原Service::entry→validate门后按原精确Core(StaleInterface)契约修正预期，没有改生产身份门。新增三层队列与provider权限必要性对照，真实op5摘门须Code(225)及指定Ring3断言；当前完整门改为574项、21项新对照、77次启动，前轮573/17/76记录只描述失败时的运行范围。

延迟ACK修订：21项开发对照通过后，backlog来宾Code(80)仍被原wire连续seq门拒绝；逐帧复现得到第二流server data+FIN三次发送，而client没有最终ACK，tx=1764/rx=1464，因此检查器拒绝正确，未放宽重传、最终ACK或总字节判据。确定性单测在真实data+FIN入站后、外层队列为空时复现quiescence过早返回FinAcknowledged。查询现临时隔离本流原协议描述符，通过原Interface::poll_at和Socket::ack_delay检查协议仍持有的ACK；使用原Service时间加实际ACK配置作为保守窗口，无固定sleep证明、隐藏时钟或新Runtime，保留原延迟ACK策略。临近的其他本流定时器可能额外保持Pending，代价显式保守，不把它映射为Ready；兄弟流描述符复原且其待发工作不阻塞本流。单测分别覆盖协议仍持有ACK、实际ACK产生/排出及兄弟协议待发；新增协议门和时延窗口两项严格摘门，完整门现为574项、23项新对照、77次启动。

同轮RST响应修订：逐文件复核读取原smoltcp的SYN-RECEIVED非法ACK直接响应门后，在内存副本把原SYN/RST/新SYN序列扩展为SYN/非法ACK/RST/新SYN，严格编译成功而原端口断言失败（53000而非53001）。旧版本完整链虽已通过574项共享测试、25/169项根库检查及Clippy，仍主动停止，退出1，不生成本轮通过回执。根因是半开RST返回Listen时只清核心队列和历史，漏掉本轮ingress刚产生的staged响应；capture_peers现先保存原tuple，再统一复用purge_owned同时清退staged/core/history，仍在下一次ingress前完成，不增加缓冲或放宽预算。原无非法ACK序列保留，并增加有直接响应序列；新reset-peer-staging对照保留core purge、仅摘同轮staging清退。当前完整门为574项、24项新对照和77次启动，必须在更新后的同一冻结源码上全部重跑。

2026-12-30执行接续修订：r4外层退出1且无Python结束回执，formal仍running，另存interruption.json判定interrupted_not_passed；冻结输入无漂移，父进程缺失后仅停止该批遗留QEMU，不改原formal。r5不拼r4成功片段，使用同一冻结的prepare/逐step/finalize模式，controls0/1/2分别7/7/5业务变体且最后一段加worker正反；各段独立实际退出/完整日志，最终全体齐全并重核输入/工具/保护才生成通过回执。

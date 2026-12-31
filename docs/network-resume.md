# 网络任务开发与历史接续记录

## 2026-12-31 当前入口：受管 netd IPv6 生命周期

当前 r3 正式与独立复验均已实际退出 0：[正式回执](network-ipv6-managed-acceptance-2026-12-31.json)记录 1515 共享、四 no_std、77 机制、23 次启动、3782 成员往返、201 报文及 27 汇总指定拒绝通过。正式原件 managed6-formal-r3、导入件 managed6-review-r3，均在 target/network-manual-apply 下。冻结输入 1608，提交范围 39 件含回执，47 件外部输入已核同；尚未提交、合入或推送，后续进度只读实时状态。

下一条实际命令：python -X utf8 -B -u target/network-manual-apply/managed6_precommit.py 。该命令点名暂存 39 件，先核正式回执/归档/冻结、引用及外部归属。随后单中文提交，快进 main，执行[主线身份复核](../target/network-manual-apply/managed6_verify_main.py)及[主线重建](../target/network-manual-apply/managed6_main_tests.py)全 23 场；通过才分别双 push、逐端 ls-remote 及按归属核清理。本块仅使用主仓，无独占旧 worktree；主仓 target、失败/正式/导入证据、共享缓存及其他四个 worktree 保留。

以下 r1/r2 与开发样本为历史修订，不能抵充 r3；已结束的旧会话不再续跑。

r2 后续 NUD fail 场因旧观察器假定第三个 Echo 必须早于第三次 NS 而失败，不能计正式通过。原始记录表明第三次 NS 于 90040 ms 交付、retry_at=91040，第三个 Echo 在该 Probe Waiting 记录之后、Absent 91040 之前；生产 for_send 对未失败 PROBE 允许数据。修订严格要求数据处于真实 PROBE 且在撤销前、末次完整 1000 ms 后才 Absent；[边界开发重放](../target/network-manual-apply/managed6-probe-boundary-development-r1.json) 已核旧判据假红、最终等待内合法数据、撤销后数据拒绝及历史两场/19 反例。旧会话 17550 已实际退出 1，原件保留；r3 重新冻结全部矩阵，不改生产等待、不拼批。

r2 正场 managed6 已实际退出 0，来宾退出 33、guest.json 单次落盘成功。独立检查原 ELF、初盘和双核命令，并重放 19 帧/18 个指定拒绝通过；三代激活为 33740、42480、47950 ms，原租约 30160 ms、T1 更新 55250 ms，故障退避 20 tick。拒权场、旧回归和完整 77 机制矩阵尚在执行，不能认领正式汇总通过。

r2 的 native 步骤曾实际退出 0：1515 共享、四 no_std、格式/Clippy、SDK 565+356、netd 4793/5110、五个 C 反例，ELF 15520 字节。整批最终失败，以上仅保留历史，r3 已独立重跑；不得以旧局部通过替代[提交前审计](../target/network-manual-apply/managed6_precommit.py)和主线验收。

正式 r1 的共享 1515 项通过；新增正场来宾退出 33、完成 T1 和回收，但工具二次独占创建 guest.json，FileExistsError，不能计正式通过。已修为最外层 finally 单次保存；[捕获回归](../target/network-manual-apply/managed6-capture-regression-r1/regression.json) 实测旧门红、新成功及运行/验证两种失败证据保留。r1 原件保留，r2 必须全矩阵新冻结。

core-r8 新增混合 IPv4/DAD 队列测试后 1515 项通过。开发 controls-r1 的 managed-clear 误把 Runtime 测试交给纯协议编译入口，实跑 0 项，不计通过；改用协议层 FIFO 测试，controls-r2 确认移除撤销时命中 IPV6_MANAGER_DAD_FIFO。正式矩阵须从头重跑全部机制。

前块 5c2ea91450ed13fa14470896a739f8c85c7bb111 已完成双端核对。分支 codex/network-ipv6-managed-lifecycle，见[账本](network.md)、[合同与命令](network-ipv6-managed-contract.md)、[实时状态](../target/network-manual-apply/managed6-status-2026-12-31.json)。开发 core-r6 实证延迟 forget 窗口旧 DAD 仍可出队、旁观任务可代扣，r7 修复后 1514 项通过。拒权 r1 在 pre-init 超时，r2 成功。正场 r3 在 stop 时跨过 T1，修订为主动等到续租并验证新 ACK 确实应用；r4 同时证实 DAD 等待起点为提交后首次轮询。开发样本不得充正式回执。本块交付后继续计划 2.1 剩余项，再推进 2.2–2.4 和其余类别。

## 2026-12-31 历史入口：IPv6 受权状态查询

基线 ad92c4a18b486a8e0d69d2c2dbb1a52faef223c9 已核 delivery_closed。分支 codex/network-ipv6-config-query，[账本](network.md)、[合同与命令](network-ipv6-query-contract.md)、[实时状态](../target/network-manual-apply/config6-status-2026-12-31.json)。开发 runtime r1 在未实现 op16 时触发 IPV6_QUERY_EXPLICIT_GRANT；r2 的测试归属、r3 的熵采样输入修正后 r4 通过 1506 项。ip r1 超出原 ELF 上限，改用紧凑枚举文本及共用字段输出；r3 的坏样本只把有效期限 500 改到仍有效的 256，改测非法期限类型，r4 通过原 565 和新增 356 项。guest r1 仅作开发重放。[正式回执](network-ipv6-query-acceptance-2026-12-31.json)：config6-formal-r1 和 config6-review-r1 通过 1506 项共享、65 组机制、21 次启动、2618 成员往返，174 个报文及 21 个汇总反例均按指定原因拒绝。合入、主线重建、双端和清理看实时状态。交付后继续类别 2.1 原服务的生命周期授权控制与管理，再按完整计划推进。

## 2026-12-31 历史入口：默认路由有效时的自主地址恢复

基线 207f2b7c2634d4a27f410a0ed03be6ef6d0d8aee 已核 delivery_closed，分支 codex/network-ipv6-prefix-recovery。[账本](network.md)、[合同与命令](network-ipv6-prefix-recovery-contract.md)、[实时状态](../target/network-manual-apply/prefix-recovery-status-2026-12-31.json)。开发核心 r1 复现 PREFIX_REFRESH_DUE，r2 观察器误把已到期的 L 前缀也要求保留，改为同时核路由不变且 L 前缀消失，r3 通过。native r1、guest --prefix r1 通过，四场 59 项报文拒绝。[正式回执](network-ipv6-prefix-recovery-acceptance-2026-12-31.json)：r1 共享 1502、54 组机制、20 次启动、1560 成员往返、138 项报文和 17 项汇总拒绝通过。合入、主线重建、双端核对和清理看实时状态。delivery_closed 后继续类别 2.1：在原受权配置服务与用户 ABI 接入 IPv6 状态、有效期与生命周期控制，用真实 Ring3 路径验证。保留 47 件保护输入、主仓 target、失败原件与其他四个工作区。

## 2026-12-31 历史：SLAAC 生命周期与原用户数据绑定已交付

已核主动 RS 的 delivery_closed，基线 7c9e91a39ec3c3b599e871b6edf8864014911e42。分支 codex/network-ipv6-slaac-worker。[账本](network.md)、[合同与命令](network-ipv6-slaac-worker-contract.md)、[正式回执](network-ipv6-slaac-worker-acceptance-2026-12-31.json)：r1 1498 共享、46 组机制、19 启动、1548 成员往返通过。开发核心 r1 指定断言失败、r2 通过；native r1 缺真实句柄、r2 通过；guest r1 三启动通过。保留主仓 target、原件、47 件保护输入和非本轮四个工作区。主线重建、两端核验和清理以[实时状态](../target/network-manual-apply/slaac-worker-status-2026-12-31.json)为准。delivery_closed 后继续类别 2.1：分开验证默认路由仍有效但自主地址失效时的恢复，再接入受权配置服务与用户 ABI。

## 2026-12-31 历史：主动 RS 与默认路由恢复已交付

基线 c5fb6023b0796f6d36b3d8af3d8c2c5026afc3eb 已核 delivery_closed，分支 codex/network-ipv6-rs-worker。[账本](network.md)、[冻结合同与命令](network-ipv6-rs-worker-contract.md)、[正式回执](network-ipv6-rs-worker-acceptance-2026-12-31.json)：r1 1493 共享、36 机制、16 启动、1066 成员往返通过。开发 rs-worker-core-r1 先红，r2 588 通过；裸机单独 clippy 缺 ELARA_USER_ELF，原来宾构建器已生成并严格通过。保留主仓 target、47 项保护输入、其他四个工作区和原件。Git 交付与清理只看[实时状态](../target/network-manual-apply/rs-worker-status-2026-12-31.json)。delivery_closed 后继续类别 2.1，在原 Service/worker 接入 SLAAC 候选、DAD、Preferred/Valid 和撤销，不能把静态源 RS 当成自动地址验收。

## 2026-12-30 历史：RA / NS 被动学习已交付

基线 6c5af90086301449a37325bc61d0e7fcf72f4082 已核 delivery_closed；增量分支 codex/network-ipv6-nd-learning。[账本](network.md)、[合同与命令](network-ipv6-nd-learning-contract.md)、[正式回执](network-ipv6-nd-learning-acceptance-2026-12-30.json)：r3 1487 共享、28 机制、12 启动、847 成员往返通过，r1/r2 失败保留。Git 进度与清理读[实时状态](../target/network-manual-apply/nd-learning-status-2026-12-30.json)。delivery_closed 后继续类别 2.1 原 Service/worker 的 RS → RA 与地址生命周期，不重跑旧批。主仓 target、47 件保护输入、其他四个 worktree 和原件保留。

## 2026-12-30 历史：NUD 正式 r5 及独立往返通过，后续 Git 交付已完成

当前唯一能力与边界见[网络账本顶部](network.md)，[正式回执](network-ipv6-nud-acceptance-2026-12-30.json)已milestone_passed：1481共享、四no_std、20机制、9boot、19wire及8汇总拒绝，783成员导出重导入全复审通过。formal中的main_merged/pushed是生成时快照；后续只读[Git实时状态](../target/network-manual-apply/nud-status-2026-12-30.json)，delivery_closed才算本增量交付。

依次执行main身份/原件与导入件复核、main实际重建9boot、分别双push及逐个ls-remote、归属清理。AGENTS.md规则已在main历史；47保护、主仓target/共享cache/正式与失败原件及其他四worktree保留，本块没有独占旧worktree。合同保留冻结前措辞作为历史，当前结果以账本和正式回执为准；r1/r2/r3失败及r4外层中断不改判、不拼批。

完整计划继续active；本块不等于complete_nud/complete_ipv6/default_nud_enabled/complete_network_plan。完成本块交付后继续类别2.1原ND学习与自动IPv6生命周期等缺口，不重跑历史整批。

## 2026-12-30历史入口：Detect地址6回归/20必要性开发通过，准备新冻结正式矩阵

r3已完整退出1，20机制/共享/四no_std/前8boot通过；发行离线旧Read观察器与现行Apply回执结构不符，原批保持failed。另校准修正独立verifier的guest.h入口。原观察器按显式构建profile根修并保留原权限/资源门，新增主构建标记及链接库两项拒绝；新完整冻结r4，汇总拒绝8项。

正式r1已退出1，止于清单数量门，尚未执行测试及后续lane；冻结输入漂移0。逐项与1468旧批核对缺失0，新增6项Detect及7项既有large-exec测试，实际1481唯一项。原估1474漏计large-exec条件集合，已原位修订矩阵并新增固定逐项清单，r1保留failed；r2随后1481共享和四no_std已通过，但原RA新增tuple未格式化被Rustfmt拒绝，批次保持failed；修正格式后新冻结r3，并将逐项身份校验纳入原汇总语义门。

当前codex/network-ipv6-nud，HEAD/main为dceffa67d0698e962ea020439d87322068aca9b7；未提交/合main/双推/清理。AGENTS.md已在b1d4463历史，47保护和其他worktree不动。完整11类仍active，当前状态只看[账本顶部](network.md)。

旧采样r2及nud-current-checkpoint-r1已实际退出0，194成员安全往返/两boot/19语义拒绝/47保护核同；随后复审Detect自主源时发现真实回归，新增原双栈测试实际跑红NS源错用link-local。失败原输出保留，当前源已根修为INCOMPLETE携完整AddressId6、初始/重试/最终交付核epoch；单播探测可用当前仍valid的deprecated激活源；SourceRetired与Unreachable分型，前者不撤销学习路由。RA删除补原ND/RS discard回调。旧检查点不再代表当前源码。

nud-cache-r13已实际退出0，最终6项Detect地址回归包含在578core，18原缓存定向/严格no_std通过。随后tools/network/ipv6_nud_controls.py实际退出0，nud-business-controls-r1的20项机制变体全部先严格编译成功，再命中指定单项101；原worker的3来源条件及100tick退避正例通过。原件后补587源码归档时逐件核同，并明确captured_after_run=true；不冒称启动前冻结。随后仅补宏显式导入及原tests.rs行尾最小化，因此这些开发批不代替新冻结结果。r11仍是测试Frame移动编译失败，不是业务反例。

正式runner/独立verifier均已创建并通过Python编译，19选择器唯一性、已完成变体的源输入重建、5类安全tar拒绝和工具版本读取已实测。接下来执行tools/network/ipv6_nud_formal.py --out-dir target/network-manual-apply/nud-formal-r1；1481共享/四no_std、20机制门、2真实NUD+6原回归+1发行离线boot，新冻结期间不改src或tools。之后独立原件/19wire+6汇总指定拒绝和完整安全往返，才单中文提交/main实测/双push逐个ls-remote和归属清理。完整NUD仍保留初始payload/ICMP Code3、RA/NS/Redirect邻居学习及RA IsRouter同步、上层确认/默认发行接通等缺口，不将本有限增量当类别2.1完成。

## 2026-12-30历史入口：NUD真实两场景与独立往返通过，收齐当前源摘门

当前codex/network-ipv6-nud，HEAD/main仍dceffa67d0698e962ea020439d87322068aca9b7；AGENTS.md含清理规则已在main历史，无差异不重复提交。唯一状态见[账本顶部](network.md)，范围仍为[完整计划](network-completion-plan.md)11类；未提交/合main/双推/清理，不能结束完整goal。

不要重跑已过开发整批：Platform smoke r3完整原kernel/4ping6/4DNS通过；随后nud-lifecycle-r1真正50秒等待，两boot分别验证单播NA确认和3次Accepted/末次完整等待/PROBE数据/失败后新多播，均实际退出0。[独立raw复审](../target/network-manual-apply/nud-lifecycle-review-r1/review.json)原冻结/当前加严reader、19次指定语义拒绝、13成员安全往返及47保护通过；所有src当前核同，boot后只加严wire观察器，差异点名，不宣称所有tools身份没变。smoke r1/r2仍failed，不拼批。

当前Service r7 strict Clippy/2原定向/268 runtime通过；原baremetal worker源码host r2未批准/不可用/unsupported三条件与100tick退避、严格编译后的失败返回门摘除对照通过，guest=false，不冒称真实无来源CPU启动。worker r1是harness u64/usize编译失败，保持failed。

当前仍有nud-sampling-controls-r2命令运行中（原共享1468/严格no_std已通过，8变体尚未全部退出）；先收实际退出及development.json，不在冻结期间编辑src。随后补当前源综合检查点、Detect地址/最终交付余门及默认回归，冻结正式完整矩阵、独立原件/语义控制与全往返，才做单中文提交/main实测/分别双推ls-remote/归属清理。主仓target、共享缓存和其他四worktree保留，本块无独占旧worktree，不抢先删。

## 2026-12-30历史入口：租约块I/O交付关闭，IPv6 NUD原缓存及Service开发中

main及两远端main实际已核dceffa67d0698e962ea020439d87322068aca9b7，租约7件单提交、main核1553冻结/原件/导入件/15门、实际重建30定向与8boot全部退出0；lease-block-delivery/cleanup-2026-12-30.json均回读。47外部保护未动，AGENTS.md已在main历史；无本块独占旧worktree，实际清理0，主仓target/正式证据/共享缓存/其他四worktree保留，不重跑租约整批。

当前codex/network-ipv6-nud，原8槽缓存/原FIFO及Accepted/discarded/NA/RA最终门和Service::advance已接线，未建新缓存、Runtime或队列。原缓存开发r9实际退出0，15项定向/全部564core/独立no_std严格编译通过；原件[development.json](../target/network-manual-apply/nud-cache-r9/development.json)。Service r3严格Clippy、2项定向及259项network_runtime根库测试通过；8项当前原缓存反事实和1项Service维护必要性对照均编译成功后指定业务101。当前能力及证据入口仅看[账本顶部](network.md)，约束见[契约](network-ipv6-nud-contract.md)。r2满FIFO、r5时间溢出均先红再根修；r4缺导入、service-r1身份漂移、service-r2严格Clippy拒绝均保留failed，历史批不覆盖或拼接。

接续先回读[开发检查点](../target/network-manual-apply/nud-integrated-checkpoint-r1/checkpoint.json)：已实际退出0，development_checkpoint_reviewed/formal=false，当前五批源匹配、1451共享根与严格no_std、38成员安全往返及两个源码归档复审、47保护均已核；当前无活跃命令，不重跑已通过的开发整批。随后做真正ReachableTime采样/重采样及原批准CPU熵门、Detect分支余下地址/最终交付正反门、实际Ring3/NIC与正式出口。固定30秒只是fixture；不得直接复用拒绝0的TCP seed helper来宣称无偏u64采样。尚无正式回执，开发中不合main，完整计划active。

## 2026-12-30当前入口：租约真实块I/O正式r1及684成员往返通过，进入main交付

策略块I/O已交付main及Gitee/GitHub完整SHA 02a013bfd348ba85480866155dcc5ab885fdc941；policy-block-delivery/cleanup-2026-12-30.json已回读，main30定向+8boot及1549冻结/原件/导入件/15门核验通过。AGENTS.md包含清理条款；仅主仓无独占旧worktree，实际删除0，47保护及其他四worktree/主仓target/共享缓存不动，不重做策略正式矩阵。

当前codex/network-lease-block-io，formal与verify均已实际退出0，1434共享/30定向/四no_std及六组原生、22boot、13私网HTTP/26DNS、15指定门拒绝及完整684成员安全往返通过。[正式回执](network-lease-block-acceptance-2026-12-30.json)为milestone_passed；1553冻结输入、47保护均重核。完整能力状态只看[账本顶部](network.md)，不可重跑已完成矩阵；Clear=0不等于随后租约保存确认。开发r1 tuple→JSON list失败仍failed，r2仅开发来源，不拼正式。

[冻结合同](network-lease-block-io-contract.md)保持冻结时原样。下一步精确7文件单中文提交→快进main→target/network-manual-apply/lease_block_verify_main.py只读核1553冻结及原件/导入件/15门→lease_block_main_tests.py实际重建30定向及8boot→lease_block_deliver.py分别push/ls-remote→lease_block_finish_delivery.py回读归属清单。实际交付以同目录lease-block-main-verification/main-tests/delivery/cleanup-2026-12-30.json为准，不由正式通过推定已双推。无本块旧worktree，清理候选0；主仓target/必要证据/共享缓存/其他四worktree保留。AGENTS.md已在main历史，无差异不重复交；生产/Windows配置改动0，物理断电/真实长运行及完整计划仍active。

## 2026-12-30当前入口：策略块I/O正式r1及完整往返通过，进入main交付

当前codex/network-policy-block-io，基线1a7ecd466ff094958f963d618bd60b5a8c128e5e。本块唯一能力状态见[账本顶部](network.md)、[合同](network-policy-block-io-contract.md)、[正式回执](network-policy-block-acceptance-2026-12-30.json)。formal及verify均实际退出0：1434共享/30定向/四no_std及当前六组native、22boot、13私网HTTP/26DNS、15指定门拒绝、完整684成员安全往返。1549冻结输入和47保护核对通过，无生产/Windows配置修改；不拼开发批，不重跑整批。

下一步精确7文件中文单提交→快进main→target/network-manual-apply/policy_block_verify_main.py核1549冻结及原件/导入件/15门→policy_block_main_tests.py实际重建、30定向、策略五boot+原无后端三boot→policy_block_deliver.py分别push/ls-remote→policy_block_finish_delivery.py回读/归属清单。各自同目录policy-block-main-verification/main-tests/delivery/cleanup-2026-12-30.json才是实际身份/交付证明，不从本段推定已推送。AGENTS.md已在b1d4463，main须含清理规则，不重复提交；本块无独占worktree，主仓target/共享缓存/其他四worktree和必要证据保留，删除候选0。

完整计划仍active；本块真实虚拟块I/O不是物理断电，完整160字节/next-boot六字段不冒充全部动态行为。交付完成后按类别3继续租约真实I/O及长期运行等增量，不重复前块手工I/O/本块正式矩阵。

## 历史开发：策略块I/O七boot开发通过，准备正式冻结

main及双远端已实际核1a7ecd466ff094958f963d618bd60b5a8c128e5e，前块22boot正式/588成员往返、main30定向及5boot重建通过；block-delivery/cleanup-2026-12-30.json均已回读。10件单提交，AGENTS.md已在main历史；47保护输入未动，无本块独占worktree，删除0，主仓target/共享缓存/其他四worktree保留。不要重跑前块。

当前codex/network-policy-block-io，开发r1实际七boot已退出0，POLICY_BLOCK_DEVELOPMENT_OK；target/network-manual-apply/policy_block_review.py重读原UART/QMP/peer/journal后退出0，7HTTP/14DNS。只读policy_block_calibrate.py已实际复用七boot及历史原生schema校准新verifier，输出POLICY_BLOCK_LEAF_CALIBRATION_OK；全部三个新工具Python编译通过。这些是开发/叶审计校准，不是正式回执。两组策略字面值及能力唯一状态见[账本顶部](network.md)。

本块[合同](network-policy-block-io-contract.md)、formal/verifier已创建但正式尚未运行；下一条命令python -X utf8 -B -u tools/network/dhcp_policy_block_formal.py --out-dir target/network-manual-apply/policy-block-formal-r1，冻结期间不得编辑源码。正式22boot=13策略故障/恢复+3默认无后端兼容+6原回归，另1434共享/30定向/四no_std与原生反例；之后独立15指定门破坏及完整往返/main实测/双推/归属清理。原NETD_POLICY只按代际打印一次，不要求不存在的Clear后generation=0日志；完整160字节/next-boot六字段与Clear后实际metric322分层验收。未提交/合main/双推，没有正式回执，不声称物理断电/真实长运行/完整计划完成。

## 已交付：真实块I/O正式r1与独立往返通过

基线cca3848ff94ff292b23924fd6d11ca9548205466，本块开发分支codex/network-manual-block-io。当前能力唯一维护在[账本顶部](network.md)，固定出口读[本块合同](network-manual-block-io-contract.md)，[正式回执](network-manual-block-acceptance-2026-12-30.json)已milestone_passed。实际formal/verify均退出0：1434共享/30定向/四no_std、22boot、19私网HTTP/38fixture DNS、13指定门语义拒绝、588成员完整安全往返。1545冻结输入、所有正式原件及失败批保持不变，不以开发r5拼批。

交付按单中文提交→快进main→target/network-manual-apply/block_verify_main.py只读核验→block_main_tests.py主线实际重建/五boot→block_deliver.py分别push与ls-remote→block_finish_delivery.py回读及归属清单。是否完成只读同目录block-main-verification-2026-12-30.json、block-main-tests-2026-12-30.json、block-delivery-2026-12-30.json、block-cleanup-2026-12-30.json，不从本段推定Git身份。AGENTS.md已在b1d4463，47保护输入不混入；本块无独占旧worktree，主仓target/共享cache/其他四worktree保留，清理候选0。物理断电、Ring3 IPv6 sibling、真实长运行及其余类别仍继续，完整计划active。

## 历史开发入口：真实块 I/O 开发r5与13boot独立复审通过

当前codex/network-manual-block-io，HEAD/main基线cca3848ff94ff292b23924fd6d11ca9548205466，前块已交付。当前状态唯一维护在[网络账本顶部](network.md)，未完成正式出口见[本块合同](network-manual-block-io-contract.md)。AGENTS.md已在b1d4463提交；47件保护输入核不变，其他worktree和主仓target保留。此增量未提交/合main/双推，完整计划active。

实际命令 python -X utf8 -B -u tools/network/manual_config_block_ring3.py --out-dir target/network-manual-apply/block-ring3-r5 已退出0：MANUAL_BLOCK_RING3_DEVELOPMENT_OK cases=6 boots=13 formal=false。随后target/network-manual-apply/block_r5_review.py实际退出0，输出MANUAL_BLOCK_R5_RAW_REVIEW_OK boots=13 http=19 dns=38 counterfactual_refusals=3 formal=false；当前无活跃工具进程，不重启、不重复跑开发批。两份实际回执和全部边界见账本顶部。r3误命中启动epoch的退出35留存failed；未绕过原身份门。

接续从正式工具与合同收口开始：r5归档target/network-manual-apply/block-r5-frozen-sources.tar.gz已逐件核全部sources.json，可直接复用开发行为认识，不必重做后端语法试验。补正式冻结/共享与兼容回归/独立破坏对照及完整往返，才按用户要求一增量一提交/main实测/双远端ls-remote/归属清理；正式runner和最终回执尚未创建，不得编造同名入口或提前宣称本块、类别3.3、断电耐久完成。

## 2026-12-30当前入口：真实入站accepted stream正式r3与独立往返通过

权威结果见[网络账本顶部](network.md)、[冻结合同](network-manual-accepted-contract.md)及[正式回执](network-manual-accepted-acceptance-2026-12-30.json)。实际formal/verify均退出0：1434共享/30定向/四no_std，12正向+6拒绝boot；新accepted9TCP流/9DNS，其中3被动流6轮payload，旧live兼容另6TCP/6DNS；完整归档安全重导入全复审。r1/r2失败不改判，不拼批。

本块单中文提交→快进main→[主线核验](../target/network-manual-apply/accepted_verify_main.py)→[main实际重建/三boot](../target/network-manual-apply/accepted_main_tests.py)→[分别push/ls-remote](../target/network-manual-apply/accepted_deliver.py)→[交付回读/归属清理](../target/network-manual-apply/accepted_finish_delivery.py)。是否已交付只读target/network-manual-apply/accepted-main-verification-2026-12-30.json、accepted-main-tests-2026-12-30.json、accepted-delivery-2026-12-30.json及accepted-cleanup-2026-12-30.json，不由正式通过推定当前SHA；基线013de74f447a93c558b368d4e3eef8b1a10fba5f。

AGENTS.md已在b1d4463提交，47保护输入不混入。无对应旧worktree则实际清理0，主仓target/共享缓存/其他四worktree保留。IPv6关联对象Ring3、实际磁盘I/O/断电、真实长运行及其余类别仍按完整计划继续；Windows配置/时钟修改0，complete_network_plan=false。

## 历史开发入口（2026-12-30）：真实入站accepted stream准备正式r3

分支codex/network-manual-accepted-streams，HEAD/main基线013de74f447a93c558b368d4e3eef8b1a10fba5f；前块已双远端交付，不重跑旧功能。当前能力、失败修订及范围只维护在[网络账本顶部](network.md)，正式门见[accepted合同](network-manual-accepted-contract.md)。开发accepted三boot独立wire通过、peer12/wire21拒绝及六个实际Ring3操作变体通过；不抵充新冻结正式结果。

下一条实际命令：python -X utf8 -B -u tools/network/manual_config_live_accept_formal.py --out-dir target/network-manual-apply/accept-formal-r3；预期1434共享/30定向/四no_std、12正向+6拒绝boot。之后manual_config_live_accept_verify.py独立审计/语义破坏/安全重新导入；尚未生成正式回执、未提交合main/双推。AGENTS.md已在b1d4463提交，47外部保护输入及其他4worktree保留，主仓target不删，完整网络计划active。

正式r1已failed，不抵充r2：负例peer拒绝后退出采集导致UART/backend TX不等；回归虽完成六boot，但并发观察器修复触发原源码冻结守卫。另发现回执API重复Windows字段，仅本地复现、未创建回执。已根修为负例专用精确拒绝记账后继续完整采集、不ACK/不计成功stage，新增非空采集控制；见[失败修订](../target/network-manual-apply/accept-formal-r1-review.json)。dev necessity-r3六变体已通过，r2须全新冻结并完整重跑，不拼批。

正式r2已failed：accepted三boot和原6boot回归通过，但删peer末帧对照依赖最后方向，实际RX却固定期望TX门，正确拒绝被判为错门。已改为明确选TX，并摘除全部旧主动重传SYN；新旧两profile均增加合法SYN重传正例及完整拒绝门不变控制。五份真实历史raw已重放验证，见[失败修订](../target/network-manual-apply/accept-formal-r2-review.json)。原件不改判；r3再次完整新冻结，后续不在活跃矩阵中编辑任何冻结源码。

## 2026-12-30当前入口：真实持有句柄的手工切换正式r2通过

权威结果见[网络账本顶部](network.md)与[冻结合同](network-manual-live-contract.md)，[正式回执](network-manual-live-acceptance-2026-12-30.json)为milestone_passed。实际formal/verify命令分别输出MANUAL_LIVE_RESULTS_OK、MANUAL_LIVE_EVIDENCE_OK：1434共享/30定向/四no_std、9boot、6TCP/6DNS、22指定门语义拒绝，121成员重新导入全复审；公网0，不将私网扩张为HTTPS。r1矩阵通过但审计判据错，拒绝记录保留，r2新冻结完整重跑。

本块12件归属文件加回执，47保护输入不混入；AGENTS.md已在b1d4463基线。正式通过不是Git交付证明，main核验、main实际3boot、双push/ls-remote与归属清理分别读[主线助手](../target/network-manual-apply/live_verify_main.py)、[main重跑助手](../target/network-manual-apply/live_main_tests.py)、[交付助手](../target/network-manual-apply/live_deliver.py)、[收口助手](../target/network-manual-apply/live_finish_delivery.py)对应现场回执，不从旧批推定当前SHA。主仓target、共享缓存和其他四worktree不删。

下一块仍补真实入站及accepted stream；当前仅持有监听句柄跨变更，没有Ring3 IPv6 sibling新证据，类别3.4/实盘I/O与断电/真实长运行/完整计划全部仍未完成。生产Rust/SDK/授权未改，Windows配置/时钟修改0。


## 当前接续（2026-12-30：Apply交付完成，真实持有句柄开发r7通过）

本地main、HEAD及最近核对的Gitee/GitHub main均c0d61bd552345441885fa65dbf48a218f9028ef5；前块53件已单提交/main验证/双push与双ls-remote完整SHA核对。AGENTS.md已在基线b1d4463，本块不重复提交；[交付](../target/network-manual-apply/delivery-2026-12-30.json)、[清理](../target/network-manual-apply/cleanup-2026-12-30.json)均已回读，清理0目录/0字节，无本块旧worktree。正式r4的1434测试/15boot/4公网HTTPS、独立693成员往返全部通过，不要重复整批；main额外默认栈溢出失败独立保留，原16MiB合同下30定向通过。

当前分支codex/network-manual-live-sockets，新增src/user_runtime/apps/net_manual_live/mod.c与README，tools/network/manual_config_live_{build,fixture,ring3}.py；尚未提交、无活跃命令。原Rust/SDK/权限未改。已跑build-r7严格编译/ELF14848<16384，live-ring3-r7同盘3boot（same/address/clear）全部退出33，父工具退出0：[开发回执](../target/network-manual-apply/live-ring3-r7/development.json)。实际命令、完整语义/失败修订和边界仅见[唯一账本顶部](network.md)及[探针README](../src/user_runtime/apps/net_manual_live/README.md)。6TCP/6DNS往返及旧TCP/dup、DNS-bound UDP、监听句柄撤销通过，formal=false，不声称真实入站监听/accepted stream或IPv6 Ring3已验。

关键原门：DNS绑定在PendingManual锁存Unavailable/detail1/Closed，旧身份独立查询仍Stale；TCP历史不重置，旧监听54001关闭后connect必须Invalid，新连接用原默认54000..54015中的54002（不是扩权）。live-ring3-r2/r3/r4均failed；live-build-r6尝试完整op7 SDK后17152越原门失败。r7沿用原ip独立ELF框定读回初始metric321和最终322/100，未删校验或放宽容量。live-ring3-r5较弱开发通过不抵充r7。复用formal-r4实际内核，所有原kernel source核冻结原件仅容许明确记录的CRLF/LF，追加应用和清空/data仅在复制盘；旧正式原件未改。

下一步直接补本增量冻结合同、peer/观察器正反控制、共享/原6boot兼容回归、独立原件/语义破坏审计与导出再导入；现还没有本块formal或独立verifier，不要编造同名入口/回执或提前提交。完成后仍单中文提交→main验收→双推/ls-remote→归属清理，再推进完整计划。47保护输入隔离，主仓target/共享缓存/其他4worktree不删；Windows配置/时钟修改0。

## 历史接续（2026-12-30：手工Apply正式r4及独立往返通过）

正式runner与独立verify均退出0：[正式回执](network-manual-apply-acceptance-2026-12-30.json)为milestone_passed，1434共享Rust/30定向、4no_std、15次真实启动、4公网HTTPS/8私网HTTP、13项语义破坏拒绝、693成员导出再导入全部复审通过。详细命令、边界和证据入口只维护在[唯一账本顶部](network.md)。r1/r2/r3原failed不变，不重跑或拼接。

交付流程：精确ownership52件加正式回执单中文提交→快进main→运行[只读main核验](../target/network-manual-apply/verify_main.py)→运行[双远端交付助手](../target/network-manual-apply/deliver.py)。以target/network-manual-apply/main-verification-2026-12-30.json及delivery-2026-12-30.json的实际内容识别最终main/双远端完整SHA；不存在就尚未证明交付。AGENTS.md已在基线b1d4463d830585b9ec88ff5507fb60c697e18e0f，本块不重复提交。47保护输入保持隔离；main语义核对须单列冻结superset中的外部文件，不能声称1518件全部已提交。

本块无旧worktree，实际清理0目录/0字节；主仓target、共享缓存和其他4worktree保留。下一块从类别3.4的真实应用持有旧TCP/UDP/监听对象时的切换/撤销整链路验收继续；类别3.3实盘I/O故障/断电耐久、真实长运行及其余类别仍待办，完整计划active。不得把本块短矩阵当长运行，不能扩权限、Runtime、端口或ELF容量求通过。

## 历史接续（2026-12-30：r3提示符丢失失败，新冻结r4）

formal-r3已退出1：16步骤中15退出0，NSS第一boot通过，第二boot的提示符被拼为NETWORK_BOOT_TIME_RETRY reason=shell>，原共享UART只认独占一行而漏发后续命令。411.39秒时按精确disk/kernel命令行身份仅停止自有QEMU（4294967295），不是成功退出或自然超时；[修订](../target/network-manual-apply/formal-r3-scope-review.json)和原串口保留failed。

已读Shell echo原门（参数与换行分别写）和共享capture_vm原门。此次根修覆盖本块所有同类通道：完整MANUAL框定、完整Ethernet逐帧、共享提示符消费、新公网HTTPS单参数框定；DEFAULT_CONSOLE响应本就按完整子串核验，内核status单次写不改。共享UART允许完整唯一行末prompt前的init半行；不接受缺失/截断/重复/非终结prompt。生产Shell和网络未因观察器修复改变。

实际命令python -X utf8 -B -u tools/network/manual_config_phase_controls.py --out-dir target/network-manual-apply/phase-controls-r5退出0：MANUAL_PHASE_CONTROLS_OK positive=3 rejected=9 independent_readers=2 uart_dispatch=1 uart_removed=1 uart_refusals=4 https_positive=3 https_refusals=6 original_boot_reclassified=false。UART调用真实capture_vm配纯内存transport模型；摘回原门必须漏命令并失败，不冒称该模型为Ring3。新formal-r4仍按1434共享/15boot/4公网HTTPS/原合同完整重跑，独立verify与往返随后执行。

本增量未提交/合main/双推；HEAD/main仍b1d4463d830585b9ec88ff5507fb60c697e18e0f，AGENTS.md已在基线提交。47保护文件继续隔离，清理0，主仓target/共享缓存和其他4worktree不删。类别3.4与完整计划active。

## 历史接续（2026-12-30：正式r2失败与r3）

formal-r2已退出1：15个顶层步骤中14退出0，guest失败，原6boot回归完整通过。第二次NSS启动退出33，但echo参数与换行之间插入init日志，RESTORED标记后没有立即换行，旧观察器拒绝。原始日志、状态和[修订](../target/network-manual-apply/formal-r2-scope-review.json)保留，不拼批、不回写通过。

根修在本块测试协议：smoke/NSS/公网/故障的MANUAL标记统一为单参数完整@@MANUAL_NAME_BEGIN@@/@@MANUAL_NAME_END@@；完整token唯一、有序、匹配、不嵌套，不能恢复截断/拆开token。实际帧、Clear前DHCP和独立复验窗口同步改用同一明确边界语义，不依赖换行、不丢弃init日志。Shell/生产网络源码未因本次修复改变。

命令python -X utf8 -B -u tools/network/manual_config_phase_controls.py --out-dir target/network-manual-apply/phase-controls-r2已退出0，实际输出MANUAL_PHASE_CONTROLS_OK positive=3 rejected=9 independent_readers=2 original_boot_reclassified=false。只读r2的native/volume/原6boot回归叶审计亦通过，不等于正式通过。下一条为全新formal-r3，16步骤；共享1434/15boot/4公网HTTPS等原合同保持，不借r2结果抵充。独立verify/往返仍待执行。

本块仍在codex/network-manual-apply，HEAD/main为b1d4463d830585b9ec88ff5507fb60c697e18e0f；AGENTS.md已在该基线提交。当前未提交/合main/双推，完整计划active。47件保护输入本轮再核不变，主仓target/共享缓存及其他4个worktree保留，清理0。

## 历史接续（2026-12-30：r1失败与r2运行）

当前codex/network-manual-apply，HEAD/main仍b1d4463d830585b9ec88ff5507fb60c697e18e0f；AGENTS.md已含上次交付。本增量未提交/合main/双推。先前47件保护输入本轮逐件SHA不变，不纳入其他会话文件、不清理主仓target或其他worktree。

首次NSS/HTTP错误解释已撤回：error8=IO、10=Permission，默认权限本就允许TCP80。生产根因是原首次TCP附着仅等DHCP租约，现共享显式Waiting/Dhcp/Manual类型允许真实Applied手工（含无DNS）使用原epoch0池；Retiring不放行，权限不扩。定向Rust1通过及initial-tcp-control-r1正例/摘门101通过。详见[唯一账本最新段](network.md)。nss-r1/r2的scope-review明确失败，不把旧checked负例解释当通过。

nss-r3第一boot已有42/43两次真实HTTP200，但UART行首提取漏掉前缀粘接的1个ARP导致整批failed；只读比对新提取TX27/27、RX22/22精确有序一致，traffic-controls-r1的8项删改拒绝通过。已修观察器，不改生产门、不拼批。

nss-r4第二boot暴露真实Clear后DORA/ARP完成但op7无地址，failed；独立复制盘加1000tick仍无地址，不调等待过关。原核心Clear提前消费已完成的TCP IPv4退休证明，后续DHCP提交被TransportInUse挡住。根修后Clear留证、真实地址Apply/DHCP提交才消费；新增双栈wire测试原代码业务红、根修后绿，clear-tcp-control-r1正例编译/测试0、摘门编译0/指定101。原buffer/epoch、IPv6双向连接、旧IPv4 stale和全新DORA/ARP/TCP均验证。共享正式计数预期1434，原基础1432不改。

上述nss-guest-r5已退出0：3次同盘启动、6正向NSS阶段、5次私网HTTP和NoDNS负例全部通过，Clear后实际恢复15且第三boot不复活43。随后同源命令manual_config_apply_public_ring3.py --image target/network-manual-apply/nss-image-r5 --out-dir target/network-manual-apply/public-guest-r1亦退出0：2boot/4次百度与Chinaz公网HTTPS200，手工42/重启恢复42、原SNI/生产根/pinned认证时间/清退通过。两者均development_observed，不替代正式矩阵。

failure-guest-r1前三坏记录已正常DHCP/NSS/HTTP，第四有效codec非法拓扑正确拒绝、零流量，但默认发行退出误用原探针EXTERNAL_NETWORK_REAL_WIRE断言而panic35，整批failed。读原Manager::released确认Ready前启动失败应单实例Failed(Launch(Io)=105)，无退避或自动重启；已撤回旧4实例/20,40,80判据，未改Manager。新增WireExpectation三分支：默认发行允许离线；实际有TX或RX仍核IRQ；网络probe保持原流量/IRQ断言；零流量control保持严格零值断言。references/服务资源/DMA门不变。wire-controls-r1实测3测试/4独立摘门：正例编译/测试0，摘门各严格编译0/指定101。

nss-guest-r6已退出0，完整3boot/5HTTP通过；failure-guest-r2亦退出0，完整4boot/3HTTP及非法拓扑单实例Failed105、零流量/IRQ0正常清退通过。native-r1实际1434、四no_std、格式、strict Clippy全部退出0。原r1失败原件不变。独立审计叶函数已用真实r6的NSS/双bank/DORA、7次私网peer/TCP流、旧4公网TLS/签名时间、25文件默认启动卷和严格内核构建记录进行开发预检；这不等于正式矩阵通过。

formal-r1已退出1，formal.json=failed：[修订](../target/network-manual-apply/formal-r1-scope-review.json)记录14个已执行步骤中13个退出0、netd-compat退出1，原regressions未启动。9次本块boot/4公网HTTPS、共享1434/定向/其他正反控制均通过，但不认整批通过。原DHCP-only的notify-required文本定位把未预处理的inactive Apply通知也算进来，unique gate失败；不是生产Ready通知退化。3项notify已限定原generation&&result==0的DHCP授权Ready分支，保留每项唯一门/原业务断言；独立小控制3项及完整兼容预检4793/37+5均已退出0。新归档C源用UTF-8原字节写入，避免Windows换行改变源摘要；不改生产通知逻辑。

当前唯一长命令：python -X utf8 -B -u tools/network/manual_config_apply_formal.py --out-dir target/network-manual-apply/formal-r2，session16666。[新批目录](../target/network-manual-apply/formal-r2/)1517输入、49件本增量文件、47保护文件，15步骤完整重跑；还把实际smoltcp rlib随证据归档，独立核原摘要/编译参数及Cargo.lock 0.14.0。期间不改src/tools或合同，不用r1成功片段拼批。正式退出0后再执行manual_config_apply_verify.py的全新roundtrip/receipt；原始串口、独立peer有序字节、TCP请求/响应、两bank、实际kernel/ELF/命令/原regression和语义拒绝、导出再导入全部复核，才单中文提交→main验收→双推/ls-remote。两个工具help已实跑。双远端最近实际核对仍为b1d4463完整SHA。完整计划active，清理0、Windows修改0、无子代理。

下面是此前开发状态，若与本节冲突，以本节和实际回执为准。

## 历史接续（2026-12-30：基础增量已双远端交付，下一块真实Apply）

当前分支codex/network-manual-apply，HEAD/main与前基础分支均为b1d4463d830585b9ec88ff5507fb60c697e18e0f，提交“实现手工IPv4配置与受管权限基础并通过1432项测试和7次启动”，精确84件包含用户授权AGENTS.md。main实际blob/冻结/正式原件/重导入审核通过，Gitee/GitHub分别push与ls-remote核完整SHA一致；已回读[delivery](../target/network-manual-config/foundation-delivery-2026-12-30.json)、[main核验](../target/network-manual-config/foundation-main-verification-2026-12-30.json)。不要重复提交基础功能或重跑其完整正式矩阵。

[清理](../target/network-manual-config/foundation-cleanup-2026-12-30.json)：本增量无旧worktree可删，实际0目录/0字节，主仓target/共享缓存/4个其他worktree保留。46件外部改动隔离。当前已实现真实SDK I/O、完整期望协调、CLI保存、netd Apply/Clear eager库与默认发行接线，尚未提交；详见[唯一账本](network.md)顶部。

现在能运行且已通过：manual_config_io_acceptance.py的io-r3（5286/5对照）、manual_config_reconcile_acceptance.py的reconcile-r2（77/7对照）、manual_config_request_cli_acceptance.py的cli-r5（2590/5对照，ELF15144）、manual_config_apply_acceptance.py的netd-r5（1813/5对照，主14768+库5688），原CLI1545/4对照和只读netd317/4对照兼容。均为原生syscall模型/实际链接，不是正式来宾验收。

真实默认发行guest-r1未安装ip，仅有desired观察，不认实际配置。现补原ip的命令 python -X utf8 -B -u tools/network/manual_config_apply_ring3.py --image target/network-manual-apply/image-r2 --out-dir target/network-manual-apply/guest-r2 已退出0：3次20M/smp2启动、真实Apply与同盘恢复均有op7的inet 10.0.2.42/24和default via 10.0.2.2 dev net1 metric321，手工冷启动到Clear前无TX；Clear后和第三启动均重新DORA/ARP并恢复10.0.2.15，不复活42；内核严格build/Clippy与资源清退通过。[回执](../target/network-manual-apply/guest-r2/development.json)仍明确development_observed/formal=false。原件与失败批保留。

下一步从真实NSS/应用/失败路径、原回归和正式冻结/独立证据往返继续，不重复基础交付和已读盘点；完成可验收增量才单提交→main→双推/ls-remote。普通Shell无op15，原Runtime/16KiB门不扩，81920是I/O桶非内存预算。当前分支尚未提交；main和双远端本轮再次ls-remote均为b1d4463d830585b9ec88ff5507fb60c697e18e0f。类别3.4及完整计划active，Windows配置/时钟修改0、清理0、无子代理。

最新工具修订：抽取build后cli-r4尾部dict遮蔽函数而失败，r5已完整重跑正例/5对照/ELF通过；netd-r5同步重跑。guest-r2仍使用当时完整工具快照，后续只有CLI验收器局部命名修复及Markdown变动，C生产实现/ELF未变；正式冻结须重新运行，不冒用r2为新工具逐字同源。当前没有活跃命令session。

## 历史接续（2026-12-30：手工IPv4基础增量收口，已由顶部交付状态取代）

当前正式批次为 target/network-manual-config/foundation-formal-r2，工具会话60049已退出0，formal.json=results_passed；1483项输入重新冻结，82件本增量文件、47件受保护文件。AGENTS.md在冻结时列为保护文件，仍参加完整输入检查；用户随后明确要求一并提交，现只将其原字节纳入Git交付，内容不改，其余46件外部文件不提交。见[交付范围修订](../target/network-manual-config/foundation-delivery-scope-r2.json)；冻结合同/ownership保留历史原文，旧“不提交AGENTS.md”条款由本次授权覆盖。r2另补默认内核自身build/Clippy、精确features、冻结source/实际artifact及原guest门，正例和3项指定拒绝已实测；见[守卫测试](../target/network-manual-config/foundation-default-kernel-guard-tests-r1.json)。正式原件和冻结源码/工具保持不变，不覆盖r1、不拼接其成功片段。

当前已能运行并真实通过：正式runner20步骤，1432共享Rust/28定向、4 no_std、17 Rust/71 C必要性对照和7次来宾；独立复验命令 tools/network/manual_config_foundation_verify.py 的r2原件审核、9项语义拒绝、556成员导出再导入完整审核均退出0。[正式回执](network-manual-config-foundation-acceptance-2026-12-30.json)为milestone_passed，归档SHA-256 60c8c3d8d0720faa4dbae6b188ca4dae519ca4d64e5963a4cfb4f3096807d244。详细实测/边界以[唯一账本](network.md)顶部为准，r1失败结论不改。

当前交付步骤：精确84件（原82+正式回执+用户授权AGENTS.md）单中文提交，快进main；执行 target/network-manual-config/verify_main_foundation_r2.py 核主线blob、冻结、保护字节与两份证据，再执行同目录 deliver_foundation_r2.py 分别push与ls-remote。当前是否交付只读 foundation-main-verification-2026-12-30.json 和 foundation-delivery-2026-12-30.json，不以本段或开发结果推定。没有本增量旧worktree可删，主仓target/共享缓存/4个其他旧worktree保留，删除0。下一增量是真实CLI文件写入、netd Apply/Clear及NSS/应用/恢复，不重跑已通过基础块。完整计划仍active。

上一批正式结论：`target/network-manual-config/foundation-formal-r1` 已退出1，formal.json为failed；20个子步骤均退出0，但最终1483项输入重核发现只有AGENTS.md变化，故整批不得认领通过、不得拼接开发回执。详情见[输入漂移原始比对](../target/network-manual-config/foundation-r1-input-drift.json)：冻结2777字节，当前3372字节；mtime为2026-12-30 04:56，新增本次worktree清理条款，明确主仓库target不在清理范围。本会话未写该文件、未还原或暂存；曾询问用户确认归属，用户现已明确要求一并提交，未改该文件；受保护分类和新冻结仍按当时原件保留，具体见上段。本增量仍未提交、未合main、未推送。

42个旧开发目录、612件/1696203885字节已完整归档并逐件流式重导入核验；[旧批次保留清单](../target/network-manual-config/old-batches-2026-12-30-r1.json)及归档保留，SHA-256 f1a0a52b576bc6130c2e3c136963c3481b760c82bf3bb4061c0845d47f3ad320。因上述新增条款，刚提出的这42个主仓库target目录删除申请已撤回，删除0；不把归档成功当成删除授权。本次直接使用主工作区，没有新建worktree；原4个旧worktree不属本增量且继续保留。下面开发记录只作历史，不抵充正式通过。

继续按[完整计划](network-completion-plan.md)的原范围推进；唯一状态在[network.md](network.md)顶部。分支 `codex/network-manual-config`，HEAD/main仍为 `8fc0e980f23ef7286d7c58c47a8f7887d72e78ec`。2026-12-30分别实跑git ls-remote，Gitee/GitHub main均为此SHA；GitHub首次连接被重置、重试成功，不是本增量已推送。本增量尚未提交、未合main。交接文件 `target/network-lease-persistence/handoff-2026-12-12.md` 已记录用户直接开发/提交授权；不要再要求手抄或重问范围。P3和可配置DHCP策略已正式交付，不重跑旧批。

当前代码：`src/network/engine/manual_config/` 的核心事务和原TCP退休继续保留，路由唯一存储、208字节互斥配置、Network=170904字节均未增加。可信Service先核心预检，再advance并立即刷新原publication/UDP/Echo；手工DNS已有显式来源和配置代际，原op9在byte94区分DHCP0/manual1，手工来源无伪造租约或期限，DNS-bound UDP仍过原授权及完整身份门。路由单独变化也撤销旧DNS身份；Echo同地址切换绑定原配置代际。核心/API/SDK在宿主层已接通不等于实际NSS解析或Ring3验收。

新op15内核开发入口见[ABI合同](../src/user_runtime/sockets/manual_config/README.md)：160字节输入、256字节输出，独立精确Pid/接口授权，不收用户接口号和时钟，不继承，退出只撤销权限；复用原完整写pin、Service身份和256字节预算。Read/Apply/Clear及Applied/RetiringApply/RetiringClear明确区分。C控制SDK及netcfg manual已完成开发态原生模型/ELF构建；默认发行现仅向精确受管netd授权。Read协调已有来宾smoke，真实手工Apply及持久化应用仍缺。原DHCP和DHCP policy权限不能借来手工配置。

实际命令及开发证据：

- `cargo test --lib manual_config --offline --locked -- --nocapture` 最新退出0：22项通过，包含原双栈报文交换、新Service发布/撤销和真实Runtime op15授权/pin/预算/非继承；输出Network/Interface/IPv4状态布局。
- 复用既有 `tools/network/tls_provider_acceptance.py` 的native入口（原dhcp_policy_acceptance引用的同一路径），参数 `expected_tests=1426`，输出 `target/network-manual-config/native-r6`。[native.json](../target/network-manual-config/native-r6/native.json)记录1426共享测试、4 no_std、格式和strict Clippy全部退出0，沿用原16MiB测试栈，不能声称默认栈全量通过。r2=1417仅核心阶段，r4=1422为Service阶段；r3的network no_std可见性/dead_code失败、r5的测试RX地址判据错误均已修复但不算整批通过，原件保留。
- `python -X utf8 -B -u tools/network/manual_config_controls.py --out-dir target/network-manual-config/retirement-control-r2` 退出0：[control.json](../target/network-manual-config/retirement-control-r2/control.json)确认只摘退休等待门、严格编译0、原同址报文测试在Applied/RetiringTcp指定断言退出101。首次工具调用遗漏原tests目录的内存展开输入，在编译之前停止；已沿用原控制工具做法补齐，不计作成功对照。
- `python -X utf8 -B -u tools/network/manual_config_service_acceptance.py --out-dir target/network-manual-config/service-sdk-r1` 退出0：[SDK](../target/network-manual-config/service-sdk-r1/sdk.json)原357检查/22调用、新手工DNS来源293检查通过。这是DNS读取SDK，与下述已实现的op15 C控制SDK分别记账。
- `python -X utf8 -B -u tools/network/manual_config_service_controls.py --out-dir target/network-manual-config/service-controls-r1` 退出0：[4个Service对照](../target/network-manual-config/service-controls-r1/controls.json)严格编译0并在各自指定业务断言101，覆盖预检先于时钟、立即刷新、Echo代际及路由单独变化的DNS代际；冻结点早于op15，不冒充当前完整冻结。
- `python -X utf8 -B -u tools/network/manual_config_stack_probe.py --out-dir target/network-manual-config/stack-control-r4` 已实际执行新版UTF-8字节冻结/编译，原HEAD溢出/Box宿主fixture通过/仅摘Box又溢出，[probe.json](../target/network-manual-config/stack-control-r4/probe.json)三方成立；r3仅作历史。默认Cargo网络全量仍遇原有IPv6 fixture溢出，[原HEAD/工作版额外对照](../target/network-manual-config/stack-control-r4/ipv6-default-stack-baseline.json)均0xc00000fd，不将原16MiB合同冒称修复默认栈。

op15四项摘门已全部完成，见[ABI controls](../target/network-manual-config/abi-controls-r1/controls.json)，全部严格编译0/指定业务101，不再收集运行终态。[C控制SDK](../target/network-manual-config/control-sdk-r2/sdk.json)1339检查/58调用及freestanding通过，[SDK四对照](../target/network-manual-config/control-sdk-controls-r1/controls.json)指定C业务exit1。上面的service-sdk-r1只是DNS读取SDK，不与本控制SDK混同。

本轮新增netcfg manual status/clear/apply和同SDK构建接线：[CLI r3](../target/network-manual-config/cli-r3/dhcp-control-acceptance.json)1545检查=原1010+新535，原3项DHCP摘门通过；[CLI四对照](../target/network-manual-config/cli-controls-r1/controls.json)全部严格编译0/指定业务exit1；[原deadline四项](../target/network-manual-config/cli-deadline-r1/dhcp-deadline-acceptance.json)及[原输出六项](../target/network-manual-config/cli-output-r1/output-record-acceptance.json)全部通过。Apply完整解析后只调用一次op15，拒绝重复键/槽及尾部垃圾；待退休返回75、标requested、不自动重试或借DHCP启动。当前默认发行只向精确受管netd根授予此权限；普通spawn不能用程序名字取得。

CLI r1超过原16KiB门80字节失败；r2复用.comment剔除后误套原固定9节比较器失败，原件保留。原比较器未放宽，r3新增本ELF专用逐节/完整program header/完整装载字节比较，16464→16184字节，只剔除280字节非装载元数据。实际镜像flags[构建r2](../target/network-manual-config/cli-build-r2/build.json)14584字节、原ELF结构/无未定义符号检查及12个allocated节字节破坏拒绝通过。复现命令：python -X utf8 -B -u tools/network/manual_config_cli_build.py --metadata-evidence target/network-manual-config/cli-r3 --out-dir target/network-manual-config/cli-build-r2；输出目录已存在，重跑须新目录。不把构建当Ring3，也不提高容量。

最新完整开发回归改读[1432项r8](../target/network-manual-config/native-r8/native.json)：4 no_std、格式和strict Clippy全部通过，16MiB测试栈。当前manual_config过滤测试28项全部通过。r6/r7均保留为前阶段，不当作当前冻结。受管授权、netd优先级、默认镜像/来宾Read、受保护文件ACL及192字节codec的逐项证据、失败修订见[唯一账本当前段](network.md#2026-12-30-接线与基础增量收口尚未主线交付)。

用户最新要求为“做完一个增量→合main→双推核对→清理对应旧目录/产物”。据此先交付可独立验收的手工IPv4事务/受管权限/期望记录基础，不等待类别3.4整体完成；不得把尚未接通的CLI文件写入、netd文件应用及真实手工Apply称为本增量已交付。先冻结正式矩阵、独立复核与往返，再单中文提交、main身份验收、Gitee/GitHub分别push和ls-remote；之后按具体清单获批清理，不删共享缓存、其他会话目录或唯一正式证据。然后继续真实配置应用及完整计划其余类别。

保护其他会话的.gitattributes、README.md、Shell文档/测试/示例、network-interactive.md、interactive.py、旧r6回执与pycache；保留所有旧worktree和共享来宾缓存。src/network/tcp/channels/mod.rs经局部格式工具访问后可能显示状态，但当前git diff无内容差异，不将其混入本块。没有删除授权，本次清理0；Windows配置变更0。类别3.4与整份网络计划继续，不能把本开发验证认领为正式里程碑。

## 历史接续（2026-12-13：可配置 DHCP 策略正式验收，待主线交付）

按[完整计划](network-completion-plan.md)连续推进；唯一状态见[network.md](network.md)顶部。本块 `target/network-dhcp-policy/formal-r1` 冻结源码完整，正式runner退出0：12次启动（6策略、6原回归）、1404共享Rust、4 no_std、strict Clippy/格式、netd4793/native 37+5对照、SDK/netcfg1010及3对照。独立复核命令：`python -X utf8 -B -u tools/network/dhcp_policy_verify.py --out-dir target/network-dhcp-policy/formal-r1 --roundtrip target/network-dhcp-policy/roundtrip-r1 --receipt docs/network-dhcp-policy-acceptance-2026-12-13.json` 退出0，1674项归档往返及14项拒绝控制通过。真实路由metric 100→321同盘重启保留；三类坏记录和 reset 回默认100。无公网/断电/长期常驻认领。

下一步：仅点名暂存本里程碑文件，单个中文提交并快进合 main；运行 `target/network-dhcp-policy/verify_main_r1.py` 审计主线实际blob、冻结、保护输入和回执，再运行 `target/network-dhcp-policy/deliver_r1.py` 分别推 Gitee/GitHub 并 `git ls-remote` 核完整SHA。读 delivery 回执前不认领完成。然后按计划继续类别3.4及其余类别。保护输入清单内其他会话改动、共享缓存及所有失败/原始证据；本块无删除授权，Windows配置变更0。

## 历史接续（2026-12-13：认证时间正式通过，正在交付主线）

主线目标仍按[完整网络计划](network-completion-plan.md)：先完成P3，再连续推进第5节11类。唯一能力账本为[network.md](network.md)顶部。认证时间formal-r6已退出0：7次认证profile启动、4公网HTTPS、12必要性对照、1398共享测试、6协议/16时间测试、6次原回归均通过。production_time=true仅在固定公钥/批准熵/1000ppm漂移的明确边界内；complete_p3=false，默认发行联网策略仍缺。

独立复验原命令在完成归档/重新导入审计后，最后JSON读回比较因Python tuple转数组退出1，原[回执](network-authenticated-time-acceptance-2026-12-13.json)保留但不具权威性。实际成功命令 python -X utf8 -B -u target/network-authenticated-time/finalize_r6.py 重新审计原件和重新导入副本、逐件核归档并规范化JSON结果，退出0；[正式回执r2](network-authenticated-time-acceptance-2026-12-13-r2.json)为权威。归档1629成员，SHA-256 88c8b45c16dc7ace451f1eaaa398ea769b5e7c6c7c8b1cff6bc86628ce8503a0，10类篡改和238种ClientHello截断拒绝。冻结1273件输入，原复验器摘要a400611f68f3cdb49f768defbcbe1bc503b9810d5a311fb3c58e444a60966973不变。

当前开发分支codex/network-authenticated-time，基线84659fd6b9b26f44219da7644ce25490650a60e2。正在同步4份账本、精确文件单提交；main核验和双远端状态须读取target/network-authenticated-time/main-verification-2026-12-13.json及delivery-2026-12-13.json的真实内容，文件不存在不能推定已完成。交付后直接继续默认发行联网启动策略，复用原service-manager与diagnostics；原工具JSON tuple根因在后续新冻结中修正，不能改写r6封存。

其他会话15件输入按原保护清单核对；不提交或还原.gitattributes、README.md、Shell及interactive文件。共享缓存与旧worktree保留。无本块删除授权，旧批全部保留；Windows配置及宿主时钟修改0。以下为历史阶段，不再用其中“当前运行中/生产时间未交付”覆盖本节。

## 历史接续（2026-12-13：认证时间 formal-r6 运行阶段）

当前实际命令：python -X utf8 -B -u tools/network/authenticated_time_acceptance.py --out-dir target/network-authenticated-time/formal-r6 --formal。持久进程会话为42284；先查真实进程、formal.json及串口进度，不能重复启动或覆盖该批。冻结1273件输入，独立复验器SHA-256为a400611f68f3cdb49f768defbcbe1bc503b9810d5a311fb3c58e444a60966973。运行期间不修改冻结源码或工具。

formal-r5已跑完7次认证时间启动和6次原回归，但独立观察器发现合法UDP超时重试、原生摘门消息及SNI截断边界等判据错误；旧批只保留开发证据。修正后以全新formal-r6冻结完整重跑，不能将r5结果拼入本批。独立开发复核已通过6次原回归、10类篡改拒绝和238种ClientHello截断，均不抵充r6正式结果。

本批通过后运行tools/network/authenticated_time_verify.py的独立审核与导出再导入，目标为target/network-authenticated-time/roundtrip-r6及docs/network-authenticated-time-acceptance-2026-12-13.json；这两个路径在启动本批时均不存在，调用前须重新核对。随后更新network.md与timekeeping.md，单提交、main冻结内容核验、双远端push及ls-remote。本块未交付前production_time仍不得认领；默认发行联网策略及计划第5节11类保持待推进。

以下2026-12-12开发记录保留其当时边界。

按 docs/network-completion-plan.md 第3节逐块交付、第4节先补联网闭环，随后继续第5节全部11类。当前开发分支 codex/network-authenticated-time，基线 main 为84659fd6b9b26f44219da7644ce25490650a60e2；当前块未提交、未合main、未双推。唯一能力账本仍是 network.md，不能将下列开发结果认领为正式完成。

实际命令 python -X utf8 -B -u tools/network/authenticated_time_acceptance.py --out-dir target/network-authenticated-time/dev-matrix-r1 --guest-only 已退出0，输出 AUTHENTICATED_TIME_GUEST_RESULTS_OK boots=7 public_https=4 formal_acceptance=false。同一源码完成百度/Chinaz各两次真实公网HTTPS200与同盘重启，以及无批准熵、三次有界收包超时、授权过期三个真实Ring3拒绝profile；全部服务资源和DMA回收通过。超时fixture抑制发送，只证明有界receive/close拒绝，不能称公网丢包实验。原件和失败批次均保留。

可信时间使用固定Roughtime公钥、内核批准熵nonce和单调计时，严格双层Ed25519及Merkle证明，原子安装有期TLS授权；普通时钟仍ExternalUnverified。认证profile不读写RTC、不批准fixture时间；单一固定服务信任及本地振荡器漂移为显式假设，不声称多源共识。nonce仅检测相邻重复，任意历史重复依赖批准熵的新鲜随机性质，不能声称全历史检测。最新审计补齐请求期间慢钟漂移边界，源码已经改变；dev-matrix-r1只保留开发证据，不抵充新冻结的正式验收。

init首次DNS曾多占一页，r8缺页现场定位为常驻用户栈第二页首次按需建立；现通过原Runtime预先建立原有4页栈、在基线前计入归属，未扩栈或改变资源相等判据。r9及上述7boot全部零泄漏。下一步：协议/授权/预算等必要性摘门、共享影响面、冻结正式契约与独立wire签名/构建身份/证据往返复验，再按计划完成main与双远端交付。P3默认发行联网策略及后续11类仍待推进。

保护其他会话.gitattributes、README.md、docs/shell-scripting.md、tests/script_cli.rs及原保护清单；保留共享缓存、旧worktree和全部失败原件；本块尚无删除授权。Windows配置修改0，宿主时钟修改0。

## 历史接续（2026-12-12：真实租约持久化与重启重新确认正式通过，P3继续）

开发分支codex/network-lease-persistence，基线477c90622ac8cdfe7020fbef6269531a2b729f17。本块单中文提交、main内容核验及双远端push/ls-remote身份读取target/network-lease-persistence/delivery-2026-12-12.json和main-verification-2026-12-12.json；交付回执未存在前不得推定已推送。唯一能力入口为network.md顶部及network-lease-persistence-acceptance-2026-12-12.json。

formal-r3同一1261输入冻结：同盘首次/保留记录/校验损坏/未知策略/错误长度5次启动，全部新DORA/ARP/DNS/私网HTTPS；默认及network-config原回归6次，共11次。共享Rust1392、4 no_std、strict Clippy、netd3841/36对照、netcfg1010/3对照、Rust6对照通过。lease_persistence_verify.py已完成10篡改拒绝、实际磁盘/内核/启动卷/ELF/完整场景独立核验、流式归档重新导入再审计；正式命令与原始输出见唯一账本。原件formal-r3、正式包roundtrip-r3不清理。formal-r1/r2停止原因记于preflight-failures-r1.json，均不拼接正式正例。

当前lease_persistence_verified=true，production_time=false、configurable_policy_persistence=false、complete_p3=false；本轮5次HTTPS均私网fixture，未新增公网。公网目标仍www.baidu.com、ping.chinaz.com。固定160字节记录只作DISCOVER偏好，不能复用旧有效期或静态安装地址/DNS/路由；I/O失败与失租空记录仅原生模型注入。

用户最新要求：本块合main、双远端核验及获批清理后结束本会话，给出新会话摘要，不再开下一块。下会话按计划优先补生产可信时间与默认发行启动策略，随后继续全部11类未交付项。已只读发现src/user_runtime/baremetal/platform_time.rs读取RTC并自动approve_tls_time，quality=unverified、policy=fixture_operator_assertion、provenance=[0x51;32]；src/timekeeping/trust/mod.rs仅有界operator assertion，非零provenance不是认证，不可换标签充作生产来源。默认Cargo配置仍是probe，尚无已验收默认发行联网策略；复用原service-manager和diagnostics，不重造服务管理器。

Windows配置绝不修改。保护target/network-https-public/protected-inputs-2026-12-11.json中15件其他会话文件、全部旧worktree与D盘network-guest-build-cache。本轮获批15目录926064149字节，886文件已归档为222687892字节并逐文件重新读入；按cleanup-candidates/cleanup-approval-2026-12-12-r1.json，在正式验收/main/两远端身份一致后再核执行，实际结果只读cleanup-execution或cleanup-blocked回执。此前network-https-link-recovery的16项工具拦截、实际删除0，不换手段重试。

## 历史接续（2026-12-12：真实链路 down/up 后 HTTPS 正式通过，继续 P3）

开发分支 codex/network-link-recovery，基线 a18955e4d8305d93ea7f3025923bebef586f13fb。本块单提交合入 main、两远端 push/ls-remote 与实际提交号见 target/network-https-link-recovery/delivery-2026-12-12.json；main 输入逐件核对见 main-verification-2026-12-12.json。唯一能力口径以 network.md 顶部和两份 link-recovery 正式回执为准，不重做旧 M1 或旧 HTTPS 增量。

可运行的正式入口 tools/network/https_link_recovery_acceptance.py 已在 formal-r5 输出 private_https=2 fresh_dora=2；独立 https_link_recovery_verify.py 已完成五类篡改拒绝与证据重新导入。原生 1388、4 no_std、6 次默认/配置冷暖回归、两项核心摘门及实际启动盘/ELF/完整场景，另由 target/network-https-link-recovery/verify_supplement_r1.py 审计并流式往返通过。累计本块 7 次通过启动；本轮 HTTPS 是私网 fixture，未新增公网验收。

link_recovery_verified=true；production_time=false、lease_persistence_verified=false、complete_p3=false。真实 down/up 现在已交付；生产可信时间、真实持久化租约与默认发行启动策略仍需按计划逐块完成。已有 trust 模块只表示有界 operator assertion，不能把 RTC 或非零 provenance 直接升级为生产可信时间。下一块先接真实 /data 租约/策略持久化与重启重确认，复用原 VFS、DHCP 候选冲突检查和服务管理；生产可信时间独立补齐。

Windows 配置绝不修改。15 件其他会话文件按 target/network-https-public/protected-inputs-2026-12-11.json 保持；旧 worktree 和 network-guest-build-cache 保留。用户已批准 cleanup-candidates-2026-12-12-r1.json 的 16 项共 3300112682 字节；完整 1350 件归档 800302239 字节已往返。2026-12-12 交付后执行 Remove-Item 被工具策略拦截，实际删除 0 件、释放 0 字节，见 cleanup-blocked-2026-12-12-r1.json 和 cleanup-ready-2026-12-12-r1.json；旧文中的 cleanup-execution-2026-12-12-r1.json 不存在，撤回“已执行”的表述，不改手段绕过拦截。formal-r5、impact-r1、core-controls-r2、正式归档/回执与复验脚本不在删除授权内。


## 历史接续（2026-12-12：DHCP 续租/失租恢复 HTTPS 本块正式通过，继续 P3）

基线为已交付 `beecbbd0e59ea7c21bfbd875172febdc816b34d6`；本块已形成单一中文提交，main 合入、双远端推送及 `git ls-remote` 的现场结果见 `target/network-https-dhcp-recovery/delivery-2026-12-12.json`。开发分支为 `codex/network-https-dhcp-recovery`。此前本地 main、Gitee/GitHub main 均核对在该基线。P3 和网络全计划继续进行；Windows 网络配置变更为 0。

正式命令 `python -X utf8 -B -u tools/network/https_dhcp_recovery.py --out-dir target/network-https-dhcp-recovery/formal-r2 --formal` 完成 25 次启动：T1/T2/NAK 同址/改址/到期同址/改址六类私网 fixture 冷暖两次（12 启动、24 次 Ring3 HTTPS），DNS 权限反事实 1、query/DHCP 拒绝 2、百度和 `ping.chinaz.com` 公网 4 启动/8 次 HTTPS、默认/配置回归 6。原生 1386、4 no_std、SDK57、helper91通过。独立命令 `python -X utf8 -B -u tools/network/https_dhcp_recovery_verify.py --out-dir target/network-https-dhcp-recovery/formal-r2 --roundtrip target/network-https-dhcp-recovery/roundtrip-r2 --receipt docs/network-https-dhcp-recovery-acceptance-2026-12-12.json` 输出 `HTTPS_DHCP_RECOVERY_EVIDENCE_OK boots=25 roundtrip=true complete_p3=false`；4,755 成员、117,236,989 字节证据重导入并完整复核通过，7 类篡改拒绝。公网、私网 TLS fixture 与 DNS 必要性反事实分开计数。

formal-r1 在 5 次启动后因观察器把 NIC IRQ 记录插入的业务分段输出误判而停止，保留原始停止证据，不拼接到正式结果；formal-r2 使用完整新冻结重跑。私网端点与根、RTC 均为 fixture。生产可信时间、真实链路断开/恢复、租约持久化和完整 P3 仍未完成；沿用现有 `Stack::link(index)`，下一块把来宾 link up/down 事件送入网络服务并用 QEMU 链路控制验证 down→up→再次 HTTPS。

本轮新增验收目录尚未清理；完成单提交和双远端核对后，生成新的逐项清理清单，开发证据先归档并逐文件验证。此前获批的 7 项清理已结束，不重复扩大其授权。保留 D 盘共享构建缓存、全部旧 worktree，以及 `target/network-https-public/protected-inputs-2026-12-11.json` 标记的 15 件其他会话文件。

## 历史接续（2026-12-12：netd 故障重启前后公网 HTTPS 本块正式通过，继续 P3）

唯一状态入口是 [network.md](network.md) 顶部及[正式回执](network-https-service-recovery-acceptance-2026-12-12.json)。受管 DHCP→系统 DNS→百度/Chinaz HTTPS→netd 被杀→20 tick 退避/独立新实例→再次 HTTPS，已通过两站各首次/同盘重启，合计 4 启动、8 次 200/curl0/QEMU33。完整矩阵 27 启动、9 次公网成功、9 项独立私网 TLS 安全矩阵、1386 共享原生、4 no_std、SDK57/helper91、7 类篡改拒绝和独立导出再导入通过。原件 target/network-https-recovery/formal-r2，往返 roundtrip-r2。

分支 codex/network-https-recovery，基线 752c1d2355584a7cc56816557e7fbdfac519b238。单中文提交的精确 17 文件清单、main 对全部 1250 冻结输入的内容核对、双推/ls-remote 身份及清理实绩，读取 target/network-https-recovery 下对应回执；不要将文档里的交付步骤当作已执行证据。15 件其他会话输入和全部旧 worktree 保留。

修复源端口历史阻塞：HTTPS 接 syscall49 op12 和唯一 CLI_TCP_PORTS=[54000,54015]；同 boot 两次 SYN 实际为 54000/54001；原 Pool/缓冲、端口历史和截止时间不重置。单端口反例首次200、再次明确 error17/system=-99且无 SYN/TLS；443 拒绝 error12/system=-13。16 个候选耗尽仍会拒绝，长期端口回收尚未完成。

本块 netd 退出保留共享 lease，两个实例 xid/obtained、地址/DNS/publication 相同，不能冒称 DHCP 丢失/链路恢复。修订上次“整体重新附着”的猜测：已有活动 TCP pool 的 IPv4 家族退休、原缓冲复用和同址/改址重新应用机制；后续复用 src/network/engine/dhcp/mod.rs、src/network_runtime/sockets/tcp_lifecycle/mod.rs 及原 tcp_dhcp_recovery 工具，不重复重写，不放宽已 suspended 旧 pool 的 ConfigurationLost。下一块先接可控真实 TLS 与 T1/T2、NAK/expiry、地址/DNS 变化，再处理链路；fixture 与公网分别记账。生产可信时间、租约持久化和完整 P3 未完成。

提交后按具体已授权清单清理；本轮开发证据已压缩逐文件核验，前两轮 restored 是已有完整证据包的展开副本。保留正式原件、压缩包、清单、回执、共享缓存和旧 worktree。更早 212 目录清理已完成，净减 7.966 GiB；不要重复执行旧 cleanup apply 脚本或为已归档历史重建目录。不改 Windows 网络配置。

## 历史接续（2026-12-11：百度与 Chinaz 公网 HTTPS 已正式验收，下一块接 P3）

用户将后续公网目标改为 www.baidu.com 与 ping.chinaz.com，沿用 /robots.txt 有界正文。formal-baidu-chinaz-r23 两站均真实 Ring3 HTTPS 200、curl0、QEMU33，生产 NSS 根库与 SNI/域名验证通过；9 项最终 TLS fixture formal-r7 及 33 次根库/时间/provider/回归启动 formal-public-r1 均通过，三套独立往返通过。正式入口为 network.md 顶部，以及 network-https-public-acceptance-2026-12-11.json、network-https-ring3-acceptance-2026-12-11-r7.json 和 network-https-public-impact-acceptance-2026-12-11.json。

运行冻结为 c56d9e21053f78ba4423707d365ecba497638b584612fc5fae21c21629bbb96a；根库全输入冻结为 911937bc36ac583a1e1d0e1054f5e06071bd00502d5765a1bd0aa2fe7cbd1e13。完成运行后仅订正两个独立审计工具及 TLS README 槽数/工作区说明，原生产源码不变。根库复核命令为 python -X utf8 -B -u tools/network/tls_root_store_verify.py --out-dir target/network-tls-root-store/formal-public-r1 --source-root target/network-tls-root-store/frozen-public-r1；需重新导出时另给新的 --roundtrip target/...。原证据与小型 observer-correction.tar.gz 均已再导入核验，不能覆盖原冻结或把新工具摘要说成来宾执行摘要。

Git 开发分支 codex/network-public-https，基线 5401cc2aed705ad34456668b296fd390ef6571ef；本块提交、main 内容核验与双远端状态以 target/network-https-public/delivery-2026-12-11.json 为准。保护清单 target/network-https-public/protected-inputs-2026-12-11.json 的 15 件文件未变，不提交 .gitattributes、README、Shell 文档/测试/示例、network-interactive.md、interactive.py、pycache 或 r6 历史回执。旧 worktree、失败现场和共享 D 盘缓存保留。

当前仍是显式 fixture_operator_assertion RTC、production_time=false，公网探针预置来宾地址/网关/DNS；QEMU dhcpstart 不证明来宾 DHCP。完整闭环仍未完成。下一块先在现有 service-manager/netd 接线上贯通真实 DHCP→DNS→HTTPS，恢复后再次 HTTPS，再同盘重启；不能拼接独立旧回执。已核实 external/mod.rs 顶部禁止 netd-supervision 与 network-shell-probe 同开，netd 的 Service::new 没有 TCP pool，HTTPS 的 static profile 又未启动服务管理器；复用现有 deferred TCP pool 与代际撤销机制接入，勿重写服务管理器。Windows 网络配置变更始终为 0。

## 历史接续（2026-12-11：Shell HTTPS 真实 Ring3 fixture 已正式验收）

当前正式回执：[network-https-ring3-acceptance-2026-12-11.json](network-https-ring3-acceptance-2026-12-11.json)。正式矩阵命令 `python -X utf8 -B -u tools/network/https_ring3_acceptance.py --out-dir target/network-https-helper/formal-r2` 已通过 9 个真实 QEMU/Ring3 场景；TLS 1.2/1.3 loopback fixture 成功，错误主机名、过期/不可信证书、TCP/443/时间/熵拒绝和损坏握手均按门失败。独立复核与往返命令为 `python -X utf8 -B -u tools/network/https_ring3_verify.py --out-dir target/network-https-helper/formal-r2 --roundtrip target/network-https-helper/roundtrip-r2 --receipt docs/network-https-ring3-acceptance-2026-12-11.json`，2,526 个成员导出、重新导入并逐项核验通过。

本块严格属于隔离 TLS fixture：`public_https=false`、`production_time=false`、`production_roots=false`，没有公网连接，也没有修改 Windows 网络配置。它证明 Shell 到真实 Ring3 TLS/HTTP 路径及关键拒绝门可用，不代表公网 HTTPS 或联网闭环。

正式验收源码摘要为 `d590d4cd38f6017e8e69f585ff9304c638506f5306a523874c626d08e1ece1f3`；唯一网络账本 `docs/network.md` 顶部本轮记录为权威。下一块继续按 `docs/network-completion-plan.md` 推进生产时间/根库的 TLS 请求、指定公网目标 `www.baidu.com` 与 `www.youtube.com`，再贯通 DHCP/DNS、续租或断网恢复、再次 HTTPS 和重启联网。任何公网结果须由实际来宾请求单独举证。

## 当前有效入口（2026-12-09：生产根库已接入普通启动归档）

本块正式验收通过：固定 Mozilla NSS ServerAuth 根库现在随普通 Ring3 启动归档提供，归档路径为 etc/tls/server-auth-roots.bin，固定摘要为 76096577343d7bdc6ea6d7476e207a70e04a5a14bddcf54079a30014804e9f8d。正式回执为 docs/network-default-trust-acceptance-2026-12-09.json，证据目录为 target/network-default-trust/formal-r1/，独立往返证据为 target/network-default-trust/roundtrip-r1/。普通启动与同盘重启均通过，四种网络归档包装也通过固定根库审计；缺失和单字节篡改都失败关闭。提交、main 合入、双远端核对完成后，下一块继续按 docs/network-completion-plan.md 核查 P1 剩余依赖并推进 TLS/TCP 适配；已有 netd 启动监督不重复开发，生产可信时间和租约持久化各按实际验收边界记账。

本块的边界是根证书来源前置：还没有完成认证 TLS 握手、HTTPS、生产可信时间、公网请求或完整联网闭环；不把 www.baidu.com、www.youtube.com 的离线证书链 fixture 当作公网请求。

## 历史入口（2026-12-09：固定NSS根库与Ring3证书验证已正式通过）

功能提交 474f22eb2fa33e98c5c641aed2fa90f67fa3fbb5 已合 main 且 Gitee/GitHub 经 ls-remote 同值核对。后续证据订正提交保留已推历史，修正正式回执摘要末位、审计路径和根库场景计数。main 独立 worktree 的1223份冻结输入逐字节一致，独立审计及33类篡改复核通过；额外 main-r1 启动在 QEMU 前因跨盘输出路径被工具拒绝，不计通过。最终双推状态以 target/network-tls-root-store/delivery-r1.json 为准。

工作区为 D:/develop/workspace/rust_workspace/elara_os，分支 codex/network-tls-ca-store。
本块在 f6b5eb96a454dc1109807f4370d4133f88d08636 基线上完成开发，随后由本提交交付。
本块已通过 formal-r2 正式矩阵、独立审计和导出再导入往返核验；正式回执为 docs/network-tls-root-store-acceptance-2026-12-09.json。其他会话的 README、Shell 文件、network-interactive.md 和 interactive.py 保留。

实际命令 `python -X utf8 -B -u tools/network/tls_root_store.py --output target/network-tls-root-store/dev-r48 --case controls`
已退出0，两个 QEMU 来宾均退出33。缺失根库返回 errno2；篡改首条 distrust 元数据在完整113条读取后的摘要核对返回
errno22；CA回调均未发布候选，provider live_bytes=0、clienthello_bytes=0、物理页回到1126，原始Shell回归通过。
dev-r45失败于时间读取次数观察器；r46漏接缺失库回调断言；r47篡改对照暴露probe借用issuer的重复释放；这些原件保留。
候选清理失败时将 candidate_count 和候选元数据清零的修正已加入 production verify.c。

已执行并退出0：`python -X utf8 -B -u tools/network/tls_root_store.py --output target/network-tls-root-store/dev-r49 --case necessity`。
它在target内构造两个仅摘除生产门的ELF：完整根库摘要、失败候选计数清零；必须严格编译后命中指定 error10/error17，
而非编译错误、超时或用户态页故障。两项均命中预期业务红，necessity.json保留。
最新日期12月边界与合法/非法闰日检查已由dev-r50正例确认：runner退出0、QEMU33，
207.047秒，时间读取38次，分配峰值116槽/27982字节，最终live_bytes0和physical_free1126。
formal-r1已退出0，32次启动及共享原生矩阵全部结束；roundtrip-r1也退出0，33项篡改拒绝，
1916成员往返重核通过，包137556721字节，SHA256 29a8a7d7aa75d5ae008f5b2c728ffafdbebca0741d58be77edd8119772cf6e03。
但根库复核结果继承旧时间门certificate_callback=false，和root_extension=true语义矛盾；
已在根库audit返回中明确certificate_callback=True。由于复核器也在冻结内，r1仅保留修订前证据。
formal-r2 的完整正式命令为 python -X utf8 -B -u tools/network/tls_root_store_acceptance.py --out-dir target/network-tls-root-store/formal-r2，执行句柄18512 已退出0。
.gitattributes已固定本轮新增/修改输入的换行和二进制规则，不更改历史混合换行输入。
formal-r2 已完成并退出0：根库8次、时间10次、provider8次、回归6次启动；独立审计退出0，33项篡改拒绝和1916成员导出再导入往返核验通过。随后按单中文提交、main验证、双推和 git ls-remote 交付；公网HTTPS与完整联网闭环仍待办。

正例dev-r44/r45/r46验证113张NSS根以及百度/YouTube固定服务器证书链；时间仍为 fixture_operator_assertion、
网络为 -net none。根库仅在专用probe归档中，默认发行镜像集成、生产可信时间、成功TLS握手、HTTPS与必需联网闭环仍待办。
全程不改Windows网络配置，保留旧worktree和既有D盘共享构建缓存。后续章节均为历史记录，不据旧“当前/最新”措辞认领状态。

## 历史快照（dev-r22，2026-12-09 CA 根库与时间 callback 开发）

历史批次 `dev-r22` 已通过真实 Ring3 `-net none` 测试链 fixture：有效合成链返回
`status=0 flags=0`；错主机名、过期、未来、客户端用途、坏签名、不受信任根和 distrust-after
均按各自预期分支被拒绝。此前 `dev-r21` 的 `CN_MISMATCH` 根因是 intermediate 先于 leaf 加入
Mbed TLS chain；将 leaf 作为首证书、intermediate 追加其后后，`dev-r22` 正链通过。该fixture不含
真实公网端点，也没有实际 TLS 握手、生产可信时间或默认镜像根库集成。结果位于
`target/network-tls-root-store/dev-r22/`，运行命令为
`python -X utf8 -B -u tools/network/tls_root_store.py --output target/network-tls-root-store/dev-r22 --repeats 1`。
`development.json` 报告 `development_boot_passed`；runner 退出码0，QEMU 以预期退出码33结束。
它仍是开发验证，不能作为正式验收回执。r18-r21失败批次保持原样。
注意 fixture 边界：合成链验证直接指定测试根为 trust CA 并手工配置 fingerprint/cutoff；NSS CA callback
只另做 issuer 候选筛选正反例，未作为该链验证的候选来源。ServerAuth EKU 也在链验证后单独调用用途函数。
故当前结果未证明 production root-store callback、EKU 与 el_tls_root_ssl_config 已端到端接通。

## 历史接续（2026-12-09 生产NSS候选直接验证拒绝路径）
当前 branch HEAD、本地 `main` 与 Gitee `main` 均核对为 `f6b5eb96a454dc1109807f4370d4133f88d08636`；本次 GitHub
`git ls-remote` 因 `SSL_ERROR_SYSCALL` 失败，不能确认其当前 head。正式交付前必须重试并核对双远端。

`dev-r33` 命令为：`python -X utf8 -B -u tools/network/tls_root_store.py --output target/network-tls-root-store/dev-r33 --repeats 1`。
runner 退出码为0，QEMU预期退出码33，运行97.344秒。新增证书的 issuer 取自固定 NSS 根库首张
`DigiCert TLS ECC P384 Root G5` subject，但由独立错误私钥签名；Mbed TLS `verify_with_ca_cb` 直接使用
生产 `el_tls_root_ca_callback`，收到1个真实 NSS 候选并因签名错误拒绝：`result=9984 flags=8 candidates=1`，
输出 `TLS_ROOT_PRODUCTION_CANDIDATE_REJECT_OK direct=1 wrong_signature=1`。原隔离合成链完整正反例继续通过，
113根逐张解析、时间callback、provider清退也通过，`error=0 live_bytes=0 physical_free=1131`。

该批次只证明真实 NSS 候选进入验证器并拒绝错误签名，不能证明有效生产证书链已通过，也不证明实际 TLS 握手。
`dev-r32` 因新增夹具未加入 boot archive 而失败，`dev-r31` 因根库 magic 识别错误在启动前失败，原件均保留。

## 历史接续（2026-12-09 callback链路与有界 miss cache）

dev-r30 重新跑通了 callback 真实入口，命令为：
python -X utf8 -B -u tools/network/tls_root_store.py --output target/network-tls-root-store/dev-r30 --repeats 1。
runner 退出码为0，QEMU预期退出码33，运行87.219秒。mbedtls_x509_crt_verify_with_ca_cb 对合成
leaf→intermediate 链实际调用 production el_tls_root_ca_callback；为避免多场景对同一无匹配 issuer 重扫113根库，
单个 verify context 加入最多8项、每项最大512字节的规范化 issuer miss cache。超界名称不缓存而完整扫描；匹配
候选仍从经过整体SHA校验的根库读取。TLS verify callback 现对 depth 0 leaf 检查 ServerAuth EKU。输出正链通过；
错误主机名、过期、未来、客户端EKU、错误签名、不受信任根和distrust-after均失败；摘要为
TLS_ROOT_CHAIN_FIXTURES_OK valid=1 host=1 expired=1 future=1 eku=1 signature=1 untrusted=1 distrust=1。
根库113张解析、CA callback正反例、时间callback四场景通过，provider error=0、live_bytes=0、峰值27982字节；
终端输出 TLS_PROVIDER_RING3_RECLAIM_OK reads=2 attempts=32 words=32 physical_free=1131。

证据边界：production NSS callback 确实在 Mbed TLS 链验证期间被调用，但 fixture wrapper 释放 production callback
的候选，只把独立合成测试根作为本测试链的信任候选，并填入该测试根 fingerprint/cutoff。因此该运行没有证明
NSS 根实际验证证书链。时间标签仍为 fixture_operator_assertion，根库仍没有进入默认发行镜像，也没有真实公网证书、
TLS握手、HTTPS或公网验收；正式契约、独立冷核、证据往返仍未运行。dev-r23因将 intermediate 误作 trust anchor
令不可信对照失败；dev-r24重复扫描超180秒；dev-r26堆栈保护页故障；dev-r29超过provider的64个分配槽且
未清退；dev-r25/dev-r27/dev-r28编译现场同样保留。下一步把NSS候选直接用于fixture链，不再注入测试CA信任，并继续解决
生产可信时间及默认镜像根库交付。所有目标/失败目录均保留。

现场开发目录为 D:/develop/workspace/rust_workspace/elara_os，分支为
codex/network-tls-ca-store；HEAD、本地 main、Gitee main、GitHub main 均为
f6b5eb96a454dc1109807f4370d4133f88d08636。远端名是 gitee 与 github。
必需闭环“启动→DHCP→DNS→认证HTTPS→续租或恢复→再次HTTPS→重启恢复”尚未完成；完整范围按
network-completion-plan.md 的 P1/P2/P3 及 network.md 唯一账本继续。

已交付历史包括 M1、netd 接入现有服务监督、Mbed TLS provider、TLS 时间用途授权门；这些不等于
TLS 握手或生产可信授时。当前开发增量包含固定 Mozilla NSS NSS_3_135_RTM 根库（113 张
ServerAuth Trusted Delegator，其中 4 张带 server distrust-after）、确定性生成器、只读 VFS
读取器和 Mbed TLS CA/time callback。根库目前打入专用 probe 镜像，尚未进入默认发行启动归档；
实际链、主机名、有效期、distrust-after 和认证握手均未完成正式验收。NSS 源缓存位于既有构建缓存
target/network-guest-build-cache/native/tls-roots/certdata.txt。

已修正 tools/network/tls_roots.py 的严格解析：固定源下载先验 SHA256，octal 逐行全匹配，重复属性、
重复对象、NSS DER SHA1 身份、issuer/serial 不一致和错误 distrust-after 类型均拒绝；113 根清单保持固定。
已实际运行并通过：python -X utf8 -m py_compile tools/network/tls_roots.py；
python -X utf8 -B -u tools/network/tls_roots.py --self-test（6 cases）；
python -X utf8 -B -u tools/network/tls_roots.py --verify src/user_runtime/sdk/tls/roots
（verified，root=113，distrust=4，PEM=168733 bytes，idx=4526 bytes）。真实 Ring3 `dev-r4`
定位到第 49 张（零基索引 48）`Certum Trusted Network CA` 使用 `sha1WithRSAEncryption`，原配置因
未启用 PSA SHA-1 而返回 `-0x2100`。固定集合还有 `ACCVRAIZ1` 和 `TWCA Root Certification Authority`
两张 SHA-1 自签根。已为证书解析启用 SHA-1，并配置 Mbed TLS 默认 X.509 profile（只允许 SHA-256 及以上）、
AEAD 套件白名单和不含 SHA-1 的握手签名白名单；将根库验证配置移到 `mbedtls_ssl_config_defaults`
之后，避免默认初始化覆盖授权门。真实 Ring3 `dev-r5` 在 900 tick 有界期限内解析约 91 张后超时；
请求 4096 字节读取被 boot VFS 以 `-EL_INVALID` 拒绝，保留 256 字节上限。`dev-r7` 精确记录
第 91 张时 `ticks=900` 返回 `-EL_INTR`。将仅 probe 的根库读取及验证期限设为 1800 tick 后，
`dev-r8` 开发运行通过：`TLS_ROOT_STORE_RING3_OK roots=113 authenticated_bundle=1 parsed=113`，
provider `error=0`、分配归零、峰值 27,982 字节；`server-auth-roots.bin` SHA256 为
`76096577343d7bdc6ea6d7476e207a70e04a5a14bddcf54079a30014804e9f8d`。这仍是单次开发 probe，
时间质量为 `fixture_operator_assertion`，不构成正式验收。probe 的 DER 栈上界已按固定集合实测最大
2007字节收紧为2048字节。`dev-r10` 直接执行 CA callback 时在真实 Ring3 栈保护页缺页，失败现场保留；
修订后 `dev-r13` 通过：`TLS_ROOT_CA_CALLBACK_RING3_OK positive=1 negative=1`，同次执行完成113张解析，
provider `error=0`、`live_bytes=0`、峰值27982字节。正例以真实根证书 subject 作 child issuer，要求候选中
包含同一 DER 根；负例使用固定不存在的 CN issuer，要求空候选。`dev-r14`首次加入时间callback后以error=15失败；
`dev-r15`加入逐项日志，但时间源在根库扫描后过期；`dev-r16`确认底层返回EL_STALE。
`dev-r17`将根库专用fixture授权租期设为60秒，并让verify callback保留time service的实际错误码。真实Ring3
输出`TLS_ROOT_TIME_VALID status=0 flags=0`、`FUTURE status=0 flags=512`、`EXPIRED status=0 flags=1`、
`DISTRUST status=0 flags=8`；CA候选正反例通过，113张解析，provider `error=0`、`live_bytes=0`、
峰值27982字节、ClientHello 223字节，时间服务读取5次，QEMU以预期exit 33结束。入口：
`python -X utf8 -B -u tools/network/tls_root_store.py --output target/network-tls-root-store/dev-r17 --repeats 1`。
此`-net none` fixture仍使用`fixture_operator_assertion`；根库只在probe镜像中，不证明生产可信时间、
真实证书链/主机名/ServerAuth用途校验、认证TLS、HTTPS或公网验收。正式验收契约、独立冷核和证据往返未运行。

失败现场r1-r7、r10、r12、r14-r16保留且不抵充通过；开发通过原件r8、r11、r13、r17保留。下一步依照P1
继续验证真实证书链，并完成主机名、用途、过期/未来、distrust-after拒绝对照，再冻结正式验收和独立冷核。

本轮必须保留其他会话文件 README.md、docs/shell-scripting.md、tests/script_cli.rs、
docs/examples/shell-lab/、docs/network-interactive.md、tools/network/interactive.py 及现有
pycache；不得还原或加入网络提交。当前网络开发文件还包括 src/user_runtime/baremetal/platform_time.rs、
`tls_provider_probe.rs`、`tls_provider_probe/mod.c`、`src/user_runtime/sdk/tls/roots/`、
`src/user_runtime/sdk/tls/config.h`、`crypto_config.h`、`roots/verify.c`、
`src/user_runtime/baremetal/Cargo.toml`、`tools/network/tls_provider.py`、`tls_root_store.py`、
`tls_roots.py`，以及本接续记录和唯一账本。逐文件暂存前仍须对照现场git status/diff，不能依此清单直接整体暂存。只使用既有 D 盘构建缓存，旧 worktree、正式
证据与失败现场保留。绝不修改 Windows 网卡、IP、DNS、路由、代理、防火墙、服务、驱动或注册表。
公网目标仍为 www.baidu.com 和 www.youtube.com，来宾 fixture 与公网证据分开。每个里程碑完成正式
验收和独立核验后，点名文件单一中文提交、合 main、分别推送两个远端并用 git ls-remote 核对。

会话接近容量或发生压缩时，以本节和计划/唯一账本恢复工作；每个有意义的里程碑变更后更新本节的
当前命令、失败点和下一步，不要求用户手工整理聊天摘要。目标保持 active，直到计划各项均完成。

## 当前接续入口（2026-12-08）

当前在 `codex/network-tls-time` 推进P1 TLS时间用途授权门，基线HEAD/main及双远端为
`e329a709290c1e37af6f9fc94a0bffc29e1a8383`。provider前置提交已交付，但不含认证时间、
根证书或HTTPS。formal-r2执行结果曾生成，后续独立SDK审查发现C SDK有效期计算未复核
公开快照字段、日租约和分数纳秒边界；r2据此判为无效验收并保留原件。

当前已修正SDK区间重算；真实Zig `-Wall -Wextra -Werror` native命令为
`python -X utf8 -B -u tools/network/tls_time.py --native`，本轮实测输出
`TLS_TIME_NATIVE_OK cases=76 transport=modeled_only`及
`TLS_TIME_NATIVE_GATES_OK c=76 rust=10 controls=16`，11个C摘门均编译后命中业务红断言，
Rust原时钟测试10项通过。formal-r5已退出0，覆盖1384项共享测试、10次时间门Ring3启动、
8次provider启动和6次兼容回归；独立核验退出0，拒绝20项证据篡改，1686成员证据包
往返验证通过。回执为[网络TLS时间门正式回执](network-tls-time-acceptance-2026-12-08.json)，
原始结果在`target/network-tls-time/formal-r5/`与`roundtrip-r5/`。本结果只证明明确标记的
fixture时间断言；生产可信时间、根证书来源、认证TLS握手、HTTPS及公网闭环仍未完成。
共享缓存仍为`target/network-guest-build-cache`，不更改Windows网络配置。无关Shell/README
改动和其它工作树须保留，不纳入网络提交。

### 已交付provider的历史冻结与失败记录

当前工作按完整计划P1推进freestanding TLS provider，开发分支codex/network-tls-provider，
基线HEAD/main为b7c2ab0a2749881f3afa1f0828aee6e3950ef18e；netd块已经交付，不重复合并。
provider已提交并合main，双远端实际核对为e329a709290c1e37af6f9fc94a0bffc29e1a8383；main额外冷暖通过。
r5完整正式矩阵及独立进程重核、12项篡改拒绝、1,447成员导出再导入已通过。
正式命令已退出0：python -X utf8 -B -u tools/network/tls_provider_acceptance.py --out-dir target/network-tls-provider/formal-r5。
独立命令已退出0：python -X utf8 -B -u tools/network/tls_provider_verify.py --out-dir target/network-tls-provider/formal-r5 --roundtrip target/network-tls-provider/roundtrip-r5。
不要重复启动这两个已存在的正式目录；Git交付与main复验按target/network-tls-provider/delivery-r5.json记录实际状态。
r3有限正式验收及独立往返通过，但提交前规范LF后须重验。r4在approved-avx暖启动的原SDK
/data/scratch写入发生ATA 5秒超时，provider尚未启动；同内核/失败盘副本5次诊断通过，
根因未定，不宣称修复。r4/stopped.json及recovered-console-failure-r3.json保留真实失败；
两个较早recovered-console检索文件已明确标invalid，不能用于验收。r5增加失败原始输出留存，
没有修改ATA实现、阈值或重试策略；r4不抵充r5。
矩阵为8次provider和6次原兼容启动、1375项共享、4 no_std、15项C及5项摘门、
独立重核及导出再导入。正式与独立核验已通过；单提交/main验收和双推仍以实际交付回执为准。
可信时间、根证书、成功TLS、HTTPS及网络整体尚未交付。
旧netd与M1证据、共享缓存、所有旧worktree保留。用户已批准73项target清理；
72个旧开发/预检目录已完整归档并逐文件校验，另1项为可重建incremental。
删除在执行前被策略拒绝，未由本会话释放空间；详见target/network-netd-supervision/
target-cleanup-blocked-2026-12-08-r6.json。该清理不阻断P1开发。

### 上一块netd交付前的历史接续

当前工作为 [P1 netd 接入原服务监督](network.md#2026-12-08p1-netd-接入现有服务监督有限正式验收通过)，分支 `codex/network-netd-supervision`，基线 `7b1a6523b90f416d8005edffd7019a045b7c71a0`。不再扩展 M1 核对。同源正式8次监督启动与6次兼容启动、独立审计及1321成员导出再导入已通过，正式回执为 `docs/network-netd-supervision-mainline-acceptance-2026-12-08.json`。原执行命令：`python -X utf8 -B -u tools/network/netd_supervision_acceptance.py --out-dir target/network-netd-supervision/formal-r5 --stage full`。命令拒绝复用已存在的 full 批次目录，接续应先检查实际会话与产物，不重复启动。

正式出口为8次服务启动、6次兼容启动、2037项原生检查与22项先编译成功的摘门、1368项共享Rust、三项no_std、严格格式/Clippy及独立证据导出再导入。独立命令：`python -X utf8 -B -u tools/network/netd_supervision_verify.py --out-dir target/network-netd-supervision/formal-r5 --roundtrip target/network-netd-supervision/roundtrip-r5`。正式结果及独立复验均已通过；Git交付以 `target/network-netd-supervision/delivery-r5.json` 的实际记录为准，不能从正式通过推定已推送。r1暴露network_runtime no_std缺失已合入模块的注册；r2/r3在冻结前置审查时主动停止，r4在补正独立拒权观察器与导出依赖闭包前主动停止；这些批次均保留原件，不抵充r5。

本轮只涉及网络服务薄接线、用户netd监督模式、统一内核静态初始化与两核trap栈容量、独立no_std入口和验收工具。其他会话的根README、Shell文档/测试/示例、network-interactive文档和interactive.py不暂存、不还原。Windows网络配置不改；长期常驻、持久租约和HTTPS仍未完成。本块交付后直接继续P1所需可信熵、可信时间、根证书及成熟TLS provider的最小真实构建，不再询问范围。

当前状态与 M1 回执解释统一见 [网络账本顶部的历史交付核对节](network.md#2026-12-08m1-历史交付核对与主线接续) 和 [机器可读核对回执](network-large-exec-m1-delivery-reconciliation-2026-12-08.json)。M1 的 46 件功能提交已在 main 及双远端历史内；原精确 47 件交付事务未执行，旧阶段封印保持原字节，不能将阶段字段解释为当前 Git 状态，也不能重复提交 M1 功能。复验入口为 `python -X utf8 -B -u tools/network/m1_delivery_reconciliation.py --verify-receipt`，它会核对历史 Git blob、全部 10,895 个证据包成员及当前双远端 main。

2026-12-08 现场 main 为 `c32e1782a3a8dda2227f7c408fc23eba1e47b5f8`，已包含 service-manager 与 system-diagnostics 的集成；对应实现和权限边界分别以 [服务管理账本](service-manager.md)、[系统诊断账本](diagnostics.md) 为准。后续从核实后的 main 接续 [P1 计划](network-completion-plan.md#p1把-https-所需系统依赖接通)，先接 netd 的独立授权和真实服务监督，不重复建设通用管理器。

Shell 的 11 件原保护文件、已有未跟踪缓存及 system-lifecycle worktree 均保留；未执行清理。继续使用已核实存在的 `target/network-guest-build-cache`。不改 Windows 网络配置。真实来宾 fixture、公网 `www.baidu.com` / `www.youtube.com`、TLS/HTTPS 及网络整体分别记账；后面各节保留其历史时点，不覆盖当前唯一能力账本。

<!-- large-exec-M1-revision5-pending-contract -->
## 2026-12-06：ping6 交付与 large-exec M1 冻结前验收契约

ping6 的真实前置提交为 `02e4f8ed36fae2c25926dd76c067bb3f38571a2d`；正式验收、main 合入和 Gitee/GitHub 双远端核对已由该前置交付回执确认。以下旧记录中的 ping6 待验或失败描述属于历史状态，当前交付身份以本节绑定的原始回执及其完整封印为准。

前置交付原件：`target/network-ping6-mainline-2026-12-06-r7/delivery.json`；SHA256 `53b31359b8bf84821bec46704415c5427b60f10607ac0ec64e9c8e65a826f7cd`。

本节是 large-exec M1 冻结前契约的历史记录，保留 runtime canonical18、guest21、双 no_std、六项原业务机制摘除、large/expanded 各 1997 扇区失败位置、六次 20M/smp2 Ring3、原九阶段回归、独立冷核和证据往返的同源要求。原计划的精确 47 件专用交付事务没有执行；当前正式封印、实际 46 件提交和双远端发布状态以本文件顶部入口及网络账本为准，不再引用缺失的原计划回执推定当前状态。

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


## 2026-12-06：有限 ping6 接续，尚未正式验收

协议证据前置 E=33f6c780db7e35cb81864600cfe891d3dafa857e（Echo6 r9），
精确执行基线 C=45d372c608cc1ab199526581f3df7e4191e846ef（native profile）。
两类 delivery、原 sealed/1228 identities/20 boots/Shell11 均保留核验；
旧失败 r7 route 停用。现有 r4 路由已完成14源码preimage及106项内存反例检查，
这些检查不代表安装、本批 native 或来宾通过。

本批正式 native、新增10次ping6加20次retained同源来宾、聚合与独立复验
尚未完成，不认领合入或交付。范围为私有静态IPv6字面量 /bin/ping6 -c 1；
公网IPv6、TLS/HTTPS及完整网络仍未完成。Windows网络配置不改，
只复用既有D盘缓存根，不新建worktree；清理仍按清单和用户确认执行。

## 2026-12-06：Echo6 r9 已合 main 和双远端，native 构建 profile 专项通过

Echo6 当前交付提交为 `33f6c780db7e35cb81864600cfe891d3dafa857e`，main、Gitee、
GitHub 已按真实 push 日志及双轮 ls-remote 核对一致。r9 正式回执、独立
verification 与 delivery 位于 `target/network-echo6-rx-mainline-2026-12-05-r9/`；
docs 中正式回执为 `network-echo6-rx-mainline-acceptance-2026-12-05.json`。
共享 Rust 实跑 1228 项，3 个 no_std 和 20 次私有来宾通过相应原门
（16 成功、4 指定失败），十项回执篡改拒绝；Shell11 原字节保持。
r7/r8 失败原件保留，不改判。完整网络继续 in_progress。

随后仅修 native 环境两个入口：统一 dev/test debug=0，并使 DNS/NSS/EDNS
调用链实际经过 helper。专项 run-r3 的两次离线 Cargo 与真实测试 1/0、
三项摘门、三个根外拒绝和独立 verify 均通过，固定根 rlib 未变化；正式
回执见 `docs/network-native-cache-profile-acceptance-2026-12-06.json`。
run 与 run-r2 保存工具调用名及跨进程环境比较错误的开发失败，详情统一
见 network.md 顶部。复核命令：
`python -X utf8 -B -u tools/network/build_cache_profile_acceptance.py --stage verify --output target/network-native-cache-profile-2026-12-06-r1/run-r3`。
本专项只控制后续 native 构建设置，不清理、不宣称已节省 GiB，不代替协议验收。

修订：旧 route 绑定失败 Echo6 r7，已停止使用；当前入口按本页顶部的 E 证据前置、
C 精确执行基线及双 delivery 契约核验。正式验收和交付未完成前保留本批开发原件；
其他旧目录清理仍按已列清单与用户确认执行，不修改 Windows 网络配置。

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

## 2026-12-05：Echo6 开发阻塞已越过，等待正式冻结和完整验收

network.md 顶部新记录为当前状态，下方 r2/r3 失败保留为历史。21MiB scoped profile
真实四开发启动均 exit33，原 OOM 门实际触发，每次 Echo6 6 请求/18 回复、1700B
收费；另进程完整重放及封版 wire 重放均通过。原件为
../target/network-echo6-rx-dev-four-r4/guest.json。共享 Rust 1228/0 已真实通过，
不是完整 native 或正式 20 启动通过；2150 根库仅 listing。

接续根 ../target/network-nss-edns-integration-r1/next-cli-edns/next-echo6-plan/
中的 native-candidate-r3/repaired-shared-stack4m-r1/shared-development.json
和 resource-contract-independent-r1/ 下两份 guest-dev4 审计保存开发成功证据。
完整 native 接续被跨进程环境完整 hash 误比拒绝，原件为
../target/echo6-native-dev-r3/attempt-failure.json；两个新独立进程实证仅
CODEX_TOOL_CALL_ID 变化，旧 request 缺逐 key map，不能反推旧历史变化。
native-candidate-r4 正处理 request/result 全环境自洽、父前后不变与跨进程行为
环境投影，须独立正反例通过后重封，不能安装旧 native35ad 版本即宣布通过。

HEAD/main 仍 99c75d89435c6c3543d6500781948d1c68be127f，本批未提交/合入/推送。
先统一安装 54 源、freeze、正式 native、20 boots、aggregate 和独立 verify，
再逐文件终审和中文单提交、合 main、双推/双 ls-remote。Windows 配置及代理不动，
仅用既有 D 盘缓存，11 份 Shell 保持；旧空壳删除的策略拒绝继续遵守。

## 2026-12-05：Echo6 当前阻塞与恢复入口

Echo6仍未正式交付，HEAD/main基线99c75d89435c6c3543d6500781948d1c68be127f不变。
network.md顶部已记录真实失败，不得把开发构建或资源证明当20启动通过。统一网络堆
已从固定64页修为实际类型预算75页，非网络配置仍64页，独立真实Heap四次编译/执行
通过。r3越过单笔271424B分配故障，仍在第三压力任务spawn以Copy(Evict)退出35：
镜像17页加堆11页共增长28页，lows1019距1023需求差4页。新Echo6 scoped21MiB及
两10752KiB NUMA节点候选待实测，保留原压力/OOM门，不改旧共享driver。20MiB失败
原件在../target/network-echo6-rx-dev-four-r2/及../target/network-echo6-rx-dev-four-r3/。

共享Rust应核1169+59=1228。默认宿主测试栈溢出已独立定位，后续仅子进程4MiB并
逐命令记环境；4MiB实跑1227/1，唯一失败为新增Ethernet反例分层预期，仅修测试，
禁止放宽协议门。旧full-lib开发进程实读存活后已取消，保留579通过及完整输出和
cancelled-stale-development.json；不把取消当业务失败或必要性成功。

接续根../target/network-nss-edns-integration-r1/next-cli-edns/next-echo6-plan/：
integration-root-r1/strict-heap-repair-r3/、heap-resource-independent-r1/、
native-candidate-r1/host-stack-audit-r1/和native-candidate-r3/。正式八源r1未安装，
须待新资源profile/native修复封版生成新不可变包，再安装、freeze及完整同源验收。
不新增分支/worktree，不碰Windows网络配置/宿主代理，保护11份Shell；旧目录策略
拒绝仍保持，不换工具删除。整个网络goal active，当前增量不是网络整体完成。

## 2026-12-05：CLI EDNS 正式交付完成；接续有限 Echo6

本地HEAD/main及已实核Gitee/GitHub main均99c75d89435c6c3543d6500781948d1c68be127f。
CLI正式回执network-cli-edns-mainline-acceptance-2026-12-05.json、独立verify及16文件终审
已通过；交付终态为../target/network-nss-edns-integration-r1/next-cli-edns/delivery.json，
状态merged_main_both_remotes_verified。下方CLI“待验收/未交付”保留为原冻结历史。

下一批Echo6仍开发中，未正式验收/提交/合main/推送。唯一能力账本为network.md顶部
Echo6契约；当前接续入口为../target/network-nss-edns-integration-r1/next-cli-edns/
next-echo6-plan/integration-root-r1/。开发仍在既有codex/network-tcp-attachment-controls-integrated，
不建新分支/worktree；只用既有D盘network-guest-build-cache。先核精确候选映射及
两项integrated typecheck，备份原字节后安装，再跑真实主工程full native及20启动矩阵。
原source-only/leaf/native开发结果不能充当本批正式来宾或公网验收。

原guest wire r2的合成挑战证明缺因果门，原件保留于next-echo6-plan/wire-independent-review-r1/；
先完成独立因果修复审和原控制重放，再纳入正式冻结，不改协议分流迁就fixture。
11份其他会话Shell保持原字节。Windows网络配置/宿主代理修改始终0，整个网络goal未完成。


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

## 2026-12-05：Echo r2 已交付；seeded NSS/EDNS 进入正式验收准备

Echo r2 已单提交 2f61ca3ff59ba9356ed14e1001f549cabca0d4fb、合入 main、分别推送 Gitee/GitHub，
并用 git ls-remote 实核两个 main；终态 ../target/network-echo-rx-final-review-r2/delivery.json
已回读为 merged_main_both_remotes_verified。本条改判下方“Git动作尚未执行”，保留旧冻结及历史原件。
测试 source 6ff95d46b2cf5bb48ee46e133051a4707d0d7068e62d3cc1f01c95f6729859e6 与交付 source
362bbefcd96458b61e32ee11717946aa53df3d8f23d0fd29326a5b72204eace5 只差 echo_rx_mainline.py
末尾一个 LF；同目录 format-equivalence.json 证明完整 AST/marshal 相等，fresh tests/boots=0。
历史 r2 测试仅绑定测试 source；不把格式等价核验说成新测试或新启动，原 ZIP/回执继续保留。

下一批以该 Echo 提交为基线，契约单一权威见 network.md 顶部。仅两个私有成功 profile：seeded
EDNS UDP 大回复与 TC→TCP53，INTx/MSI-X 各同盘冷暖共4 boots；NIC 仍 INTx。实际 DNS 回复>512
的独立 wire 硬门已补入候选；新 API 完整 build/boot/validate 尚未正式通过。必须新跑 C199
（60+42+57+40；旧159为CASE计数，新40为具名stdout；重复60不重计）、49编译程序/45指定业务
摘门、Rust1169/3no_std/strictClippy。入口 tools/network/nss_edns_mainline.py，顺序
check/freeze/native/guest/aggregate/verify；正式回执目标
docs/network-nss-edns-seeded-mainline-acceptance-2026-12-05.json，当前尚未生成正式通过结果。

只用既有 D 盘缓存，保护其他会话Shell，Windows网络配置修改0；不认领默认CLI、DHCP自动NSS
发布、DNSSEC、TLS/HTTPS、熵质量或网络全完。验收通过后按逐文件审查、中文单提交、合main、
双远端推送并 ls-remote 核对的顺序交付；旧工作树仅按既有授权在已交付后处理。

## 2026-12-05：IPv4 Echo Reply reader 归属 r2 正式验收与独立复验通过

本条以 r2 实际结果改判下方 r2 待运行及 r1 开发记录；不回写 docs/network.md 的冻结契约。
唯一正式回执 docs/network-echo-rx-mainline-acceptance-2026-12-05-r2.json，milestone_passed，
3188624B，SHA256 457a78214e33a5d9332c2478ee3c4cb2d871205fd8bc1a91e01e3630122cdf34。
独立进程 verify 实际 exit0：ECHO_RX_VERIFY_OK shared=1169 boots=10 controls=26；
验证原件 target/network-echo-rx-mainline-2026-12-05-r2/verification.json，
independent_replay_passed，SHA256 60709ce93a24e6fe379d74fc4bbb0f323640266684d081a8cc8e4f800aafe58b。

原1154项Rust逐身份保留并新增15项，共1169通过；3个no_std、15组C、46项C必要性控制、
严格Clippy、局部格式及diff通过。26项Rust摘门对照均严格编译0且指定exact业务101。
十次真实来宾为Echo四正例、两项指定失败和ping四次回归；Echo是INTx/MSI-X配置各冷暖，
ping四次均独立新盘。两项反例真实kernel35并命中指定断言，不能将预期失败计作正常启动。
正式回执26项破坏控制全部指定拒绝；精确docs正例、五种正式路径拒绝及原target-only
artifact门均独立重放，未因r1引用路径错误放宽原证据门。r1失败原件继续保留，未获交付。

唯一正式输出根 target/network-echo-rx-mainline-2026-12-05-r2；1010文件冻结source SHA256
6ff95d46b2cf5bb48ee46e133051a4707d0d7068e62d3cc1f01c95f6729859e6，ZIP 3307685B，
SHA256 b1e541c8852668656de380e216203fef7eec5b83c7824d950ffa3b662a6d1504；2086项artifact。
重放命令（先恢复本批冻结源码）：python -X utf8 -B -u tools/network/echo_rx_mainline.py
--stage verify --output target/network-echo-rx-mainline-2026-12-05-r2
--receipt docs/network-echo-rx-mainline-acceptance-2026-12-05-r2.json。

本批仅证明未分片本地单播IPv4 Echo Reply的reader归属与实际wire收费；不证明全部ICMP、
IPv6 Echo、分片重组归属、多队列或网络SMP。fixture仅127.0.0.1，ping仅QEMU内部网关，
不是公网验收；本批验收Windows网络配置修改0、公网连接0。复用既有D盘构建缓存，
其他会话11份Shell原SHA保护。提交/main快进/分别推送和双远端核对仅以
target/network-echo-rx-final-review-r2/delivery.json真实终态为准；截至本条这些Git动作尚未执行。

旧目录已按授权保留必要证据后清理：network-stack与network-ra完整删除，network-nss-mainline
普通文件已清，仅空elara_os及父目录因旧进程cwd占用保留；不强杀其他会话。C盘同期空闲
增加22088105984B。归档与恢复入口 target/network-old-worktree-cleanup-2026-12-05-r1/README.md。
22份历史JSON已恢复；预先缺失的dhcp-dns-resolver-root-r3/dhcp-dns-lookup.json精确原件
仍未找到，不宣称历史证据已全部恢复；不删除D盘现用构建缓存。

## 2026-12-05：Echo r1 复验失败改判与 r2 完整重跑

r1 原生与十次来宾已真实完成，但独立 verify 最后一步报 evidence below current target，
因此 r1 未提交、未合入、未推送；原正式 JSON 的 milestone_passed 不能单独认作交付。
原件及 SHA 在 target/network-echo-rx-final-review-r2/r1-formal-receipt.json、r1-rejection.json；
原 r1 冻结/acceptance/artifact 均保留，errata 仅准备及自检，没有执行完整复验。

现已修 tools/network/echo_rx_mainline.py 的精确正式回执引用，原 target-only 门不扩大。
新的唯一正式目标为 docs/network-echo-rx-mainline-acceptance-2026-12-05-r2.json；
输出根 target/network-echo-rx-mainline-2026-12-05-r2，重新执行完整同源原生及 4+2+4 来宾，
另进程原源码 verify；正式回执与独立复验尚未生成，不提前认领。此条改判下方旧冻结措辞。

旧目录清理已按用户明确授权执行：stack/ra 全删，nss 文件全清、仅空 cwd 目录被旧进程占用；
删除前后 C 空闲增加 22088105984B。归档/恢复/删除回读入口为
target/network-old-worktree-cleanup-2026-12-05-r1/README.md。保留历史原件并恢复22份JSON，
此前缺失的 dhcp-dns-resolver-root-r3/dhcp-dns-lookup.json 精确 SHA 原件仍未找到，
不宣称历史证据已全部恢复。D盘现用缓存、其他会话11份Shell和Git refs均未改；Windows网络修改0。

## 2026-12-05：IPv4 Echo Reply reader 归属进入正式冻结准备

继续使用原整合分支和主工程，上一批 ss 的实际交付提交为
8b483e85b74ccb980dd4725dd3882542d43464fa；不将当前 Echo 增量称为已交付。
权威能力边界与十次来宾验收契约见 docs/network.md 顶部。正式入口为
tools/network/echo_rx_mainline.py，唯一正式回执目标为
docs/network-echo-rx-mainline-acceptance-2026-12-05.json；截至本条仍未生成。

当前核心八项、Service 七项新增守卫，共十五项；开发级严格共享 harness 实际
1169 passed、0 failed。Service 八项必要性对照均严格编译0、指定 exact 业务101；
其中保留预测 owner、只将实际 admission 改回 worker 的控制在真正 Complete callback
owner 断言处失败。并行开发导致整树 byte-freeze 末门失败的记录保留，已重新核对
八个实际展开 harness SHA 与当前一致，但它仍不是正式同源验收。核心九项开发控制
另行完成；正式必须冻结后统一重跑保留九项 ss 加核心九项、Service 八项，共26项。
分片开发对照首轮严格编译0、业务101，但实际仍为 Err(Packet(Fragment))：控制声明
只摘上层 fragmented 与 direct ip，遗漏原 filter::frame 内复用的 wire::ip 拒绝门。
生产路径正确；只修控制声明，摘相同底层 fragmented 门并保留其他 IPv4/filter/local
校验，不改测试期望或放宽生产。首轮原件保留，修后控制仍须严格编译和指定断言复验。
修后 fragment/local/full-interface 三项均严格编译0、指定101且双侧断言命中，
core开发累计9/9成立；跨开发快照不充作正式同源26项，生产与断言未降级。

开发 INTx 来宾实际 kernel33，18个74B帧、creator/dup/inherited/creator-exit、原读者
信用耗尽 Wait 与同帧 Retry、实际 callback owner/费用、孤儿原 Runtime reap 通过。
首个独立 wire 判据把正常请求 DF=0x4000 误判为分片；仅按原 wire 格式修判据，
保留原件后重放通过，生产 fragment 拒绝门没有放宽。独立 wire 六项内存篡改均拒绝，
包括完整 actual owner 代际、实际费用、Wait、reap 和 backend 原帧。MSI-X 与两项
源码摘门来宾仍在开发检查，不借开发结果认领正式十次矩阵。

源码摘门在 target 内 source_copy，仅改生产选择或实际收费门；最终 guest 产物须
位于候选树内部以满足原 DHCP metadata 路径门，Cargo/Zig 仍只复用既有 D 盘
network-guest-build-cache。保留原链接、14对象、comment metadata 与16KiB ELF门；
重放只显式重定位候选相对 artifact 路径，不放宽原路径与链接等价校验。
独立审查后补齐 Echo 正反例的工具来源门：限定既有 platform Zig/QEMU 实际路径，
每个反例工具须与顶层一致；真实开发回执的六项内存工具篡改均按指定门拒绝。
正式回执保留原20项破坏控制并增加这六项，共26项；Echo README也纳入源码冻结。

正式冻结目标为 target/network-echo-rx-mainline-2026-12-05-r1，顺序为
check/freeze/native/controls/guest/aggregate，再由独立进程 verify。原1154测试须
逐身份保留；三组 no_std、15组C、46项C控制、严格Clippy、格式/diff、十次真实
启动、源码ZIP往返、全artifact与回执破坏门全部适用。原ping四次均是独立新盘，
不能把 ordinal1 叫暖启动；Echo四正例才是各配置 cold/warm。

其他会话11份Shell SHA原样保护；未正式通过前不提交或合main。三个旧残留目录
已重新核对无src/.git且不在Git worktree登记，仍按用户确认规则保留，删除0。
Windows网络配置修改0；新fixture仅127.0.0.1，原ping仅QEMU内部网关，公网验收0。
本批不证明所有ICMP、IPv6 Echo、分片归属、NIC多队列、网络SMP或整个网络完成。

## 2026-12-05：受权 IPv4 ss -tun 正式验收与独立复验通过

本条与唯一正式回执改判 docs/network.md 顶部的开发中冻结契约，不回写该冻结输入。
正式回执 docs/network-cli-socket-diagnostic-mainline-acceptance-2026-12-05.json，状态
milestone_passed，SHA256 98904d094d2fb6137a69d6f5dd90d65e05709f3429ddb997182c477b30555bee。
另进程 verify 真实 exit0：CLI_SOCKET_DIAGNOSTIC_VERIFY_OK shared=1154 boots=6 controls=24；
verification.json 状态 independent_replay_passed，SHA256 89a64053e29191bf688882ce114a5780f93ed6f58644e516adb0ae55ce2af479。

真实原生逐身份保留1128并新增26，共1154通过；3个no_std、15组C、46项严格编译后指定C失败、
严格Clippy/局部格式/diff通过。9项Rust必要性控制均严格编译0、指定exact业务101；不得把
编译失败或历史结果算控制通过。六次真实来宾均完整kernel33：allow/INTx与allow/块设备MSI-X
各冷暖，query-only及diag-only各一次。前者真实DNS/TCP和ss两行tuple与独立wire相符，
父close后两行消失；query-only真实网络成功而ss精确Permission/exit1；diag-only的socket
open和op7均Permission，ss仅表头成功，实际NIC TX/RX均0。MSI-X配置实际fxsave-sse与RDSEED
门通过，只证明原块设备共存，不认领NIC MSI-X。只读查询不消费payload或驱动DNS退休协调。

唯一正式输出根 target/network-cli-socket-diagnostic-mainline-2026-12-05-r3；995文件源码冻结
SHA256 23d1fdec41b51e7639cbbedfcd920ea89c24f4f11f243519e86d5661ed3deba2，ZIP 3254928B，
SHA256 d470cb63b14787eb6a3cb61c2b88a62583046bee4f726e1861f13c479c6a1f2f。377项artifact manifest、源码ZIP
逐成员原字节、原31/32成员及1MiB/每ELF16KiB镜像界限、原固定NSS字节/权限、HTTP构建
profile、DHCP原14对象及链接等价证明均独立核验；24项回执破坏均指定拒绝。

重放入口（先恢复本批冻结源码）：python -X utf8 -B -u tools/network/cli_socket_diagnostic_mainline.py
--stage verify --output target/network-cli-socket-diagnostic-mainline-2026-12-05-r3
--receipt docs/network-cli-socket-diagnostic-mainline-acceptance-2026-12-05.json。
本批逐文件清单、独立Git index补丁往返及提交/main/双远端交付，以
target/network-cli-socket-diagnostic-final-review-r3/review.json和delivery.json实际终态为准，
不提前认领尚未执行的Git动作。11份其他会话Shell文件原SHA保护、不进入网络提交。

旧三个残留目录按用户清单确认规则保留，删除0。仅从旧nss树按原SHA恢复两份历史原件至D盘
原相对target路径，共391013B；逐字节往返记录在同final-review目录的
historical-artifact-restoration.json，不冒称完整历史可重放。另一份历史DHCP查询回执在
三个旧根的精确位置未找到，缺失单独保留，不借本批ss结果补认。仅127.0.0.1 QEMU私有
Ethernet fixture，www.baidu.com只映射私有地址，非公网验收；Windows网络配置修改0、
公网验收连接0。复用既有D盘缓存及原整合分支，无新增worktree/分支/缓存根。
本批仅数值IPv4 connected UDP4/active TCP4诊断，不证明IPv6/listener/PID/队列统计/抓包、
完整ss、TLS/HTTPS或完整网络；下一项继续Echo RX归属/实际收费，其余覆盖矩阵缺口仍active。

## 2026-12-05：ss 第二轮暴露 CPU 夹具错误和回执身份漏门

r2 native 正式阶段真实 exit0，1154/3no_std/15C/46C 均通过；allow/INTx 冷暖两次 kernel33，
检查点分别保存成功。MSI-X/core2duo 冷启动真实 kernel35，原 UART 为
NETWORK_STARTUP_REFUSED trusted_entropy=Unsupported，guest session71962 终态 exit1。
原 Probe::open 和 cpu::trusted_network_seed 的 RDSEED 拒绝正确；仅修验收 CPU 为
core2duo,+rdseed，仍要求实际 fxsave-sse 和可信硬件种子见证，不放宽生产门或预期退出。
独立只读 agent 对真实 r2 冷暖原件做纯内存篡改，证明原 UART 清单删项、执行根、缓存根和
缓存环境可在旧 group_guard 被接受；现改为分别对当前原构建器清单、ROOT、checked_cache 和
cache_environment 独立核对，并加指定拒绝控制；固定 NSS 的字节和权限也对原 FIXED_NSS 核对。
原 builder 已产生的 fixed/DHCP HTTP 两份严格 profile，以及 DHCP comment metadata 的
原/最终 link、14 个 object、脚本及 ALLOC/PHDR/入口/load 字节等价证明均保存并复用原门重审。
前两轮原件全部保留，新正式输出为 target/network-cli-socket-diagnostic-mainline-2026-12-05-r3，
重新冻结并完整 native/controls/六来宾，不复用 r2 结果。独立 verify 和 Git 交付仍待完成。

## 2026-12-05：ss 正式首轮检查点失败，修复保存路径后重新冻结

r1 的 native/native.json 实读为 native_development_passed：1154 项共享测试、3 个 no_std、
15 组 C 正例和 46 项 C 必要性控制；它不是整个里程碑通过。guest/progress.json 仅记首个
启动，第二次 allow/INTx 的原始观察虽已生成，但 guest.json 和 controls.json 均不存在。
根因已用实际 guest.save 绑定复现：config_ring3_acceptance.save 使用独占创建，相同
progress.json 第二次保存抛 FileExistsError，首份字节保持；不是 TCP 或 ss 输出业务失败。
仅把 guest 的检查点改成 progress-{mode}-{irq}-{boot}.json；mainline.save 原有覆盖语义
不变。r1 全部原件保留，正式改用全新 target/network-cli-socket-diagnostic-mainline-2026-12-05-r2，
从 freeze 重跑 native、9 Rust 控制和全部六次来宾，再 aggregate、独立 verify、逐文件审查交付。
旧三个残留目录尚未获本次清单确认，删除 0；11 份其他会话 Shell 原字节保护继续有效，
不修改 Windows 网络配置、不新增公网连接、分支、worktree 或缓存根。

## 2026-12-05：进入有限受权 IPv4 ss -tun 正式验收准备

前批def5f5cd3ef633b99314d5b6ba2c4f93d4591707已完成单提交、main快进及两远端main实核。
本批生产补丁已应用，当前仍开发中；唯一范围和六boot契约见docs/network.md顶部。
复用原整合分支、主工程和既有D盘缓存，三agent分别负责Rust、C/镜像及fixture/正式工具。
C原生2006断言及真实helper/用户镜像构建通过属于开发证据，不能替代六次Ring3正式验收。
第12 C摘门原预设marker被更早usage输出失败门截获，原结果保留；读真实测试顺序后仅
修正精确预期，不修改生产/测试/阈值，不能把首次判据不符抹成首次即全过。
Rust开发严格1154及3no_std通过后Clippy发现测试fixture重复加载；原失败保留，修根因后
仍须完整同源正式构建、必要性控制、六boots、aggregate及另进程verify，当前没有正式回执。
其他会话11份Shell改动保护；Windows网络配置修改0，公网验收连接0。完整网络goal仍active。
后续开发结果：修正共享测试fixture后r4的1154、3no_std与严格Clippy均通过，9项本批Rust
摘门均严格编译0后指定业务101。工具开发r1在VM前被独立PIE的DT_NEEDED门正确拒绝，
原因是枚举混入原共享库，保留wrapper-failure原件；修正应点名独立可执行镜像而非放宽
ELF门。来宾错误退出须保存原完整result再传播原异常，纯内存包装测试不能计为真实VM。
开发来宾r2真实kernel35：fixture先将TCP SYN交给只接受UDP的解析器，真实UDP成功而TCP未回包；
修正协议分发顺序并加入纯内存完整TCP握手/GET/X控制，未放宽原协议或内核门。r3真实kernel33
及18.61秒退出，但helper219且缺CLOSED_END/DONE，仍由独立wire门拒绝；UDP/TCP往返、
首个ss真实两行和父close后snapshot0已观察到，不能据此认领整批通过。r3完整UART/raw及
独立backend/events均留在ss-tools-allow-r3；helper随后新增失败phase/call/有符号result见证，
用于区分第二次spawn与wait的具体错误，未把219或缺DONE改判为成功。正式工具审查另发现
缺失原严格Cargo构建/Clippy完整命令门，已补门及八项命令变异独立复验；正式回执破坏控制
仍待正式阶段。r4真实kernel33/15.375秒，精确记录首次LIVE的spawn返回-11，helper215，
仍拒绝为未通过。读取原spawn_path确认原EXEC_SET_BYTES准入Wait在分配Pid前返回Again；
helper仅对该合法Again沿同一1200tick绝对截止yield后重试，不改原Runtime、预算、容量
或永久错误门；首次和第二次spawn共用同一处理，不叠第二个局部补丁。以上仅开发证据，正式六次来宾及独立复验
仍未完成。r5修后单次allow/INTx/cold开发来宾runner0、kernel33/12.625秒，真实live两行、
close后仅表头、两子进程status0、DONE及Shell status0和原完整门通过；这一次仅开发验证，
不计入正式六次。各开发目录均在target/network-cli-dns-entropy-development-2026-12-05-r1/fin-draft-runtime。
账本修订：独立复核原accept6/peer6后，更正前批接续记录中误写的Established-only，
实际原门为Established/CloseWait；不改变生产门或扩大该批reader范围。


## 2026-12-05：TCP6 FinWait1/ACK 与 FinWait2/data 的 reader 归属正式验收通过

本条及唯一正式回执改判 docs/network.md 顶部冻结契约的待验收状态，不回写冻结输入。
提交、main快进和双远端核对以本批delivery.json实际输出为准，不把本批外推为整个网络完成。
正式回执 docs/network-tcp6-finwait-rx-mainline-acceptance-2026-12-05.json，SHA256
be4722685dcadb752958e63287f8fc11b88b4d0cb7d9658b76530580a9f94c5c；aggregate真实exit0。
独立记录 target/network-tcp6-finwait-rx-mainline-2026-12-05-r1/verification.json，SHA256
ae4e14e60ac997a889d06241cb07eec3d750bd22b95a5bc13b853ff2d23d4372。
独立verify CLI真实exit0、318.516秒、21项回执破坏逐一指定拒绝；原包装exit1因target-only
引用函数拒绝docs回执，恢复包装exit0。三项退出及原终端溯源分别保留，没有重跑CLI。
原before局部散列未持久化；记录before/after明确是恢复阶段实读并对冻结值，不冒称原包装快照。

可重放入口（先恢复本批冻结源码）：python -X utf8 -B -u tools/network/tcp6_finwait_mainline.py
--stage verify --output target/network-tcp6-finwait-rx-mainline-2026-12-05-r1
--receipt docs/network-tcp6-finwait-rx-mainline-acceptance-2026-12-05.json。

仅实际FinWait1的空payload、低12位精确0x010 ACK，及实际FinWait2的非空payload、低12位
0x010/0x018 data进入原reader收费。原Pool state与完整读者/对象独立观测；旧accept6/peer6
仍保留Established/CloseWait门。FinWait1/data、FinWait2/纯ACK、两状态FIN、RST、其余flags/NS/保留位、
其他状态/歧义/撤权/旧身份及extension/fragment仍worker。Reset、超时、ClosedUnconfirmed未放宽。

fresh native逐名保留原1115并新增13，共1128通过；3个no_std、14组C、34项严格编译后指定C
失败、严格Clippy/局部格式/diff通过；25项Rust摘门均严格编译0后指定101。正式16组24次：
新半关闭inherited/creator、原FIN inherited/creator、原TCP6/TCP4/UDP6/UDP4各冷暖，16次完整
kernel33；data/ack、FIN preview/charge和新FW1/FW2 preview/charge八反例各指定kernel35。
逐帧独立重建tuple/state、reader收费、Wait/Retry保持/单次费用、尾3B/全流、双EOF/双FIN/最终ACK。

976份源冻结SHA256 b54b1c87b7e723a18dd638fcc82bb2a333a22708b3b9e23a3ec7bef336817963；
ZIP3192189B，SHA256 8b6e55a2026eff771b19ca1b1e5735dd5981987d46208da4a560c999bfbd7038。
恢复封装前后source/ZIP/receipt、7141项manifest及11份其他会话Shell实读无漂移；ZIP逐成员
原字节往返通过，不冒称完整relocated replay。独立复验新增VM/构建0。

唯一正式输出根 target/network-tcp6-finwait-rx-mainline-2026-12-05-r1；仅127.0.0.1 QEMU私有
Ethernet fixture，公网验收连接0、Windows网络配置修改0，复用原D盘network-guest-build-cache。
无新增分支/worktree/缓存根；旧三个残留目录保持既有策略拒绝及原件边界，删除0、释放0B。
完整网络goal仍active，后续受权ss诊断；其他TCP状态/Echo/分片归属、多队列/SMP、TLS/HTTPS
及其余覆盖矩阵继续未完成。

## 2026-12-05：TCP6 Established 首个纯 FIN+ACK 的 reader 归属正式验收通过

继续复用 codex/network-tcp-attachment-controls-integrated 和 D 盘主工作区，未新增分支、
worktree 或构建缓存根。本条及唯一正式回执改判 docs/network.md 顶部冻结契约的待验收
状态，不回写冻结输入，也不把这一批外推为整个网络完成。

唯一正式回执为 [network-tcp6-fin-rx-mainline-acceptance-2026-12-05.json](network-tcp6-fin-rx-mainline-acceptance-2026-12-05.json)，
SHA256 38dd4c858bee1ec0a03cd5eadf29de9b6e13b98459f65d20cd1ca97ffdcfd0de。
aggregate 与另一 agent 另进程 verify 均真实退出 0，汇总输出为
TCP6_FIN_MAINLINE_RECEIPT_OK shared=1115 retained=1096 added=19 guest_boots=16 success=12 designated_failures=4 fresh_boots=0 windows_network_changes=0。
独立记录 target/network-tcp6-fin-rx-mainline-2026-12-05-r2/verification.json，
SHA256 1b4a04dc0dbe54f36e2bb4a309882d70ea2ae45d4a5b16888de3510d619c28c2。
可重放命令：python -X utf8 -B -u tools/network/tcp6_fin_mainline.py --stage verify --output target/network-tcp6-fin-rx-mainline-2026-12-05-r2 --receipt docs/network-tcp6-fin-rx-mainline-acceptance-2026-12-05.json。

仅唯一 active Established TCP6 channel、空 payload、TCP 低12位精确0x0011纳入原reader
归属。data+FIN、混合flags/NS/保留位、CloseWait重复FIN、其他状态、listener/pending/RST、
歧义、撤权、旧身份/epoch/address和extension/fragment仍走worker。preview只读，复用原
Runtime/IoShaper整帧准入；Wait保持预算、状态及NIC原帧，Retry只收费一次。新增observer
仅在原service_io Complete回报实际完整IoOwner/charged，Wait/Denied/preflight不回调。

fresh native逐名保留1096并精确新增19，共1115通过；3个no_std、14组C及34项严格编译后
指定C失败、严格Clippy/格式/diff均通过；22项Rust摘门均先严格编译0，再命中指定业务断言。
来宾16次：FIN inherited/creator各冷暖两次、原TCP6/TCP4/UDP6/UDP4各冷暖两次，共12次
kernel33；原data/ack及新FIN preview/charge四个必要性对照各指定kernel35。

逐帧独立重建双向流、checksum/tuple、reader实际收费、Wait/Retry保持与单次计费，接收侧
末3B先保留未读；首closer严格等FinAcknowledged再IPC readiness，真实读尾/memcmp核全流，
receive0证明EOF，双FIN及最终反向ACK完整。charge反例打印实际worker IoOwner整帧74B，
在RX/poll/EOF前仅指定MUST_WAIT失败；未用data先失败冒充FIN对照。Reset、timeout与
ClosedUnconfirmed语义未放宽；blocking IPC/fin_confirmed依赖原runner全局180s watchdog。

r1因fin6_tests.rs常量运行期断言被严格Clippy拒绝，已保留abandoned.json；修复仅改为
编译期const断言，未移除或放宽容量门。r2重新冻结并fresh重跑全阶段，未借r1成功记录。
970份原字节源码SHA256 e19e7e59bc7bbbbba7feb532f303b1e6fda85ff2773c85c4b09002d690a274f1；
frozen-sources.zip为3141527B，SHA256 b07def75e97b4756b2363180b250d2e2bbd4b57d6ab26ce8c5d49efc38292ff0。
逐成员原字节往返通过；独立复验前后970源码/ZIP、正式回执、3720项产物manifest及11份
其他会话Shell逐字节零漂移；15项正式回执破坏拒绝通过，独立重放新增VM启动0。
逐文件生产/测试/工具审查及本地引用存在性均通过，不将源码ZIP冒称完整relocated replay。

证据根 target/network-tcp6-fin-rx-mainline-2026-12-05-r2；仅127.0.0.1 QEMU私有Ethernet
fixture，公网验收连接0、Windows网络配置修改0，仅既有D盘network-guest-build-cache。
不证明TCP其他状态/Echo/分片归属、多队列/SMP、公网IPv6、TLS/HTTPS或整个网络完成。
提交、main快进及双远端实核以本批delivery.json为准。旧三个残留目录继续保留前述策略
拒绝及原件边界，本批删除0、释放0B；完整网络goal仍active，下一批接续半关闭接收归属。


## 2026-12-05：公共 getent/curl DNS 事务 ID 受权熵接线正式验收通过

继续复用 codex/network-tcp-attachment-controls-integrated 和 D 盘主工作区，未新增分支、
worktree 或构建缓存根。本条及唯一正式回执改判 docs/network.md 顶部本批冻结契约的
待验收状态，不回写冻结输入，也不把这一批外推为整个网络完成。

唯一正式回执为 [network-cli-dns-entropy-mainline-acceptance-2026-12-05.json](network-cli-dns-entropy-mainline-acceptance-2026-12-05.json)，
SHA256 152d560c57b1e77dfb98582b6b1917ff5ed40cacd99ce409aa0b07aff3242e3f。
aggregate 与另一 agent 另进程 verify 均实际退出 0，完整输出为
CLI_DNS_ENTROPY_MAINLINE_OK shared=1096 retained=1094 added=2 guest_boots=17 network=13 entropy=4 fresh_boots=0 windows_network_changes=0。
独立记录 target/network-cli-dns-entropy-mainline-2026-12-05-r2/verification.json，
SHA256 4273881ce1ff542ebdfc22623822f44372dd99c5b8a6bdeb06c9104083562954。

公共 dispatcher 到 fixed/DHCP helper 的实际 DNS 分支均经 syscall50 请求完整16B ERS1
种子，完整校验后才取首两字节 LE16；0和重复ID合法。literal/hosts零seed，完整VFS
load先行；mode0000先拒权。时钟/PID nonce已删除，seed失败无回退，AGAIN和成功返回
均检查原绝对deadline。原显式nonce SDK、固定UDP53000、原Runtime/IoShaper、pin/usercopy
和304B最坏准入保持，不证明随机源端口或完整抗DNS伪造。

fresh native保留原1094精确身份并新增spawn/exec熵能力两项，共1096通过；3个no_std、
14组C（含原11组及SDK37）、34项严格编译后指定C失败（原25+新9）、严格Clippy、格式
和差异检查通过。此批未重跑上一批15个Rust摘门，不将历史控制混计为本批执行。
独立生产/工具逐文件审查、另进程native重放、selector完整内核门及selected真实query
nonce核对均无阻断，详见 target/network-cli-dns-entropy-development-2026-12-05-r1 下
五份 review JSON。仅替换旧nonce仍读取seed的隔离变体已编译0/运行1指定失败，属于
补充开发证据；正式C控制数仍为34，不加算为35。

网络13次真实boot：fixed/DHCP各approved冷暖两次及denied/unapproved/unsupported/partial
各一次，另fixed VFS mode0000一次。全13次完整kernel33，四次approved每次DNS2/HTTP1，
seed与query ID独立逐帧绑定，HTTP及双FIN/反向ACK完整；其余全boot DNS0/HTTP0。
每次均独立受权UDP echo两轮、真实close及完整资源回收，两个approved warm的before
逐字节等于对应cold.after；四次approved三段管道及输入输出重定向均通过。
VFS四命令均error10/status1且seed0；partial仅取到一个真实word，完整16B原子失败，
未发布部分nonce，DNS/HTTP各等满原8000ticks。另fresh重跑原独立entropy四种场景，
approved/unapproved/真实CPUID禁RDSEED/partial全部kernel33，均-net none，合计17次。

重放保留每网络boot37项完整内核破坏控制（合481）、6项raw控制、wire合90项；fixture14、
guest receipt13、原entropy11及正式外层16项回执拒绝均通过。r1在第七次DHCP启动后因
工具误用fixed完整PASS名单中止，原启动kernel33不等于该阶段通过；r1保留
abandoned_not_delivered。r2按selector恢复各自原完整身份门后重新冻结并fresh重跑全部
阶段，未借用r1成功记录，也未放宽37项内核门或生产超时。

966份原字节源码共11153965B，SHA256 471bd41abe21b8e65117dd9f6ac3c9ad27711d19eaed96c8ae740c9f5c464a7a；
frozen-sources.zip共3105387B，SHA256 e0fd653d1da703305498cbae7b039ac67f697f407dc80b5126e99db8e4a74c9c。
逐成员原字节往返通过；另进程复验前后源码、ZIP、11份Shell、正式回执及858份/
574561409B完整产物manifest零漂移。不把源码ZIP冒称完整relocated replay。
DHCP helper保留严格编译和原ALLOC/PHDR/入口/LOAD全部属性及字节，只在第二次链接
删非装载.comment及section元数据，16576B降为16296B；原ELF≤16384、归档容量及W^X门
均保持，正式来宾执行的是逐字节装载等价的最终ELF。

共享平台CPU provider保留显式批准和无替代源；QEMU证据不证明物理熵强度或通用CSPRNG。
网络Shell UART读写合为object3 duplex token，加entropy仍常驻两槽，八槽上限不变；
显式继承stdout的子程序同时获得该UART读权。result/http不传entropy环境数据，generic
exec仍可能保留原capability，均不冒称已做缩权或撤权。

证据根 target/network-cli-dns-entropy-mainline-2026-12-05-r2；网络仅127.0.0.1 QEMU私有
Ethernet fixture，公网验收连接0、Windows网络配置修改0，仅既有D盘network-guest-build-cache。
不证明公网DNS、TLS/HTTPS、DNSSEC、DHCP全生命周期重跑/NSS自动发布、网络SMP/多队列
及其余覆盖矩阵。提交、main快进和双远端实核以本批delivery.json为准；旧三个残留目录
继续保留前述策略拒绝及原件边界，本批删除0、释放0B，完整网络goal仍active。


## 2026-12-05：旧网络候选的公共 CLI VFS 拒权与独立 UDP 共存正式验收通过

从旧 network-nss-mainline / DNS 分支审计收取最后一项真实组合验收，继续复用
codex/network-tcp-attachment-controls-integrated 及 D 盘主工作区，未新增分支或工作树。
网络生产代码和旧验收 schema 均不改；本条及唯一正式回执改判 docs/network.md 顶部本批
冻结契约的待验收状态，不把结果回写冻结输入。

唯一正式回执为 [network-cli-vfs-denied-mainline-acceptance-2026-12-05.json](network-cli-vfs-denied-mainline-acceptance-2026-12-05.json)，
SHA256 121d0128b4a108d6d9cddda667b86097d22e75182a57a6e670d436ea3eeb9995。
aggregate 与另一 agent 另进程 verify 均实际退出 0，完整输出为
CLI_VFS_MAINLINE_RECEIPT_OK shared=1094 retained=1094 added=0 guest_boots=5 kernel33=4 kernel35=1 vfs_predicate_failures=1 fresh_boots=0 windows_network_changes=0。
独立记录 target/network-cli-vfs-denied-mainline-2026-12-05-r1/verification.json，
SHA256 ed9d4b9e190f8e341b7bdaeab3dae692928172d17fd245e0f741eadd24b22879。

本批 fresh 重跑 1094 个精确测试身份，retained1094/added0、3 个 no_std、11 组 C、
25 项严格编译后指定业务失败、严格 Clippy/格式/差异检查通过。原 producer 的 1069+25
仅为历史来源，不冒充本批新增；本批未重跑上一批 15 个 Rust 摘门。全批五次 boot：
原 rootdot254 fixed 成功及缺 selector 指定 EXTERNAL_NETWORK_REAL_WIRE/kernel35 各一次，
VFS cold/warm/restored 三次均先完整 kernel33。合计四次 kernel33、一次原 selector35；
restored 的命名 VFS 业务失败另计，不能重复相加成第二次内核失败。

cold/warm 只把 resolv.conf mode 设为 0000，三条公共 getent/curl 每次都精确
net: dns error=10/status1，完整 boot 无 DNS/TCP。独立 echo 复用原 UDP53000→53 授权，
恰两轮全 P×160，逐字接收及真实 close0/status0；每帧 202B，各方向独立 UDP404B，
加 ARP 后 TX/RX 各464B，原 tx>240/rx>240 门保持。同盘 DATA_CREATED→DATA_RETAINED、
warm.before=cold.after。仅恢复0444后，三条 CLI 真成功、私有 DNS1/HTTP1、完整双 FIN
及反向 ACK、两轮 echo 与完整内核回收先通过，最后仅 VFS_DENIED_EXPECTATION 失败。
原29成员保留为30≤32，echo ELF4256B≤16384；原权限、W^X、归档容量等门均不放宽。

外层954份原字节源码 SHA256 ef3cdaafdacce285418ef8e153d9af8fe2ac8553bf6c19d7b6b1943d6a60b6a8；
guest 较窄的953项仅少 src/network_runtime/sockets/tcp_rx/README.md，同源子集逐项核对，不是漂移。
frozen-sources.zip SHA256 ca877d4c5a9f3145705033fafa6636c7280640beb7e31b2ae877cd835a68f1a0，
逐成员原字节往返通过；独立复验前后954源码、ZIP、11份其他会话 Shell、正式回执
及196份/303628310B完整产物 manifest 零漂移。外层13、fixed15、guest15项回执控制、
fixture13；三次VFS boot各8项原始、29项内核，wire分别8/8/13项控制均重放通过。

证据根 target/network-cli-vfs-denied-mainline-2026-12-05-r1；仅127.0.0.1 QEMU私有
Ethernet fixture，公网验收连接0、Windows网络配置修改0；只用既有D盘
network-guest-build-cache。本批不证明公网/TLS、DHCP生命周期重跑、NSS自动发布、
精确TaskKey或整个网络完成。正式提交/main快进/双远端实核以本批delivery.json为准。
三个旧目录的补审入口为 [three-residual-audit/README.md](../target/network-old-candidates-audit-2026-12-05-r1/three-residual-audit/README.md)，
唯一权威 [audit.json](../target/network-three-residuals-closeout-2026-12-05-r1/audit.json)，
SHA256 bc773eb53efab03934984b6d16d81f70914440770003d91a424ebe25dccfbd48。
该补审保持原历史 audit/README/SHA256SUMS 不变。三目录当前均无 src/.git，也不在
Git worktree 登记；不能把残留 target/tests/tools 直接当作三个需要整体合并的活动工作树。
旧四分支逐路径审计未发现待回移的独有生产函数，不等于四条历史已整体合并；
最后公共CLI组合由本批正式回执补齐。

完整元数据为117973普通文件/22898875208逻辑字节，长路径补录后0读错，1个reparse
未进入。对216份JSON及57份旧源码候选，分别复用5/12份D或ZIP原件、新保全211/45份，
合计255个唯一新对象/42010364B。原件映射为source-evidence/index.json，
SHA256 9bbfc569b05e50d053ba00be4312a87a8e3caeeabaa123573a22e3a40ca758b1；
主代理另进程逐读273个C原件核SHA，对256条新保全记录逐字节C==D；另运行补审verify，
AUDIT_BINDINGS_AND_REIMPORT_PASSED checksum_files13 external_bindings7 mapped_original_paths273 unique_new_raw_objects255，退出0。

本补审不是69批历史全重放，也不改判14个历史exact-original缺口。JSON引用仅做所检查
路径的存在性核对，不把别名/目录引用误报为产物丢失；完整引用SHA及传递依赖未闭合，
不能推断所有缓存/快照均可丢弃。旧清理原生删除保留Filename too long失败，后续限定路径
PowerShell删除被自动审批blocked by policy拒绝且未执行；本轮未换工具绕过、删除尝试0、
实际释放0B，all_cleanup_complete=false。后续推进覆盖矩阵剩余11类能力时仍须保留此
清理阻塞及原件边界，不冒称三个目录已删除或整个网络完成。

## 2026-12-05：TCP6 Established data/纯 ACK 的 RX reader 归属正式验收通过

继续复用 codex/network-tcp-attachment-controls-integrated 和 D 盘主工作区，未新建分支或工作树。
本条及唯一正式回执改判 docs/network.md 顶部本批冻结契约的待验收状态，不回写冻结输入。
本批仅交付唯一可读 Established TCP6 socket 的整帧 RX wire 费用归属；原 ingest 的授权、
Runtime/IoShaper 预算、TCP 状态接收及 shutdown/EOF/quiescence 语义保持。

唯一正式回执为 [network-tcp6-rx-mainline-acceptance-2026-12-05.json](network-tcp6-rx-mainline-acceptance-2026-12-05.json)，
SHA256 8e511e32b93ccfeec9064f53ddea7c28d0658fd1007dc92398aecc423f7a50c6。
aggregate 与另一 agent 另进程 verify 均实际退出 0，输出
TCP6_RX_MAINLINE_RECEIPT_OK shared=1094 retained=1069 guest_boots=14 success=12 designated_failures=2 fresh_boots=0 windows_network_changes=0。
独立复验记录 target/network-tcp6-rx-mainline-2026-12-05-r6/verification.json，
SHA256 6e2d2c1a416f63f9ca781a077b300959014aac5f8717b3af19fb35024b05af90。
950 份原字节源码 SHA256 b0aa240a881036c581006b25f01fbd13d2408b3abbfc9e1c9e04ffe69d54e06f，
复验前后零漂移；其他会话 11 份 Shell 文件逐 SHA 保护，本批提交不包含它们。

共享测试逐名保留 1069 项并新增 25 项，全部 1094 项实跑通过；3 个 no_std、严格 Clippy、
11 组 C 与 25 项严格编译后指定 C 失败、15 项严格编译后指定 Rust 业务断言失败均通过。
TCP6 RX INTx/max、块设备 MSI-X 共存/core2duo、原 TCP6、TCP4 RX、UDP6 RX、UDP4 RX 六组，
各初启及同盘重启，共 12 次内核退出 33；data dispatch 与 ACK preview 两项必要性反例各
严格构建成功，仅命中 TCP6_RX_INJECTED_MUST_WAIT kind=data/ack，内核退出 35。
独立逐帧重建 checksum/tuple、双向流、纯 ACK 早于 FIN、双 FIN 反向 ACK、Wait/Retry
原帧保持和单次 wire 计费，并重放 11 项正式回执破坏拒绝。21 份网络文件逐文件审查无阻塞。

诊断 r4/r5 均保留 abandoned.json，不能计入 r6：r4 首次 checksum 摘门仍被第二校验门
拒绝，随后控制变体精确同时摘两门；non_exhaustive 字面量编译失败原件保留且不计通过。
r5 TCP4 两次启动虽退出 33，保存时 tuple 经 JSON 变 list 被严格往返门拒绝；修复仅在
guest 保存边界 canonical，通用 save 断言未放宽。r6 全阶段同源重跑，未借 r4/r5 成功组。

证据根 target/network-tcp6-rx-mainline-2026-12-05-r6；frozen-sources.zip 含全部 950 份
原件，逐 SHA 往返验证，ZIP SHA256 4983bd421ee05402ce6a9231084c27d37887f1ff16ab856e0de8849c0fc300b5，
不将该 ZIP 冒称完整 relocated replay。缓存及临时目录仅既有 D 盘 network-guest-build-cache；
本批只有 QEMU 私有网卡 fixture，公网验收连接 0、Windows 网络配置修改 0。
不证明 TCP 其他状态/Echo/分片归属、CPU 成本、多队列/SMP、公网 IPv6、TLS/HTTPS 或整个网络完成。
提交、main 快进、双远端实核和清理终态以本批 delivery.json 为准，完整网络 goal 保持 active。

旧网络候选独立清点入口为 target/network-old-candidates-audit-2026-12-05-r1/README.md；
audit.json SHA256 5d3a26094efe7c5b009a121c0b3482287f6badc3bd04ec7375e4ee282367e3ae。
四条旧分支逐路径审计未发现需要回移的独有生产函数，不等于四条旧历史已整体合并。
剩余公共 CLI VFS 拒权与独立有权 UDP 组合须继续真实验收；69 个历史批未全部重放、
14 项 exact-original 缺口仍保留。C 盘残留删除曾被自动审批 blocked by policy 拒绝，
未绕过重试，不能报告全部清理完成；本批没有可删除的活动网络 Git worktree。

## 2026-12-04：主动用户 Stop 与旧 DNS binding 组合正式验收通过

旧network-nss-cli的唯一未收取组合已完成真实验收，沿用既有整合分支和工作树；生产src未改，
仅扩展五个验收工具的显式active-stop模式。旧三个lease生成源和严格编译命令逐字节/逐项保持。
本条及唯一正式回执改判docs/network.md顶章的验收前开发状态，不把验收结果回写冻结输入。

唯一正式回执为[network-active-stop-mainline-acceptance-2026-12-04.json](network-active-stop-mainline-acceptance-2026-12-04.json)，
SHA256 cb59b8675784b7586bd06f68307798bb7d0179f2f39d2318d3fef1b78f741b5b。
aggregate及另一agent另进程verify均实际退出0，最终输出
DHCP_SHELL_NSS_MAINLINE_RECEIPT_OK guest_boots=9 fresh_boots=0 status=milestone_passed。
941份原字节冻结源码SHA256 a4d16e4b05cb982f863e2030a33f3cba6f6b6c68ab0120bc7c5912c89fe5d18b，
复验前后零漂移。独立复验记录为target/network-active-stop-mainline-r2/independent-verification.json，
SHA256 53de5f9b4379955d15fa72eee6ec4c8b03ba4c082c9a79016a8f6af26224078f。

同源完整重跑1069共享测试、3个no_std、11组C、25项严格编译后指定业务摘门及严格Clippy。
fixed两启动、DHCP七启动均执行，内核退出依次33/35/33/33/33/33/33/33/33；唯一35仍是
fixed缺selector的指定EXTERNAL_NETWORK_REAL_WIRE失败。native/fixed/DHCP/aggregate分别
14/15/29/17项回执破坏拒绝通过。省略实际Stop的来宾对照精确业务220、独立enabled=1、
完整内核33；原selector与窄HTTP权限对照仍为default T1指定209/217，不扩大为raw254注错。

T1/T2/NAK/expiry均先真实reap原netd，再取得Ready ticket和UDP53001 binding、真实用户Stop；
独立Disabled、binding Unavailable(Disabled)/Closed、send=-116、旧ticket reopen=-11、
close后status=-9，两条全新生产getent/curl均status1且仅net: dns error=8，完整关机前零TX。
四组Stop完成/原cap为3131/3596、3012/3482、3224/3693、3022/3500，
lookup原anchor+2100不变，Stop原anchor+2800不滚动延长。32普通文件卷和16384字节ELF门保留。

r1保留失败原件：第三NAK初次派生业务205；真实最小诊断捕获el_spawn=-11，尚未证明内核
具体Again分支。active协调器改用现有仅重试Again的bounded spawn；另外贯通HTTP权限必要性
工具的execution_profile，保留原default范围与217/Permission10门。r2完整重跑全部九boot，
不复用r1通过组。证据根target/network-active-stop-mainline-r2；仅127.0.0.1私有fixture，
公网验收连接0、Windows网络配置修改0，编译缓存/临时目录仅既有D盘network-guest-build-cache。
本项不证明在途TCP用户Stop撤权、NSS文件自动发布、长期独立监督、TLS/HTTPS或整个网络完成。

旧树清理继续逐树保全：RA原生删除返回Directory not empty，stack在显式解决恢复锁后
原生删除返回Filename too long，均不能冒称完整删除。RA后续限定路径PowerShell清理被自动
审批blocked by policy拒绝、未执行，未换工具绕过；不触碰外层marker。完整失败及保全记录
位于target/network-rootdot254-mainline-r2/old-ra-stack-audit。扩大扫描补保全13份历史产物
及3份精确runtime源码；旧EDNS绝对源码路径依赖和17项既有历史缺口单列，不伪称69历史批
均能原命令重放。D盘无.git源码/证据快照正在按原字节迁移，须真实relocated复验后才能删活动树。
Git交付与最终清理终态以target/network-active-stop-mainline-r2/delivery.json为准；主工作区
另一会话11份Shell文件逐SHA保护，本批不包含它们。完整网络goal继续active。

## 2026-12-04：单尾根点 raw254 全链正式验收与构建缓存串用修复

从旧 network-user-dns / 3f0c10abd2bbf913dfa89567af9d0edf16d4b238 收取 raw254 容量边界，
继续复用 network-nss-mainline 和 codex/network-tcp-attachment-controls-integrated，未新增分支或工作树。
raw254 仅允许 canonical253 加一个尾随根点；原始大小写、尾点穿过真实 dispatcher/helper/HTTP worker，
Host 原样保留，DNS 独立 oracle 核对 271 字节 question / 255 字节 QNAME。容量255、NUL254、
canary及x64 sizeof/offsetof均经严格C编译实跑，raw254无尾点/raw255/双尾点仍拒绝且零DNS/TCP。

唯一正式回执为 [network-rootdot254-mainline-acceptance-2026-12-04.json](network-rootdot254-mainline-acceptance-2026-12-04.json)，
SHA256 b389d733ecb5073f29455ae31af92700206286d7194f84098bd45b4c76dae2a1。
正式 aggregate 实际退出0，随后另一 agent 另进程 verify 实际退出0，输出
DHCP_SHELL_NSS_MAINLINE_RECEIPT_OK guest_boots=8 fresh_boots=0 status=milestone_passed。
docs/network.md 顶章保留本批验收前的941份源码冻结门；该章中的开发状态由本条所链唯一正式回执改判，
不能把其后生成的结果再写回冻结输入而冒称零漂移。旧253章节和回执仍只代表各自冻结范围。

原1069个共享测试身份完整保留并实跑，新增Rust测试0；3个no_std、11组C、25项机制摘门、
严格Clippy与差异检查通过。25项均严格编译0后在指定业务断言退出1，不能用编译失败或无关错误代替。
原生14、fixed15、DHCP21及aggregate12项回执破坏拒绝均通过；正式verify再次另进程回放全部三个子回执。

fixed两启动和DHCP六启动均实际执行，共七次完整内核33及一次缺selector指定内核35。
fixed同boot12命令覆盖raw253/raw254、4 DNS、2 HTTP及6项非法输入；DHCP T2从raw253迁移到raw254，
DNS1到DNS2、旧identity stale及6项非法窗口均实核。T1/NAK/expiry、withdrawn零DNS、HTTP双FIN/ACK、
权限/绝对期限和零资源回收门保留。两项default T1必要性仍精确app209/217、kernel33，不能冒称rootdot注错。
八个应用最大16232字节，未提高16384上限。仅127.0.0.1私有fixture，公网验收连接0、Windows网络配置修改0。

证据根 target/network-rootdot254-mainline-r2；native/native.json SHA256
 e81c019afd475997dee8027fe3d9e2b4dce0e013a83cbc6d95d079179706ba62；fixed/acceptance.json
 f47a22cef4d33daf5de190b485fe3059fecaee4057cea4e0603f832f38c405ac；dhcp/acceptance.json
 8b69fecd3983454363d870e525325b85eec81c151946b854aa676c13bf625147。
941份冻结源码SHA256 0c725b869998b791f85a1724d774793de5217ab011ee675dbb93bcc4bbfa23bc，独立逐文件复验零漂移。

r1只作失败诊断：旧SDK实际六行转录原被末行matcher误拒；fixed并行feature构建在Clippy后误复制DHCP ELF。
修正为严格六行matcher及缺行拒绝，跨进程锁覆盖完整build_kernel（用户程序/build/Clippy/copy/objcopy），
Clippy不复制最终产物。锁开发实跑8进程/4场景：互斥、异常释放、有界等待、摘锁业务身份精确失败；
Cargo竞争由模型模拟，不冒称并发真实Cargo验收。r2则完整重跑全部原生和八boot，fixed/DHCP真实内核SHA各自
匹配feature且明确不同，未借用r1通过组件。缓存和编译临时目录仍只用既有D盘network-guest-build-cache。
锁开发回执为 target/network-rootdot254-cachelock-development-r1/development.json，SHA256
72d13f5f50ca46b413273eb75124be576126eb8ac77d97186542612b548e1e39。

本批20份差异逐文件及独立复审通过，另补本记录和正式回执；Git交付实际输出以本批target/delivery.json为准。
主工作区11份其他会话Shell文件逐SHA保护。已Git原生移除network-nss-selected/elara_os（436441490逻辑字节）和
network-dhcp/elara_os（11139201896逻辑字节），登记均消失且旧branch保留；DHCP旧HEAD非main祖先的12提交
与六份139390字节原件精确保全，不能虚称整条历史已合。审查和移除实核分别在r1/cleanup-audit.json、
r1/dhcp-cleanup-audit.json及r2/dhcp-cleanup-result.json。
用户已明确授权验收合入并实核双远端后删除已交付旧树；user-dns的940份历史文件/7fixture/ABI及ZIP逐项回读通过，
删除应在本批双远端实核后执行并记录本批target。旧private完整矩阵未由本批重演；未收完的其他树和stack恢复锁保留。
少量外层空目录/0B marker的Remove-Item被自动审批blocked by policy，未执行且未换工具绕过，不能声称这些也已删除。

下一独有候选为旧network-nss-cli的主动用户EL_DHCP_STOP与Ready UDP binding撤权组合；真实selected前端已由当前链覆盖，
不回移旧布局。先wait/reap netd再Stop以避免Disabled自动START，复用32文件卷原coordinator，原期限不延长。
该候选尚未执行/验收；TLS/HTTPS及覆盖矩阵其余未交付项仍未完成，完整网络goal继续active。

## 2026-12-04：单尾根点 raw253 的 fixed 与 DHCP 全链正式验收通过

从旧 network-user-dns / 3f0c10abd2bbf913dfa89567af9d0edf16d4b238 收取公共 getent/curl
单尾根点能力，raw总长仍限253；原大小写和尾点穿过dispatcher、helper、result与HTTP worker，
DNS完整question独立验证为小写去一个根点，HTTP Host保留原文。raw254全链仍留下一批。

正式回执为 [network-rootdot253-mainline-acceptance-2026-12-04.json](network-rootdot253-mainline-acceptance-2026-12-04.json)，
SHA256 aa45d6d40d1d05d17ced1f683773880ef2dc08c59c4dddc86888550f3189a285。
mainline aggregate实际退出0，随后另进程verify亦退出0，输出
DHCP_SHELL_NSS_MAINLINE_RECEIPT_OK guest_boots=8 fresh_boots=0 status=milestone_passed。
原1069个共享身份全部保留并实跑，新增Rust测试0；3个no_std、8组C、原8加新7项机制摘门、
严格Clippy、13项native和12项aggregate回执破坏拒绝通过。摘门均先严格编译0，再由指定
业务断言退出1；开发native_development_passed未单独充作正式交付。

fixed两启动加DHCP六启动全部完成：fixed正例与T2使用大写raw253长名、完整270字节
question/254字节QNAME及精确HTTP Host，双尾点/raw254的getent与curl各四项均status2、
固定usage且逐窗口零DNS/TCP。DHCP背景67/68帧允许。T1/NAK/expiry、DNS1到DNS2、
旧identity stale、原权限/期限/FIN确认及零资源回收门保留。七次完整内核33，一次fixed
缺selector按原EXTERNAL_NETWORK_REAL_WIRE退出35；两项T1必要性仍为default域名范围，
精确209/217及内核33，不能称为rootdot故障注入。八ELF最大16248字节，未提高16384上限。

证据均在target/network-rootdot253-mainline-r1：native/native.json SHA256
8e20a4a13a36cf44c59fe55f7b88226e9bad5118e2e94707314eaf8f0ae6c035；fixed/acceptance.json
86b13c4c483593805a9a2670505df1eca0dca0f6a8a75f6855a3d8c17b021d25；dhcp/acceptance.json
08d4c6894413b8e03a209fce7e83e276b656aec7be2d01e468fc2fb14a2692be。各自独立复验、聚合
再次回放及最终正式独立复验均0，941项冻结源码前后零漂移，SHA256
2b6bb14e9e5c64e1de4e4d87556e0bd8f7cd591fe7de87a7712d5c9a4ea220e0。

当前整合分支和network-nss-mainline复用，没有新增分支或工作树。15份源码/账本差异
逐文件审查通过；另补本接续记录和正式回执，Git交付实际终态记录在本批target/delivery.json。
主工作区11份Shell文件SHA保持；旧源码树、marker及pycache均保留，清理仍须精确清单获准。
编译缓存与临时目录只用既有D盘network-guest-build-cache，修复继承capture过早创建C盘
compiler-temp的调用根因。八启动仅127.0.0.1私有夹具，公网验收连接0、Windows网络配置
修改0；TLS/HTTPS及网络覆盖矩阵其余未交付项不由本批认领，完整网络目标继续active。

## 2026-12-04：DNS生产入口四种输出状态同源验收通过

从旧network-user-dns / 3f0c10abd2bbf913dfa89567af9d0edf16d4b238收取实际el_main输出场景，
生产C保持不变；完整记录返回80，未终止、短写和溢出返回242。四场景与唯一status242
摘门均直接拼接当前生产入口，故障注入范围为native client stub，不认领Ring3 stdout注故障。

正式回执为 [network-user-nss-status242-acceptance-2026-12-04.json](network-user-nss-status242-acceptance-2026-12-04.json)，
SHA256 d731cfd08976da2fbcc7c3795c3b33bbc2a226cf17d8cb4dc451d668cb6a3470。
fresh target/network-nss-status242-r4的完整--full命令实际退出0，随后另进程--receipt
独立复验亦退出0，输出 USER_NSS_INTEGRATION_RECEIPT_OK native=42 records=9 entry=4
controls=8+1+1 recorded_boots=4 fresh_boots=0。原NSS42/8、完整记录9/1保留，新增入口4/1；
十项必要性控制均先严格编译0，再在指定业务断言退出1。20项内存回执破坏被指定门拒绝。

configured及permission-denied各冷启和同盘再启，共四次完整Ring3启动均退出33；
原完整内核场景、INTx原始IRQ、精确DNS UDP/TCP、VFS权限、持久化与资源回收门保持。
两ELF实为16192和15888字节，未提高原16384门；仅给既有no-unwind探针添加
-fomit-frame-pointer。源码冻结941项，SHA256 08702f219356514d46088592837221cdedf22a57c7dc25c8c3fec1a19dc681c1，
前后漂移0。原始子回执target/network-nss-status242-r4/intx.json的SHA256
e75245a688ce03e4ce6739869f7f81545b870e649c3e6d5cecd122ababfa233f。

r1真实容量失败、r2四启动通过但历史CRLF身份聚合拒绝，以及r3冻结竞争主动停止均保留，
不算正式交付；本轮唯一正式结果为r4。v3预检保留34项旧历史摘要和两主JSON固定raw摘要，
36份身份中20份原字节一致、16份仅严格可逆Git CRLF检出表示，正文及混合换行不能放过。
独立复验重建源码/stdin/编译argv/真实exe/完整marker和UART唯一loopback端口例外。

编译缓存和临时目录只复用既有D盘network-guest-build-cache；exe、镜像与证据保留在
当前worktree的target。四启动只用私有QEMU hubport，公网验收连接0、Windows网络配置
修改0；shared_tests_rerun=0，不把历史1069或782当本批新跑。完整网络目标继续active。

本批继续复用network-nss-mainline与codex/network-tcp-attachment-controls-integrated，
没有新建分支或worktree。前批TCP attachment已以c67437a88d90ddb6f766a2b0b5c5c3bcce15ef91
快进main并实核双远端。本批六文件交付及Git终态按实际执行另行登记；主工作区11份Shell
文件保持原SHA，旧树/marker/既有pycache均保留。下一批继续收单尾根点，再接raw254全链。

## 2026-12-04：旧 TCP attachment 四项生命周期测试同源验收通过

从 network-ra / d050ba29488306b8cacf681a8ab58c3e91b435ec 仅收取四项独有测试，
保留原九项测试体，生产 Rust 模块不变；未回移旧生产门、可见性或缓存接线。
正式回执为 [network-tcp-attachment-mainline-acceptance-2026-12-04.json](network-tcp-attachment-mainline-acceptance-2026-12-04.json)，
SHA256 a7df4e88eeeb8e245c6007a4beb186a2ebbf00c72cebca967dcec7f9ef386631。

正式命令 tcp_attachment_acceptance.py --out-dir target/network-tcp-attachment-integrated-r1
--write-receipt docs/network-tcp-attachment-mainline-acceptance-2026-12-04.json 实际退出0；
随后另起进程 --verify-receipt 同一回执亦退出0，输出
TCP_ATTACHMENT_RECEIPT_OK shared=1069 attachment=13 controls=12 fresh_builds=0 guest_boots=0。
完整1069个共享身份中保留已提交1065个并精确新增4个；专项13项，12个机制对照均严格
编译成功后仅在指定exact业务断言退出101。三项no_std、Cargo lib的network::455项／
network_runtime::172项／user_runtime::268项、rustfmt、全目标Clippy -D warnings及差异检查通过。
只读复验重建完整及十二个变异harness，核对真实D盘Cargo依赖、产物摘要、命令与身份，
并精确拒绝21种回执破坏；冻结941项源码SHA256
4b4b3849ce1494b2c0b45fc7bbb6df72e7246564f53510621ed740ff71ba18d6，漂移0。

范围只为 native_tcp_attachment_lifecycle_only；旧channel/listener在suspend前已经
release/close，不能称活连接迁移。新VM0、公网连接0、Windows网络配置修改0；
编译及临时缓存只用既有D盘network-guest-build-cache。完整网络目标继续active。

前批DHCP Shell NSS已以 d4624ea11b33727ec7a830534b08bd25e2075ade 快进main并实核双远端，
交付记录 target/network-dhcp-shell-nss-native-r7/delivery.json 已JSON往返验证，SHA256
6184ac38cee02073a28f3e91580f753e1ac590093bcb672433582ccb4a242ee2。
本批继续复用network-nss-mainline及codex/network-tcp-attachment-controls-integrated，
后续旧候选也使用这条整合分支，不再按小项新建分支或工作树。主工作区11份Shell文件
原SHA保持；全部旧树、marker和既有pycache保留，清理仍须精确清单获准。
下一项为旧network-user-dns的实际el_main status242四场景，再接单尾点/raw254全链。
各批Git提交、main及双远端交付以实际Git终态和独立核对为准，不以前置文档认领。

## 2026-12-04：DHCP applied DNS 的真实 Shell NSS 同源验收通过

正式回执为 [network-dhcp-shell-nss-mainline-acceptance-2026-12-04.json](network-dhcp-shell-nss-mainline-acceptance-2026-12-04.json)，SHA256 e7c254b009c1f9e264a37785854e5a12dfb5534ccab3dc4971c71c93e8fd8d63。正式汇总和另起进程独立复验均实际退出0，复验输出 DHCP_SHELL_NSS_MAINLINE_RECEIPT_OK guest_boots=8 fresh_boots=0 status=milestone_passed。

冻结源码941项，SHA256 12e00bc87f374d6983fdbef31191d83a5956c72715741c5d67599a7f2dec226f；保留1065个共享测试身份、3个no_std、7组C原生、8项先严格编译后指定业务失败的机制对照、严格Clippy和11项native回执篡改拒绝。
fixed两启动与DHCP六启动全部完成：T1/T2/NAK/expiry四正例；selector摘门精确209/内核33/零DNS；宽HTTP profile精确Permission10、217/内核33、3DNS且零TCP/HTTP交换。fixed缺selector指定内核35，其余七次完整内核33；两项DHCP反例均通过严格磁盘门、7个内存破坏反例及启动前整盘SHA重建。

原始证据为 target/network-dhcp-shell-nss-native-r7/native.json（b32b3715377b22f7181f3af9ab205a5d7793265be3dee6f3996c894388059a9e）、target/network-dhcp-shell-nss-fixed-r7/acceptance.json（baa3dfaaf7e03639e5f5f8d12e70a2c7dfb441d2ff6008cb95473117f4bbc84f）、target/network-dhcp-shell-nss-r7/acceptance.json（dfdd203a910b724d6ffa7d6c5bd56b1360ffb09e905966c71e3b1f6101b7b28b）；各自另进程复验及汇总再次重放均退出0。
新构建仅用既有D盘网络缓存；八次来宾仅127.0.0.1私有Ethernet夹具，不是百度或YouTube公网验收，Windows网络配置修改0、验收公网连接0。TLS/HTTPS、DNSSEC、NSS自动文件发布、长期监督和租约持久化等仍未由本批交付，完整网络目标继续active。

本批从b9d879f基线在codex/network-dhcp-shell-nss-integrated开发；逐文件清单、Git提交、main与双远端实核结果另记 target/network-dhcp-shell-nss-native-r7/delivery.json，以其实际终态为准，不以本段预先认领Git动作。主工作区11份Shell改动及全部旧网络工作树保留；下批优先收口旧TCP attachment四测试，再补DNS status242及单尾点/raw254候选。

## 2026-12-04：旧网络子agent候选逐文件审计，优先收口现有代码

以已交付主线 `b9d879f4222291ec0696dab3e803946b0a64b36c` 为比较基线，
只读检查18个network目录中的12棵源码树；两轮比较436项提交及工作区候选文件，
不以ahead/behind、HEAD祖先关系或untracked数量推断已交付。未修改、构建或删除旧树。
4个marker-only和2个空目录也保留；其他模块源码与11份Shell改动不在网络提交范围内。

必须继续处理的独有候选：

- `network-ra` 已提交 `d050ba29488306b8cacf681a8ab58c3e91b435ec`：
  `tcp_attachment/tests.rs` 的4项typed attachment/deferred/suspended生命周期测试、
  helper、12项摘门验收器及README。主线生产门已经更强，不回移旧生产模块；
  主线原验收器的pool-identity锚点已与interface_identity调用漂移，须精确修正。
  旧验收器还会创建本地缓存，移植时必须改用既有D盘共享缓存。尚未在新主线验收。
- `network-user-dns` 已提交 `3f0c10abd2bbf913dfa89567af9d0edf16d4b238`：
  `user_dns_records.py` 的4项实际el_main记录输出场景和status242摘门。生产门
  已在主线，应补行为测试及回执字段，不重写生产入口。尚未在新主线验收。
- 同一 `3f0c10a` 的单尾点域名与254字节原始输入支持：涉及arguments缓冲、
  NSS名称容量及14参数/5链路/3摘门。移植必须贯穿当前dispatcher、DHCP和HTTP
  worker及Host字节，保留新HTTP1.1、端口、权限与绝对期限，不能覆盖旧整套CLI。
  当前主线仍拒单尾点，此项尚未交付。
- `network-nss-cli` 的10条独有untracked路径是当前DHCP Shell NSS批的来源；
  当前整合使用分体dispatcher/DHCP/result与固定可信HTTP profile，并非逐文件照搬。
  旧固定seed和单次HTTP内核探针不应覆盖已交付熵与多端口接线。

其余DHCP、RA/SLAAC、Echo、熵、HTTP/TCP端口、selected NSS和EDNS主体
已在主线包含或被较新实现替代；旧宽容FIN/RST oracle与等待客户端D才关闭的
fixture不能接回当前严格优雅关闭链。该审计只定位源码差异，不是新功能验收。

该轮审计时，DHCP整合位于network-nss-mainline源码树的
`codex/network-dhcp-shell-nss-integrated`，审计时HEAD为上述基线。r3的端口范围权限
失败及r4的输入门审查记录见唯一权威[网络账本](network.md)顶部；native通过
不能代替完整正式门。待本批同源native、fixed2与DHCP6启动及独立复验全部通过后，
再单提交、合入main、分别推送和ls-remote核对；旧树一律保留，清理须另交精确清单。

## 2026-12-04：HTTP/1.1 与有界 TCP 源端口同源集成验收通过

当前正式回执为 [network-http-tcp-ports-mainline-acceptance-2026-12-04-r2.json](network-http-tcp-ports-mainline-acceptance-2026-12-04-r2.json)，SHA256 `b7f562c39ac0b2fad9305bd5ff6538d345478d08c23303469f69d73415f1cfb6`。入口 `python -X utf8 -B -u tools/network/http_tcp_ports_mainline.py --verify-receipt docs/network-http-tcp-ports-mainline-acceptance-2026-12-04-r2.json` 已另起进程退出0，输出 `HTTP_TCP_PORTS_MAINLINE_OK shared=1050 retained=1027 shared_controls=16 no_std=3 http_controls=24 http_guest_boots=8 ports_guest_boots=3 same_boot_requests=3 fresh_boots=0 windows_network_changes=0 public_connections=0`。五层回执分别独立重放通过；全部11次完整来宾启动绑定同一冻结源码，同次启动的3次连续请求通过。

当前证据：shared `target/network-http-tcp-shared-r6/acceptance.json` SHA256 `0c7fe62b8f3dc92ec737c46eec756b0f6a3b919145db63cea37aaa6f23fb5af2`；HTTP native `target/network-http11-native-r6/native.json` SHA256 `4e4e35b0bb4c7d624d50ce1a892ab1ef85579c66957474e43043138d0deeb142`；HTTP Ring3 `target/network-http11-ring3-r6/ring3.json` SHA256 `418bbddad418b101af0fa80dde3387ebc0335104ff9530185853b59d25a44f93`；TCP端口 native `target/network-tcp-ports-native-r6/native.json` SHA256 `f9e31acfdedb59e4647ce8c290af82823aa9a4f0c8a80dfa940e73ae2b47f144`；TCP端口 Ring3 `target/network-tcp-ports-ring3-r6/ring3.json` SHA256 `66277b766eeaec4ba8f5b1cf9390bd47ec50adec5c9ed491e98a4d8d8e46225d`。

所有来宾请求使用 QEMU 私有 Ethernet socket backend，fixture 只绑定 `127.0.0.1`，并把 `www.baidu.com` 映射到私有地址 `10.0.2.100`；这不是百度公网验收。Windows 网络配置修改0，公网连接0。FIN 确认必要性变异经严格编译后命中指定业务断言；16项 shared 对照全部通过。

旧汇总回执 `network-http-tcp-ports-mainline-acceptance-2026-12-04.json` 和 r5 原始回执保留为历史记录。最终审查发现 CLI README 的连续请求旧说明与当前能力冲突，修正文档后，独立汇总器正确拒绝了无法绑定当前完整源码快照的 r5 证据；因此生成并独立复验本 r2 回执，r5 不作为当前交付证据。

本回执只证明列明的 HTTP/1.1 与有界源端口能力，不证明公网、TLS/HTTPS、长期端口复用或整个网络子系统完成。逐文件审查、中文提交、合入 `main`、双远端推送及 `git ls-remote` 核对均按项目交付约定记录；清理 `tools/network/__pycache__/` 或已交付 worktree 前须先列清单并等用户确认。

## 2026-12-04：TCP4 DHCP 退休恢复正式同源验收与独立复验通过

正式回执 docs/network-tcp-dhcp-recovery-mainline-acceptance-2026-12-04.json 已实际生成为 milestone_passed。native 原进程退出0，1027项共享测试全通过，原1017身份全部保留、新增10，3个严格no_std、8个严格编译后指定业务失败对照、全目标Clippy和源码一致性均通过。真实来宾4个正例及1个必要性反例全部完成，独立回放检查28项wire、8项构建记录、24项运行观察反例；原21个内核门、应用/Shell精确状态、原netd2300tick和DMA回收均保留。汇总生成及另起进程的 --verify-receipt 两条命令均实际exit0，输出 TCP_DHCP_RECOVERY_MAINLINE_OK shared=1027 retained=1017 added=10 no_std=3 native_controls=8 positive_guest_boots=4 necessary_guest_failures=1 receipt_controls=16 fresh_boots=0 windows_network_changes=0。

最终冻结native889项SHA256为cf34bef62246cdfbf7b083c1f2cdf53c19f96d256b3935f80950d0d0a857e18e；guest885项SHA256为6eb1e80d8508614fc1ac0f543f9af3718a1f1663617d5bd98ecaeec0d45dd223，差集精确仅4个声明README。原始证据位于target/network-tcp-ipv4-retirement-mainline-final-r2及target/network-tcp-recovery-final-r2。本批29文件交付清单、原字节补丁往返、Git提交及两远端实际核对统一登记target/network-tcp-recovery-final-review-r1/delivery.json，以其真实终态为准；不提前认领尚未执行的Git动作。旧候选保全包已逐文件导入验证，待合main且双远端核对后回收旧network-tcp-ipv4-retirement树。当前network-nss-mainline继续复用，保留唯一正式证据；主工作区另11份Shell改动保持原字节。

Windows网络配置修改0；本批只证明私有夹具上的TCP4失址恢复，不新增公网、HTTPS或Ring3 IPv6 sibling证明。完整七项及用户态NET仍active。后续HTTP11/chunked与TCP端口候选仍只是独立开发树结果，须在最新主线完整集成验收后才提交，不因旧开发回执通过就合入。


## 2026-12-04：TCP4 强制失效退休与恢复进入主线同源验收

已交付的netd续期提交为a48b93a242a23375256fc82cba3a54f38c8aad96，main/Gitee/GitHub已核对一致；旧network-netd-renewal树已在保留正式证据包后清理。本次从该基线复用network-nss-mainline工作树的codex/network-tcp-retirement-integrated分支，导入旧TCP候选并保留新主线RX ingress；在限定功能完整并验收前不提交、不合main。

新增Binding4家族代际、原Pool私有退休证明、typed IPv4 backend收尾与原池恢复。开发回归实际1027项通过，逐项保留原1017身份、新增10，3项no_std通过。旧network-only摘门内联缺少现主线ingress_debug_for_test的真实消费者，严格-D warnings拒绝，该次不算必要性通过；已从根上改用原完整shared harness内联，单项ordinary-old-binding严格构建后命中Ok(10)/Err(StaleSocket)指定业务红。正式完整六对照与Clippy须重新冻结执行。逐文件复审又实证旧退休验收2个定位锚不再匹配typed backend/listener IPv4分支；现只修这两处定位，保留原破坏机制和断言，正式native扩为6新加2兼容共8反例。首批4+1真实来宾已完整通过，但最终仍须在这次工具修订后重新冻结全量，首批保留诊断而不借给新快照。

真实Ring3 TCP probe已严格编译通过原16KiB ELF门。首轮NAK同址诊断完整内核exit33、应用219：原TCP ABI是BadHandle，probe误套DNS/UDP的Stale；不改生产门，修probe/wire后重新验收，该轮不算通过。计划四场景NAK/expiry各同址和换址，旧流握手/双向payload后保留原handle，四种旧操作均BadHandle；新流真实双向payload、双向FIN/最终ACK。原deferred Pool只首次附着，后续不重建Service/Runtime/池。第五次只摘DHCP退休后再应用门，必须严格构建后应用206/Shell206而完整内核33。

唯一权威范围仍是[网络总账](network.md)。正式汇总入口[脚本](../tools/network/tcp_dhcp_recovery_mainline.py)逐项核对native和guest完整源码、原始UART/backend字节、实际build/feature、指定反例和回执篡改拒绝，正式回执仅全部通过后生成。新构建继续共用D盘缓存；Windows网络配置修改0。本批不认领公网、HTTPS、真实Ring3 IPv6 sibling、独立服务监督或租约落盘；全七项及用户态NET仍active。


## 2026-12-03：独立 netd 真实租约生命周期五启动、必要性反例与重放通过

同源主线验收已通过：从 `b604332efdadde17bd5269f1ae11c280365fbe77` 冻结当前源码，1017项既有共享测试、3项no_std、严格格式/Clippy和内核构建均通过；4个真实租约生命周期场景及1个Bound Poll必要性对照共5次双核来宾启动通过，独立原始报文、UART、输出回压和回执篡改重放全部通过。正式结果见[当前回执](network-netd-renewal-mainline-acceptance-2026-12-04.json)。之前的独立包五启动记录仍是其基线的历史证据，不替代本次同源验收。


本批位于独立 `network-netd-renewal` worktree，基线 `feb85283b10d85c96fda9adbcf9d597f5ea2070f`。最终命令 `python -X utf8 -B -u tools/network/netd_renewal_acceptance.py --output-dir target/netd-renewal-final-r3 --build-dir target/netd-renewal-dev-r3/guest --necessity-control` 已实际exit0；四个正例T1/T2/NAK/expiry分别15/18/22/22帧，四次完整原双核内核及第五次真实Bound Poll摘门控制均exit33。正例必须实际应用/Shell零退出；摘门仅在target私有netd ELF把Bound Poll换Status，原10秒租约实际到期，应用/Shell精确返回215、原daemon仍按2300tick退出，因此原内核exit33没有掩盖应用失败。

正式[五启动回执](network-netd-renewal-2026-12-03.json)已从target原样发布，状态milestone_passed。`python -X utf8 -B -u tools/network/netd_renewal_evidence.py --receipt target/netd-renewal-final-r3/receipt.json` 已实际exit0，输出 `NETD_RENEWAL_REPLAY_OK boots=5 wire_controls=35 raw_controls=24`。完整21个原scenario身份、IRQ/DMA/上下文/Shell内存/数据卷门、真实ELF和原始UART及独立backend字节均保留；独立导出/重导入结果以本节后续交付记录为准，不能在其命令实际成功前认领。probe ELF16080字节，仍满足原16KiB门。根all-target Clippy、裸机build/Clippy、scoped rustfmt、AST与diffcheck通过；src/tests/tools下__pycache__为0。

导出命令 `python -X utf8 -B -u tools/network/netd_renewal_evidence.py --receipt docs/network-netd-renewal-2026-12-03.json --export target/netd-renewal-final-r3/renewal-evidence.zip --import-dir target/netd-renewal-final-r3/import-check` 已实际exit0。原ROOT与导入新ROOT分别输出同一 `NETD_RENEWAL_REPLAY_OK boots=5 wire_controls=35 raw_controls=24`，随后 `NETD_RENEWAL_EXPORT_OK files=876 bytes=4494378 reimport=True`。ZIP逐文件size/hash往返核对，不把只会读的文档当可恢复证据；正式JSON SHA256为69ed5b6d90b42297b20f3b174650d3cf09ff61e984f36a093950d93476e3af43，832文件冻结源码SHA256为2aeb316c0f90c9e85a02f6ec2f328f638f40661615ffe5c47fbcad1d20960a07。

原r2完整内核虽exit33，但探针并发stdout遇暂时不可写提前返回23，已明确判失败并保留原始观测，没有重跑碰绿。现输出helper保留原raw256字节上限与固定绝对deadline，正短写仅推进已提交偏移，Again睡原tick，失败仍等待daemon收尾。实际源码native646检查和3个先编译后命中业务断言的摘门对照通过；最终expiry真实命中Again1、partial0并正常完成，其他三例Again0，不把模型短写冒充真实短写。

所有流量只在QEMU私有Ethernet socket backend与127.0.0.1夹具间；百度/YouTube均明确回答夹具10.0.2.80，不是公网源站证明，新增公网连接0、Windows网络配置修改0。此里程碑完成受控10/40秒wire租约的T1/T2/NAK/到期与applied-DNS UDP撤销恢复验收。IPv4 TCP旧连接退休、原池同址/换址恢复、独立监督、租约落盘、文件NSS自动发布及长时间常驻仍是独立未验收能力；不以UDP证据冒充TCP。

## 2026-12-03：TCP4/UDP6 RX 同源正式验收通过，进入交付清理

`rx_mainline_integration.py` 的 r3 批次实际终态 exit0，输出
`RX_MAINLINE_OK shared=1017 retained=1002 new=15 successful_boots=10 failure_boots=2 windows_network_changes=0`。
[正式回执](network-rx-mainline-acceptance-2026-12-03.json)为 milestone_passed；
原1002身份全部保留，新增TCP4 13项和UDP6 2项，三个no_std、全目标Clippy、
五个严格编译后的指定原生失败全部通过。五组各两次完整成功启动分别覆盖
新TCP4、新UDP6、原UDP4、原TCP4、原UDP6；另两次硬件摘门为指定失败，
不计为成功启动。独立解码的每启动RX字节为972、1066、636、792、1003，
各自两次一致，实际收费与原始帧对应。源码冻结862文件，SHA256
`17e391bc8595752db6286416e1f5f38506b8db685fddc77f94b6df8f9b79ffaf`。

范围限已建立TCP4合法数据/纯ACK与connected未分片UDP6的精确可读Socket/任务
wire归属；预算Wait不推进协议、不消费原NIC帧，重试只收费一次。
握手、关闭、无读者及歧义等显式保留worker成本；TCP6、Echo、分片重组成本、
网络多队列/SMP及完整自动IPv6生命周期仍未由本批证明，也不是新增公网验收。
完整七项与用户态NET目标仍active。复验入口为
`python -X utf8 -B -u tools/network/rx_mainline_evidence.py --output target/network-rx-mainline-r3 --verify-receipt docs/network-rx-mainline-acceptance-2026-12-03.json`。
本批README同步了主线组合入口；完整能力矩阵中旧TCP/IPv6 RX待接表述按此限定增量修订，
其余未完成范围保留。

源码/工具冻结后另起进程独立复验，随后逐文件精确补丁/ZIP往返、中文单提交、
main快进、Gitee/GitHub分别推送与ls-remote核对，完成后回收
network-tcp-rx-owner、network-udp6-rx-owner、network-rx-combined-mainline三棵旧树。
三树212份必要源码及记录已压为6308269字节并逐字回读通过，归档位于D盘项目
target/worktree-retirement-20261203-r1/rx；实际清理量与远端SHA以最终delivery记录为准。
主工作区其他会话11份Shell dirty使用既有SHA基线保护，绝不混入提交。

修订：上一节ping已完成中文提交`0f667cdf8457f225252c4fdab2840a03471f661b`、
合main、双推和双ls-remote；四棵已交付旧树已移除，C盘实际释放21824790528字节。
其下“进入交付”“尚未删除”等为当时历史状态。下一里程碑先独立集成netd长期续租17文件，
再接IPv4家族退休和独立TCP恢复；不得借用旧/bin/net_renewal五启动证明新/bin/net_tcp_renewal。

验收器修订留痕：r2共享/no_std/Clippy成功后主动终止，未完成来宾；
反例build记录实际没有source字段。r3正例仍严格核对build.source，反例改核对真实
manifest/feature及完整候选源唯一生产门变化，禁止伪填source；两份真实旧schema合同
和十项篡改拒绝先通过后才重新冻结执行r3。所有新构建复用D盘同一共享缓存，
Windows网络配置修改0。

## 2026-12-03：ping完整同源验收通过，进入38文件里程碑交付

session56414实际终态exit0；输出PING_MAINLINE_OK shared=1002 new=9 fresh_boots=4 exchanges=8 windows_network_changes=0。正式回执docs/network-ping-mainline-acceptance-2026-12-03.json为milestone_passed；SDK12、CLI26、4个严格编译后业务失败对照、精确原993加新增9身份、no_std和全目标Clippy通过；允许/拒权各两次完整启动及16种回执篡改门通过。正在另起进程独立复核并完成38文件原字节补丁/ZIP往返；Git提交、合main及双远端核对按实际完成后登记。8次Echo为QEMU私有网关，不外推公网ICMP或DHCP Ring3 ping，完整七项及用户态NET仍active。


## 2026-12-03：背压660c670已双推，接入ping主线增量

背压已中文提交660c670afd905b553075d6562fa907bb3ca543c2、main快进、Gitee/GitHub各实际push成功且两次ls-remote完全同值；9文件补丁/ZIP往返及main另外11个Shell dirty字节保护均通过。实际输出在target/network-backpressure-final-review-r1/delivery.json，993共享及3成功/1指定失败启动只属于该冻结源。

当前codex/network-ping-integrated从660c670接入network-stack冻结ping包的34个源码/工具文件，账本仅追加本次状态；保留原背压和NSS联合存储。新增聚合入口及同源1002/4启动/独立重放后再提交，完整七项目标仍active。正式构建使用现有主机原生缓存与D盘项目target/network-guest-build-cache，来宾最终产物和原始观察仍保留本树target；不再为每个feature复制整棵Cargo缓存。

## 2026-12-03：背压第四轮完整验收通过，进入9文件里程碑交付

session74611 已终态 exit0，输出 BACKPRESSURE_INTEGRATION_OK shared=993 successful_boots=3 failure_boots=1 windows_network_changes=0。正式 docs/network-backpressure-acceptance-2026-12-03.json 已生成；原CLI/NSS 79场景及11反例、selected81/4、EDNS60/33、原布局16392字节容量拒绝、993共享、no_std、严格Clippy全部完成。四次新执行明确为背压指定失败1次与完整成功3次；慢响应按原期限返回28且零部分正文，不称公网或成功下载。正在另起进程独立复验，随后对9文件做精确补丁/ZIP往返与中文提交、main快进及双远端核对；这些Git动作尚未完成前不提前认领。

空间审计已完成24个worktree，逻辑体积155.67GiB；shell-improvements与timekeeping是首批候选19.48GiB。尚未获该清单的删除确认，删除数0；不会清掉未提交网络成果。用户要求优先把可交付里程碑合main双推；续租17文件包已由root独立重放及SHA核对通过，ping主线聚合入口正在target准备。完整七项及用户态NET目标active，Windows网络配置修改0。

## 2026-12-03：背压第三轮四来宾完成，聚合构建元数据门修正后重跑

session79595 已终态 exit1，不再轮询。全部993共享、no_std/Clippy、CLI/selected/EDNS及容量反例实际完成；背压摘门exit35、正例exit33（57次Wait/57次Resumed、status28、零部分正文），selected两次完整exit33。聚合最终读反例build元数据的features字段发生KeyError，未生成正式成功回执。实际反例元数据含原build/Clippy完整命令；现逐条核对唯一 --features=network-shell-probe，保存的两背压来宾回放通过且四种实际feature篡改均拒绝，回放仅允许校验器一项源差异且新启动0。Python编译证据及审计位于target/network-backpressure-audit-fix-r1。第四轮使用target/network-backpressure-mainline-r4及r1/cargo缓存，仍完整执行后再认领；生产代码和原门未变。

## 2026-12-03：背压第二轮通过 CLI/selected 容量与原生，EDNS 反例定位待新源重验

session59940 已终态 exit1，不再轮询。CLI 63+16 场景、11指定反例和原容量门通过，完整 net-cli 为16384；selected81/4通过、ELF16208；换回原NSS存储布局实际严格编译16392并被原16KiB门拒绝。EDNS60/1269正例通过，四个先行反例已为指定业务失败，随后旧位置初始化串定位失效，未编译 dispatch 反例，0来宾，不算通过。已改为直接定位 `.resolve=nss_edns_resolve_for`，摘同一分派、不改OPT业务断言。下一正式命令改用 target/network-backpressure-mainline-r3，Cargo沿用r1/cargo缓存；所有源码再次冻结。

## 2026-12-03：背压首轮受原 ELF 容量门拒绝，修正 NSS 内部存储后准备第二轮

session81091 已终态 exit1，不再轮询。该轮 993/993 共享、no_std、all-target Clippy 实际 exit0；随后完整固定 NSS CLI 为 16392 字节，原 16KiB 门拒绝，0 次来宾，不生成正式成功回执。失败产物保留 `target/network-backpressure-mainline-r1/` 及原 COMMAND_FAILURE_EVIDENCE。

独立 target 候选仅将 NSS 内部 resolver 的 EDNS/selected 参数改为联合存储，原严格编译链接成功并过完整 ELF 审计，字节数16384；现已应用同一修正。新聚合门增加原 CLI/NSS、selected81/4和EDNS原生回归、原 NSS 布局严格编译后超过原容量的指定失败对照。下一命令以 `--output-dir target/network-backpressure-mainline-r2 --cargo-cache target/network-backpressure-mainline-r1/cargo` 重跑同源完整链；复用 Cargo 编译缓存，不能复用旧成功结论。共享及两背压/两 selected 来宾均需新实际输出，源码再次冻结至终态。Windows 网络配置修改0，完整目标 active。

## 2026-12-03：selected NSS 已双推，进入发送背压主线集成

selected NSS 已提交 `aafa1730a7bd3a39ddd0d764049ccdf7946a7388` 并快进 main，Gitee/GitHub 的实际 push 和两次 `git ls-remote` 均完全同值，交付输出位于 `target/network-nss-selected-final-review-r1/delivery.json`；主工作区其他会话 11 个 Shell dirty 文件字节保持。原六启动正式回执属于该冻结源，不借给下一源码。

当前 `codex/network-backpressure-integrated` 干净接入 external 背压三文件包，并新增同源聚合入口及本账本；原包只读复验 exit0，旧分支保持不动。修正原 runner 尾部空白后，以当前源重新验收，入口 `python -X utf8 -B -u tools/network/backpressure_integration.py`。范围为历史满/本轮预算耗尽的保帧等待，不改变容量、期限或收费。全量共享、严格构建、实际摘门与慢响应、两次 selected DHCP 回归、独立回执验证和双推前均不认领交付。

TCP4 RX 冻结包已由 root 独立 verify exit0，等待较新主线集成；UDP6 RX 与 netd 真实续租继续开发。DHCP NAK/expiry 的生产诊断已确认旧 TCP 普通 send 仍接收缓冲、实际出线被 Source 门阻断且同址重获被 `TransportInUse` 拒绝；这是尚未修复的退休/恢复缺口，不称旧连接已复活出线。TCP agent 正在独立树做保留 IPv6 的家族级退休根修。完整七项及用户态 NET 目标保持 active，Windows 网络配置修改0。

## 2026-12-03：selected NSS 六启动及独立回执复验通过，进入里程碑交付

`python -X utf8 -B -u tools/network/nss_selected_integration.py` 已实际 exit0，输出 `NSS_SELECTED_INTEGRATION_OK shared=993 selected=81 controls=4 boots=6 windows_network_changes=0`；正式回执为 `docs/network-nss-selected-acceptance-2026-12-03.json`，状态 `milestone_passed`，829 项执行源身份保持，16 类回执篡改均被拒绝。六次启动为原固定 NSS 允许/拒权各初启及重启四次、selected 两次新盘完整来宾；后两次证明真实 DHCP DORA、租约 DNS 查询及 Stop 后零发送，不冒充公网源站或持久卷重启。另起进程的 `--verify-receipt` 已 exit0；14 文件逐项审查、补丁独立 index 重放和 ZIP 逐字往返均通过，源码及工具无 `__pycache__`。交付输出统一保留于 `target/network-nss-selected-final-review-r1/`，单提交、合 main 和双推仍按真实完成后登记。

上段所述三个 agent 的任务已继续递进：EDNS 真实 wire 与显式可信熵交付包已冻结，并由 root 独立复验，等待较新主线集成；目前三个 agent 分别执行 TCP4 RX 归属、UDP6 RX 归属，以及 netd 长租约续租/失效恢复。DHCP forced loss 后活动 TCP 的退休和重新获址恢复需要生产反例确认，不提前声称安全。后续仍接背压、ping、HTTP、交互 NSS、端口生命周期等冻结增量；完整网络七项及用户态 NET 目标保持 active，Windows 网络配置修改0。

## 2026-12-03：RA 已正式双推，selected NSS 在新主线上集成

上一段“待提交、main仍f445”的状态已由实际交付取代：`feb85283b10d85c96fda9adbcf9d597f5ea2070f` 已中文提交并快进 main，Gitee/GitHub 两次 push 均 exit0，两个 `git ls-remote` 的 main 完全同值。完整回执及两端实际输出在 `target/network-ra-integrated-r4/final-review/delivery.json`，主工作区其他会话 11 个 Shell dirty 文件原 SHA 全部保持。原 RA 同源复验只属于该冻结源，不能直接用于之后的新 selected 源。

当前分支 `codex/network-selected-integrated` 从该提交接入 selected NSS 十文件补丁，并补同源聚合入口、每次 selected VM 返回后的即时原始观察保存及本账本。下一正式命令是 `python -X utf8 -B -u tools/network/nss_selected_integration.py`；将运行原生/原固定 NSS/EDNS 兼容、全部 993 唯一共享身份、no_std/Clippy 及固定 NSS 四次加 selected 两次共六次完整启动。回执、独立复验、逐文件审查、合 main 和双推前不提前认领交付。三个 agent 继续 TCP4 RX 归属、EDNS 真实 wire 和可信熵；Windows 网络配置修改0，完整七项与用户态 NET 目标保持 active。

## 2026-12-03：IPv6 集成正式四启动与独立复验通过，进入单提交交付

session73645 已终态 exit0，不再轮询；输出 IPV6_MAINLINE_INTEGRATION_OK boots=4 autonomous_ipv6_ring3=false host_network_changes=0。新同源RX与DHCP各993项共享测试，合计仍只有993个唯一身份，不重复累计；RX两次私有hub及DHCP的INTx/MSI-X两次完整内核启动均通过，原Ring3/Shell/双核/IRQ/DMA/持久卷门保留。DHCP实际198.18.0.213回答仅证明租约DNS查询链，不是新公网源站访问。核心435/80+官方cap2与Service退休13/11证据仍保持各自范围。

正式 docs/network-ipv6-mainline-verification-2026-12-03.json 已实际生成，状态 bounded_core_integration_passed，原始SHA256为64eaecab87310b58d132edffcf1025f4d979f6f937a5a2c01c6264d62751f837。单独执行 python -X utf8 -B -u tools/network/ipv6_mainline_acceptance.py --verify-receipt docs/network-ipv6-mainline-verification-2026-12-03.json 的session98574已exit0；target/network-ra-integrated-r4/final_receipt_controls.py的session38859也exit0，18种状态/身份/源码/历史/编译失败冒充反例/容量/ELF/组件哈希/启动数/IPv6外推/宿主范围篡改全部被原审计器拒绝，原回执字节未变，fresh_boots=0。

待提交范围为原50个RA集成文件加正式复核JSON，最终须刷新51文件raw清单并用独立Git索引往返；main仍f445ae95，本段不提前认领提交、合并或双推。主树11个Shell dirty文件按原SHA保护。下一selected NSS十文件补丁已在独立索引同RA组合试合成功，生产源码未改；端口最终包由root独立verify通过，三个agent继续TCP4接收归属、EDNS真实wire及可信熵。Windows网络配置修改0，完整目标active。

## 2026-12-03：RA r4 核心终态通过，正在执行新源四次 IPv4 完整回归

session86859 已终态 exit0，实际输出 NETWORK_SLAAC_TCP_OK tests=435 tcp=12 controls=80 baremetal=2 host_network_operations=0；全部80项机制反例、官方cap2容量反例、no_std、device/user/user_fixture严格build及Clippy均通过。正式核心回执为 target/network-ra-integrated-r4/slaac-tcp.json，状态 bounded_core_tcp_data_plane_passed，不再轮询或重跑已完成core。

当前唯一root正式批次为session73645：python -X utf8 -B -u tools/network/ipv6_mainline_acceptance.py --core-receipt target/network-ra-integrated-r4/slaac-tcp.json --retirement-receipt target/network-ra-integrated-r3/retirement.json --output-dir target/network-ipv6-mainline-r2。已进入rx_owner_integration.py，依次重做RX两次与DHCP两次完整启动；总回执尚未生成，不能提前认领这四次成功，也不将IPv4回归算自主IPv6 Ring3/NIC或公网IPv6验收。终态后须独立 --verify-receipt docs/network-ipv6-mainline-verification-2026-12-03.json、篡改拒绝及最终文件清单往返，再提交合main双推。

用户询问剩余范围：完整矩阵24类，其中18类部分实现或接入、6类未实现；类别大小不同，不换算完成百分比。待实现六类为连接跟踪/NAT、网桥/虚拟接口/隔离视图、隧道/特定加密协议、无线管理/认证、VPN管理、TLS/证书库；现有类别内仍有多队列/SMP、TCP/IPv6/分片RX归属、DNSSEC、长期配置服务及其他缺项。Shell基础已合main，CLI/NSS、HTTP、ping等冻结分支有验收但尚须顺序集成，不能算主线已交付。主线仍f445ae95，Windows网络配置修改0，完整目标继续active。

## 2026-12-03：cap3 预检完整通过，RA r4 核心正式验收与 CLI 独立复验

session74154 已终态 exit0，输出 DHCP_DNS_LOOKUP_DEVELOPMENT_OK no_receipt=1；包含真实 cap3 Cargo artifact、十项 selector 拒绝、原 58 场景/1076 检查、SDK356/21、绑定SDK67/5、8192异常输入、六项实际Service/Runtime测试、no_std及严格ELF链接。它只是 quick 预检，不算本批 DHCP 两次启动或正式交付。

唯一当前 root 正式进程为 session86859：python -X utf8 -B -u -c 显式设置 slaac_tcp_acceptance.OUT 到 target/network-ra-integrated-r4/slaac-tcp 后调用 main，参数 --receipt target/network-ra-integrated-r4/slaac-tcp.json。设备、用户fixture、listener6用户内核的严格build/Clippy、no_std及435项核心已过，正在跑全部80项机制反例和官方cap2反例，尚无最终回执。新执行闭包822文件，SHA256为4b3e1ce8e40e390a9c3d12084353a7ab54520432c44b458cc99048da441d23e6。原r3 retirement回执的445项实际输入已逐一复核仍与当前完全一致；config selector不在该执行输入内，故后续可以复用其13项退休/11反例和993共享结果，不重复无关执行。新core通过后启动 ipv6_mainline_acceptance.py，显式 --core-receipt target/network-ra-integrated-r4/slaac-tcp.json、--retirement-receipt target/network-ra-integrated-r3/retirement.json、--output-dir target/network-ipv6-mainline-r2，重做新源RX2与DHCP2并独立verify。

CLI最终包已由root独立核对14文件、4回执、6依赖及补丁SHA；native和DHCP/fixed/denied三组verify全部实际exit0，后者各recorded_boots=2、fresh_boots=0，不重复计启动。交付位于network-nss-cli树的target/network-nss-cli-delivery-final-r2，manifest SHA256为572f3348d7b662eab420aa33d06a14636b95aea3999764cd4db0b1162a272e1c；与本RA源码仅baremetal/Cargo.toml重叠，须保留cap3局部合并。NSS agent已在network-user-edns-ring3独立树继续显式EDNS真实报文，CLI保持冻结。

本批50文件已用独立Git index导出/再导入同tree e618d8e07d8690c4f0670324e007b3746ec74988，补丁与逐文件raw SHA在target/network-ra-integrated-r4；后续正式JSON及本接续记录更新后须刷新最终清单。另从network-stack树按原SHA原字节恢复了两个历史target JSON，使旧文档引用在本树可打开，明确不作为新源验收。主线仍f445ae95，未新增提交或双推；Windows网络配置不改，完整目标继续active。

## 2026-12-03：RA 聚合 r1 因旧依赖特性判据终止，容量门已修正

session42338 已明确 exit1，不再轮询。RX 组件已输出 RX_OWNER_INTEGRATION_OK shared=993 boots=2 controls=3，但 DHCP native 在 Cargo 编译成功后，被 config_acceptance.select_smoltcp 的旧精确特性集合拒绝，尚未执行本批 DHCP 两次启动，也未生成正式 IPv6 集成回执。旧门漏掉了本里程碑明确要求的 iface-max-addr-count-3；实际摘门对照证明它会拒绝真实 cap3、却接受删除 cap3 的事件，因此不是通过放宽阈值处理。

现仅修正该 selector 的精确特性集合为 cap3，保留原版本/来源/库类型/真实 Cargo 路径/无宿主和无分配门，并新增缺容量、容量2、双容量和 alloc 四种拒绝。AST 与 py_compile 已成功，实际 Cargo artifact 选择通过，原六项加新增四项全部拒绝，历史 mtime 错选仍在编译成功后触发指定身份断言。预检 session74154 正在跑新源 DHCP quick；正式 core/retirement/RX/DHCP 将使用修正后的新同源回执，旧 r1 结果不冒充新源执行。

另有原 wrapper 的十二种内存篡改拒绝已通过，45 份历史原始 JSON 字节保持、源码及工具中的 __pycache__ 为零。主线仍 f445ae95，没有本批新提交或双推。NSS agent 已完成 DHCP/fixed/denied 六次真实启动，正收集最终交付；端口 agent 的实际 Service/Runtime/ABI bounded_tcp 14 项已过，尚无同启动连续 curl 来宾结果；熵 agent 已在独立 network-entropy-kernel 树开工。Windows 网络配置不改，完整网络目标继续 active。

## 2026-12-03：RA 第三轮核心与退休门通过，四次主线回归运行中

第三轮核心 session63873 已实际 exit0，输出 NETWORK_SLAAC_TCP_OK tests=435 tcp=12 controls=80 baremetal=2；官方 cap-2 容量反例、设备/用户/fixture 严格构建及 Clippy 均通过。退休 session20320 已实际 exit0，输出 TCP_SERVICE_RETIREMENT_OK shared=993 retirement=13 controls=11。两个新同源输入分别为 target/network-ra-integrated-r3/slaac-tcp.json 与 retirement.json，不再轮询已结束进程。

聚合入口 tools/network/ipv6_mainline_acceptance.py 已启动，唯一当前 session42338；正在执行 target/network-ipv6-mainline-r1 的 RX 两次和 DHCP DNS 两 IRQ 模式两次新启动回归。它先核对 435 核心身份和 993 共享身份的精确历史并集，再核对原始报文、完整来宾门和 822 份执行输入。正式 network-ipv6-mainline-verification-2026-12-03.json 尚未生成前，不认领整批集成交付。四次 IPv4 回归不冒充自主 IPv6 Ring3/NIC 或公网 IPv6 证明。src/tests/tools/docs/network.md 继续冻结。

并行 HTTP 扩展八次完整启动已正式通过，agent 已独立复验并交付 21 文件精准补丁；慢响应压力有丢包，不能说零丢包或新增公网验收。ping 的四启动和背压交付待后续按真实依赖同源集成。selected DHCP NSS CLI 正在稳定串口 oracle 后执行六次正式启动；TCP 有界自动选端口先在真实 CLI 配合旧端口语义模型复现第二次请求失败，再继续原 Service 与来宾验证。root 另请 HTTP agent 只读复核本批 TCP/用户引用退休契约。主线仍为 f445ae95，尚无本批新提交或双推；Windows 网络配置修改为 0，完整七项及用户态 NET 目标保持 active。

## 2026-12-03：RA 第二轮发现非 RX feature 编译门，第三轮重新冻结

第二轮 core session75624 已明确 exit1：435 核心及 80 机制反例已执行，设备/fixture 构建通过，但用户 listener6 feature 构建被 socket_probe.rs 的 RX 专用未使用导入/变量挡住；未生成正式成功回执，不认领通过。retirement session60320 已 exit0 且独立核对 993 身份精确并集与 11 反例，但随后探针源码调整，所以最终正式证据仍从 r3 重跑。仅为 RxAttribution、matches 加原 feature 条件，非 RX 分支显式丢弃 charged，原 RX 计费断言保持；rustfmt 检查及两个 Python 入口 py_compile 已通过。

tools/network/slaac_tcp_acceptance.py 改为先严格构建设备/用户/fixture，随后保留全部核心、容量及机制反例；源码冻结扩大到 src/tests/tools 的真实代码及构建输入。统一聚合入口改读 target/network-ra-integrated-r3 的新回执，RX2+DHCP2 四次实际启动仍须随后新跑。主线仍为 f445ae95，root 源码未提交，另一个会话的 11 个 Shell 文件保留。ping 子任务已独立四启动/8次私有网关 Echo 通过，仍待与本批及独立背压依赖同源集成。完整网络目标 active，Windows 网络配置修改为 0。

## 2026-12-03：显式 IPv6 自动配置集成较新 DHCP/RX 主线

root 当前位于 network-nss-mainline 目录的 codex/network-ra-integrated 分支，基线 f445ae95edfcc12db4eadfa433525d3cfac13aaf。该基线的 RX 里程碑已合 main 并分别双推、ls-remote 核对；本轮尚未提交 IPv6 集成。RA 冻结交付的 44 文件补丁 SHA256 ec9190e4eb6dbe73a1d7659745a43bc39749fd99c13ce96c9138172225c7b070 已精准导入；唯一账本文本冲突同时保留 RX、DHCP 与历史 RA 三组记录。另按实际 CRLF 原字节接入两个 test-only std 测试门，没有重复应用或全文件格式化。

首轮核心 session55845 在严格独立 no_std 编译时发现 RX 的 preview_udp_ingress 私有桥接未被独立库引用，exit1；完整失败证据已由原 runner 保存，不算通过。同期 Service 退休 session17559 已完整 exit0，993 共享身份、13 退休专项、11 摘门、根库三组回归及 all-target Clippy 均通过；接收提示随后仅调整为公开只读核心 API，因此正式证据仍须从同一最终源码重跑。现统一聚合入口 tools/network/ipv6_mainline_acceptance.py 已编译检查，计划使用 target/network-ra-integrated-r2 的新核心/退休回执，再执行 RX 两启动和 DHCP DNS 两 IRQ 模式启动。最终状态以 docs/network.md 顶部与 network-ipv6-mainline-verification-2026-12-03.json 为准。

selected DHCP NSS 冻结10文件交付已由 root 独立验证 exit0：81原生场景、4必要性对照、两次完整来宾启动、ELF16216字节；仅专用解析程序，不代表 getent/curl 已接。子 agent 继续分体 CLI；HTTP agent 因慢响应实际触发 SentHistoryFull→panic，先独立修复有界等待/重试；ping agent 在最新 RX 主线集成并补 DHCP Stop/同址重得撤销守卫。TLS 官方 rustls/ring 候选闭包实测 ELF1022328字节、无undefined/NEEDED，超现有装载上限，仍为未执行的可行性证据。完整七项与用户态 NET 总目标继续 active，Windows 网络配置修改0。

## 2026-12-03：RX 在 DHCP 主线上的完整同源验收通过

正式命令 python -X utf8 -B -u tools/network/rx_owner_integration.py --output-dir target/network-rx-mainline-r1 已 exit0；随后单独 --verify-receipt docs/network-rx-owner-acceptance-2026-12-03.json 再次 exit0。结果为916项唯一共享测试、0失败/0忽略、no_std、根all-targets严格Clippy和3项编译成功后指定业务失败摘门；同一镜像初启/重启两次完整双核Ring3均exit33，原33条UART命令/2个控制事件、异步块IRQ、持久卷初建/保留及XSAVE入口门全部保持。每次8帧636字节，creator258/inherited198/control180，外来peer60；真实138字节Wait保留原帧，唯一Retry，actors/sockets/references归零。正式回执的独立verify不启动新QEMU，不能把复验再记作新启动。

本批仅未分片IPv4 connected UDP接收归属；TCP/IPv6/分片RX与多队列/SMP仍待后续。DHCP egress_gate和refresh_dns_publications保留。QEMU私有hub与loopback UART，Windows网络配置修改0。main中其他会话11个Shell文件的原始SHA已在提交前复核一致。

RA固定交付已由root独立执行target/network-ra-mainline/verify.py通过：46文件、435核心、986共享、80+1+11对照、0QEMU，尚未集成main；TLS前置评估继续。ping静态交付先前独立verify已过，集成须重跑新主线并审查DHCP同址重得时的旧Echo请求；不得仅按旧静态范围认领新主线安全性。NSS selected专用DHCP入口ELF15784字节已过16KiB门，混合ELF18392字节未过；专用probe不冒充混合getent/curl。HTTP默认旧端口54000连续请求受历史防重用门限制，chunked本批以逐请求独立boot验收，之后单独建设有界临时端口生命周期。整体目标继续active。

## 2026-12-03：DHCP c22432d 已双推，RX 主线同源验收进行中

DHCP DNS绑定提交c22432da6c8ecb24b247fc472dee4909f7644b34已安全快进main，分别push Gitee/GitHub，随后两次独立git ls-remote均读到相同完整SHA。target/network-dhcp-dns-integration-r5/delivery.json已写后往返回读；主树其他会话11个Shell文件原SHA全部保持。对应915/17/两完整启动是上一正式r5事实，不重计；Shell/NSS原模块早已合main。

root复用network-nss-mainline目录的codex/network-rx-mainline分支，先将自有RX补丁与逐文件SHA保存target/network-rx-mainline-integration，再精确还原这11个自有任务文件、快进c22432d并3way恢复。唯一main.rs marker冲突已保留DHCP和RX两个feature分支；ingest实际读回保留egress_gate、rx_attribution和refresh_dns_publications。新rx_owner_integration.py补完整source/历史回执冻结、逐次raw六键副本、产物哈希、原Ring3/块I/O/持久化/上下文全部门及独立verify，AST/--help/格式/diffcheck已过。正式session87795正在执行python -X utf8 -B -u tools/network/rx_owner_integration.py --output-dir target/network-rx-mainline-r1；当前正式RX JSON尚未生成，不认领本树来宾已过。

源码、工具和docs/network.md从本批开始冻结，本记录不在冻结内。NSS agent已获c22432d新基线另建selected树；HTTP agent修强原read后截止反例模型、继续原生及私有完整Ring3；RA435核心/80摘门、986共享/11退休反例与2种baremetal门已报通过，固定交付尚待root复核，未合main。整体七项和用户态NET仍active，Windows网络配置修改0。

## 2026-12-03：DHCP DNS 绑定 r5 最终同源通过，进入提交交付

session66232 已终态exit0，不再poll或重跑完整批次。915项共享全部通过且无ignored；58场景1076检查、原SDK356/21、绑定SDK67/5、6项真实Service测试、17项编译成功后业务失败摘门、no_std和严格all-targets Clippy均完成。INTx/MSI-X各一次完整双核Ring3启动均exit33，6项校验和有效旧请求插帧均被独立oracle拒绝。非DHCP静态模式已恢复原10.0.2.3/32授权，原端口不变。本批正式JSON见network-dhcp-dns-binding-acceptance-2026-12-03.json；当前尚未提交或双推，不认领远端交付。

范围修订：冻结账本/runner里的“不创建宿主socket”和host_socket_operations=0不是全部宿主socket数量的证据。实际原始命令使用127.0.0.1 UART控制socket及QEMU进程内user后端；Windows网卡/DNS/路由/代理/防火墙/服务/驱动配置修改为0。正式JSON已补scope_clarification，保留执行源及原始观测字节；下一集成增量会就地改正旧账本文字。www.baidu.com本次DNS答复198.18.0.213，仅证明DHCP配置与DNS事务链，不证明百度公网源站或HTTP/HTTPS。旧r4/r5原序列化回执保留target供溯源。

后续先把本批单提交合main、分别推Gitee/GitHub并ls-remote，再在RX树保留egress_gate和refresh_dns_publications后同源复验；NSS动态选择、HTTP1.1和RA继续独立并行。整体七项及用户态NET目标active。

## 2026-12-03：DHCP r4 两完整启动通过，恢复静态授权原门后 r5 同源重验

session68271 已终态exit0：915项共享、17摘门、INTx/MSI-X两完整双核来宾exit33、6项校验和有效插帧拒绝，独立verify也exit0。交付前审查发现external测试适配器的UDP peer授权无意将原静态模式从10.0.2.3/32扩为10.0.2.0/24；现已仅对DHCP probe保留显式/24，非DHCP精确恢复原/32及原端口，不扩大原静态权限。r4正式JSON已原样移动到target/network-dhcp-dns-integration-r4/receipt-before-static-policy-restoration.json保留，不把旧源回执充作修复后证据。

下一唯一完整命令为python -X utf8 -B -u tools/network/dhcp_dns_integration.py --output-dir target/network-dhcp-dns-integration-r5，同源重新跑原生、915共享、17摘门、no_std/Clippy及两种IRQ完整启动；成功并独立复验后才重新形成docs正式回执、提交与双推。整个网络目标active；Windows网络配置不改。

## 2026-12-03：DHCP 主线绑定冻结验收 r4，RX 与 ping 独立交付待集成

开发 quick session79312 已 exit0，输出 DHCP_DNS_LOOKUP_DEVELOPMENT_OK；58 场景/1076 检查、SDK356/21、绑定 SDK67/5、8192 异常输入与六个真实 Service/Runtime 测试均通过。早期正式 r1 的 915 项共享测试全过，但因导入文件换行转换主动停止；r2 在静态审查发现总 runner 把 nic.run 的 exit 误写成 exit_code 后主动停止，均不形成正式回执，不拼接成最终批次。当前已按原文件约定保留 network_runtime/mod.rs 的 CRLF，其他导入文本恢复 LF；只用命令级 core.autocrlf=false，不改系统 Git 配置。真实 nic.run 元数据预检已 exit0。

正式 r3 session87452 已终态 exit1：原生/915共享/17摘门/no_std/根 all-targets Clippy 全过，但 DHCP 特性内核编译发现授权函数合并后仍引用旧 pids[0] 三处；已逐处改为函数参数 pid。没有启动来宾，不记交付。随后 session93275 对 INTx、MSI-X 两种 DHCP 特性严格 Clippy 均 exit0，输出 DHCP_DNS_FEATURE_PREFLIGHT_OK modes=2。唯一当前正式 session68271 执行 python -X utf8 -B -u tools/network/dhcp_dns_integration.py --output-dir target/network-dhcp-dns-integration-r4，重新执行同源全批；成功后才生成 docs/network-dhcp-dns-binding-acceptance-2026-12-03.json，未生成与独立核对前不认领交付。src/tools/docs/network.md 保持冻结。

RX agent 已固定 53071 字节 delivery.patch（SHA256 4b82c3b2ff48af085c2b6836bd180a09fe48f2b2daf9523db6a9bfb742df8ece），两次完整来宾、582 项去重 network/ownership、3 摘门均通过；另全库1880 passed/4 ignored，忽略项不算通过。ping agent 已完成两允许/两拒绝共4次完整启动，拒绝零帧；额外百度域名回包为特殊地址，仅记域名往返，不能证明真实公网主机可 ping。HTTP11 原生213场景/42790检查已过，CLI仍需分模块满足原16KiB门并进行真实exec/来宾验收。RA六历史提交在另树精准集成，589项network回归已过，资源与反例门在跑。这些独立开发结果尚未合 main。完整七项与用户态 NET 总目标继续 active，Windows 网络配置修改0。

## 2026-12-03：TCP已双推，DHCP绑定增量已精准导入主线集成树

TCP里程碑f4505913b8df9191d1de222460ca0093466564f3已合main并分别推送Gitee/GitHub，两个远端main均由git ls-remote实测核对。主线合并后另实跑909项共享测试exit0，TCP_LIFECYCLE_QUICK_OK management=11 pool=19 controls=0。Shell/NSS早已由9d35e6a、84d7c1d合main，不再列为“未合入”。

root已从network-dhcp旧基线4d65486仅导入24个tracked改动及7个新增文件，不整分支merge；4处冲突保留了当前Shell/NSS和TCP接线，并对external/mod.rs scoped rustfmt。op10/11原子绑定query/UDP完整InterfaceId与applied publication，send/receive和普通/owned/fair egress复核，失效锁存并清退未handoff队列。适配器修正“先close再查询已销毁句柄”的真实缺陷。旧agent已通过58场景/1076检查、17摘门、885项旧基线共享测试和1次完整Ring3；这些不冒充root当前主线验收。

root开发预检session79312正在执行，已实过58/1076、原SDK356/21、绑定SDK67/5及8192敌对输入，正在构建原共享harness。统一完整runner为tools/network/dhcp_dns_integration.py，待冻结同源后执行native/全部共享/no_std/Clippy与INTx、MSI-X两次完整启动；正式JSON尚未生成前不认领本批交付。当前账本见docs/network.md顶部。Windows网络配置未改。

并行：ra_audit的IPv4 UDP RX归属通过两次开发Ring3（8帧636字节、真实Wait/Retry、最终引用清零），尚在摘门与回归；nss_ring3做独立ICMP capability和真实ping，尚无正式Ring3；dhcp_audit转到独立HTTP chunked/显式curl --http1.1。整体七项与用户态NET仍active，RA历史链另待集成，未将NSS自动DHCP发布、TLS、NAT/桥接/VPN、多队列/SMP判为完成。

## 2026-12-03：DHCP DNS解析适配原生回放通过，下一步绑定真实UDP授权

DNS op9已在`6d9afc33cc72e5cde1ee9ad220ad6429b0b13d69`合入main并双推，双端main相同SHA已核实。随后从`4d65486ccf525de924014986cb50e7b80d90fefe`精准导入lease-aware C DNS adapter。首次root运行因模型拼接runtime.c时把真实`compiler_memory/mod.h`带入native TU、且没有include path而编译失败；已按runtime原`el_mem*`实现边界修正runner，从`compiler_memory/mod.h`前截取，不建替身。

完整同源session14215 exit0；独立session verify也exit0。历史回执（2026-12-30引用复审：原target文件现场缺失，本段仅保留当时报告，不作为当前验收证据） SHA256 `70e54a031f12a559dbcd5efc6de3812a3658ef2bc95ac56c2c8770b53607e093`，427源码、20真实EXE/ELF产物、16必要性对照全部回放。adapter 56场景/904检查，原DNS SDK 356/21，显式server/DNS/HTTP回归8192敌对输入，所有16摘门严格编译后命中指定断言。严格无undefined freestanding ELF 10976字节，仅_start导出、未执行。

本回执`scope=native_development_passed`、`fresh_boots=0`，仅原生模型及链接证据；adapter绑定字段仍UNPROVEN，未证实DNS query grant与实际UDP Policy完整InterfaceId一致，也没有NSS/Ring3/NIC或网络连接证据。root已委派DNS agent继续核查原Service open/send/close/队列/Policy门，并按op10/11与原UDP描述符实现applied DNS原子绑定、锁存失效及未handoff队列清退；不得据旧Exact SDK适配器推断TOCTOU闭合。源码及docs/network.md已改成与此边界一致，当前计划重新核对源码与文档后点名提交并双推。

TCP/IPv6 agent已提交`d050ba29488306b8cacf681a8ab58c3e91b435ec`（parent`890dd1a...`）。完整RA→RS→SLAAC候选/DAD→IPv6 UDP→TCP→retirement→TCP lifecycle→typed attachment链由`8cf40dd3`、`24775cb8`、`f69fdc89`、`45f71e70`、`0fc2d714`、`40be5dbe`、`890dd1a7`、`d050ba29`按序构成；不能只摘最后提交。该分支与更新后main有内容/add-add冲突，待逐项集成和同源复验。该agent接续IPv4 UDP每socket/TaskKey归属，先处理分类/授权/预算原门；TCP/IPv6/SMP RX未纳入此子任务。

Shell CLI新规范化必要性门曾确认修复LOCAL.ELARA.合法尾点接线、保留原输出、raw254与DNS/HTTP真实调用；百度/YouTube四启动r1曾通过，但r2发现YouTube回复后的同tuple迟到FIN窗口被原shell_wire等式判据拒绝。r2记录不用于正式交付；agent增加逐产物哈希回放，并只放行tuple及seq/ack均能证明属于实际HTTP连接的迟到关闭帧，再从新冻结重跑四启动。完整七项和用户态NET总目标继续active，不修改Windows网络配置。

## 2026-12-03：DNS op9主线正式验收及独立回放通过，正在交付

session99290已终态exit0，DNS_QUERY_ACCEPTANCE_OK controls=13 native_controls=3；独立session74989执行dns_query_acceptance.py --verify-receipt target/network-dns-query-root-r1/dns-query-acceptance.json也exit0，输出DNS_QUERY_RECEIPT_OK shared=879 tests=18 controls=16 ring3=0。正式[本地回执](../target/network-dns-query-root-r1/dns-query-acceptance.json) SHA256为1019e516e15e5d4b37333f03c5090e84f9249ca095cbba0cee15bd2c782e0bd7；773完整输入、421原生/共享闭包、42历史回执保持，356 SDK检查/21调用、18专项/879共享、no_std与严格all-targets Clippy均通过。13 Rust反例均编译0后指定业务测试101，3 SDK反例均编译0后指定断言1；8项损坏回执均被拒绝。严格链接ELF4776字节、4段、无undefined/NEEDED或W+X，未执行。237本地引用有效、源码pycache0、主树11个Shell文件原SHA保持。

本批仅为原生产Runtime/Service与C SDK的原生集成层，不含Ring3/NIC/NSS或新增公网证明；docs/network.md正文仍为本次冻结契约，实际终态以本段与回执为准。计划点名暂存、单中文提交、安全快进main、分别双推及ls-remote核对，交付确证写target/network-dns-query-root-r1/delivery.json，未生成前不认领双推。完整七项和用户态NET目标active，Windows网络配置修改0。

后续解析适配器开发4d65486ccf525de924014986cb50e7b80d90fefe已交：56场景/904检查、16摘门及独立回放通过，待root精准集成重跑，不复用其源快照回执；agent继续设计同InterfaceId与query/open/send原子绑定。TCP typed agent继续原正式批次10540；Shell agent发现CLI拒绝合法单末尾点DNS名，保留原输出拼写契约后修入口门，失败批次不拼入新四启动。

## 2026-12-03：netd已双推，DNS op9当前主线冻结验收99290运行中

netd提交b84111c0ccf0adddb0d73e2ea7868a3861254f18已安全快进main，分别push Gitee/GitHub；两次git ls-remote与独立交付进程均读取两端相同完整SHA，target/network-net-service-ring3-r2/delivery.json已往返回读。主树11个Shell文件原SHA保持，network-stack提交后曾clean。旧44047/37462/9978均已终态exit0，不再poll。

root现已精准导入933cd0ca的DNS op9增量，排除已与提交逐字相同的publication测试元组改动，语义合并账本；没有导入CLI/RA/TCP后续链。runner补严格ELF链接/原装载审计及反例、完整execution_source与历史JSON冻结、独立--verify-receipt及8项损坏回执控制。九个改动Rust文件rustfmt检查及Python入口--help均exit0。唯一新正式session99290执行dns_query_acceptance.py --out-dir target/network-dns-query-root-r1 --cargo-target-dir target/network-net-service-ring3-r1/dependency，重新跑18专项/879共享/13Rust+3SDK反例/严格Clippy和no_std；源码、工具、docs/network.md及模块README冻结，本接续文件不在冻结。未生成本批回执前不认领通过；该批不运行Ring3或NIC，不能当作DHCP DNS已接NSS或HTTP。

三个子agent继续：edns_formal_runner在独立树冻结54+解析场景/16控制与真实ELF，tcp_attachment_next已过13专项/961共享并跑12控制，nss_cli_complete补真实Shell配置文件与统一NSS链接门并准备四启动。完整七项及用户态NET目标active，Windows网络配置修改0。

## 2026-12-03：netd正式四启动与独立回放已通过，正在交付

session44047已终态exit0，不再poll或重复完整批次。NET_SERVICE_RING3_ACCEPTANCE_OK shared=861 boots=4 netd=1 supervision=0 nss=0；1745项native检查/17项摘门、11项DNS发布与9项TCP挂接/13项摘门均通过。允许/拒绝各初启重启4次完整内核均exit33；允许每次10帧，分别完成两次DORA+候选ARP，重启保持租约/XID/取得和截止时间，Stop撤销地址与路由；拒绝每次零帧、精确Permission13。真实netd ELF7920字节，保留原16KiB、W^X、无undefined/NEEDED/INTERP门。长期续租、独立监督、NSS自动发布和DHCP后HTTP仍未认领，新增公网连接0，Windows网络配置修改0。

正式[netd回执](network-net-service-acceptance-2026-12-02.json)已生成，SHA256为ce4e9811776ecc52386c9b6a39b1a81d84eae051dd270ca13a90587e2ead9199。独立session37462执行net_service_integration.py --verify-receipt docs/network-net-service-acceptance-2026-12-02.json，exit0并输出NET_SERVICE_RECEIPT_OK shared=861 recorded_boots=4 fresh_boots=0。765份输入、41份历史JSON、5契约已再次逐项核对保持。验收契约正文保持原冻结字节，实际结果以本段及正式JSON为准。交付前核对主树11个Shell文件，点名暂存、单中文提交、安全快进main、双端push后分别ls-remote；交付记录写target/network-net-service-ring3-r2/delivery.json，未生成前不认领双推。

本轮子agent三个阶段均已交：CLI/NSS开发e45639b9与私网真实fork/exec四启动6a76cc52；DHCP DNS op9开发933cd0ca；TCP生命周期890dd1a，均尚未root集成/main/push。已重新分派：edns_formal_runner在network-dhcp实现lease-aware C resolver；tcp_attachment_next在network-ra接齐typed挂接与deferred/suspended生命周期；nss_cli_complete审查CLI与root统一Shell/配置runner接线，已确认缺生产NSS链接源/三个配置文件、config镜像无UDP/TCP grant及pool，后续必须实际补齐再整机验收。root加3子agent并发，完整七项及用户态NET目标active。

## 2026-12-02：netd最终同源门44047已启动

上一16526已按精确PID4520停止自有进程树并终态exit1，未进入QEMU、不生成正式回执。补了rustfmt两处，并通过严格all-targets Clippy session83985 exit0。TCP agent只读审查发现实际relative截止时间和启动卷重放门缺口，现每条netd记录追加真实start_tick、保持192字节上限；oracle校验600/40 ticks单一边界及early-stop/anchor-drift，对执行卷hash及归档三ELF逐字节复核，修复hash的netd篡改仍须红。模型新增一项anchor断言/必要性控制，最终预期1745检查/17反例；11+9 Rust/861共享保持。源码AST/22种oracle合成损坏拒绝已过，synthetic_only。

唯一新正式session44047执行net_service_integration.py --full --output-dir target/network-net-service-ring3-r2 --cargo-target-dir target/network-net-service-ring3-r1/dependency，只复用Cargo编译缓存，不复用旧验收结果。冻结765份输入/41历史JSON/5契约详target/network-net-service-ring3-r2/inputs.json。启动前后源码/契约持续冻结，本记录不在冻结中。TCP新开发提交890dd1a已交、尚未root集成；NSS e45639b后继续真实CLI四启动，DNS op9在独立树完成879共享/18专项、仍收口13+3反例。完整目标active，不修改Windows网络配置。

## 2026-12-02：netd完整集成门16526运行中

EDNS提交37b8176已合main且Gitee/GitHub实际ls-remote核对，交付记录target/network-user-edns-full-r1/delivery.json。当前root精确导入61a1f3f/16d7e0e/572f33f的netd、applied DNS发布和typed TCP attachment，增加--for-ticks与独立net_service_wire/net_service_integration；尚未本批提交。原生1744/16已先独立验证，新完整入口session16526正在重跑同源native→允许/拒绝各初启重启4次QEMU user。源码/历史JSON/契约冻结见target/network-net-service-ring3-r1/inputs.json，不修改src/tests/tools/README/docs/network.md及模块README；本接续记录不在冻结。session61130并行根all-targets Clippy。正式net-service JSON未生成前不认领来宾netd通过，不含监督/长租期续租/NSS自动配置/DHCP后HTTP。

三个子agent：tcp_rebind_complete在network-ra正式session67874收口948共享/16反例；nss_cli_complete在network-user-dns已提交e45639b原生63+16场景/11控制，继续private hub真实fork/exec CLI；edns_formal_runner在network-dhcp接op9系统DNS只读查询，仍开发中。本批root不导入这些冻结外源码。四路并行，完整七项与用户态NET目标active，Windows网络配置修改0。

## 2026-12-02：EDNS四层原生与原NSS四启动已通过，正在交付

session35201已终态exit0，USER_EDNS_INTEGRATION_OK layers=4 legacy_nss_boots=4 edns_boots=0。随后独立进程执行user_edns_integration.py --verify-receipt docs/network-user-edns-acceptance-2026-12-02.json，exit0；正式JSON的SHA256为9a546d5383a633cb95ebe6fa2ceaae4f994f061b7923a7633ccf01866cd01ee2。752份source、40份历史JSON和3份模块契约逐项保持。四次兼容启动均原双核完整内核exit33；不得把它们计为EDNS wire、DNSSEC或公网。没有delivery记录前不认领双推。

只读独立审查未发现生产阻断；发现统一verify未重放收集期DATA_CREATED/DATA_RETAINED、DEVICE_ASYNC和CONTEXT_MODE三组门。本次原guests在真实启动时已执行这些门；交付前另对原始四份观察独立重放，补审结果保存在本批target/static-audit.json，不修改已冻结源码或历史JSON。下一集成runner应将这些原门纳入正式只读verify。该缺口不能改判成本次实际启动失败。

本轮恢复三个因上游连接错误中断的子agent：TCP生命周期在network-ra修stop/restart后旧Pool误复活；NSS命令在network-user-dns验证显式UDP-only裁剪，实际CLI16312字节及63+16场景/11控制已过，仍待完整命令Ring3；独立审查转network-dhcp检查applied DNS与常驻服务接线。root负责EDNS交付与后续集成。四路并行上限为root加3子agent；完整七项与用户态NET目标仍active，不修改Windows网络配置。

## 2026-12-02：统一EDNS完整批次已启动

root已直接完成tools/network/user_edns_integration.py，AST与既有原始capture的六项缺键拒绝重放通过。session35201实际执行 --full --output-dir target/network-user-edns-full-r1，已开始parser正例与必要性反例。最终同源批次期间不改src/tests/tools/README/docs/network.md及三个模块README；本接续记录与target计划不在source冻结内。source、历史JSON和契约见target/network-user-edns-full-r1/inputs.json。四层EDNS仍按native证据，后续4boots仅原NSS兼容。子agent因上游502/503中断，其落盘代码保留，当前root自主收口，完整七项和用户态NET目标active。

## 2026-12-02：用户态EDNS合并开发与真实程序体积修复

root在network-stack精确导入7aa6316/e5f95fe/94d042f/c70d20e四项parser/resolver/pipeline/NSS开发提交，尚未形成新正式提交。原NSS真实程序曾为18320字节，原16KiB门正确拒绝；运行时共用worker引用EDNS导致未使用实现保留。改为公开入口选择内部callback，且仅对failed/closed/equal加noinline、函数体不变；真实原NSS现为16320字节，W^X/无INTERP/NEEDED/undefined及三个ELF负对照通过。60场景NSS EDNS、57场景resolver、42场景旧NSS正例与33项编译成功后指定断言失败对照已运行；独立对比原index也未发现ABI/权限/deadline/报告行为变化，仍须四次完整QEMU证明新relocation路径。

三个EDNS严格链接probe实际为9744/14080/10016字节，原pipeline实际程序15040字节，均在原容量门内；它们尚未启动，不能当EDNS wire或公网验收。当前root没有已启动的新QEMU整机批次，正在准备统一正式runner与冻结账本；执行状态入口为target/network-user-edns-integration/task_plan.md。旧正式JSON均不改。

三子agent加root共四路，当前并发上限已满。dhcp_config交付typed无损attach提交572f33f后，转为编写root统一验收入口；DNS agent的真实NSS命令链功能测试已过，但CLI仍超16KiB，正验证显式UDP-only可裁剪入口，未认领交付；IPv6 agent在4eddd67同步基线上开发Pool安全挂起/重绑，禁止旧帧贴新epoch。各自独立树的新生产开发不写入root冻结。Windows网络配置不动，完整七项与用户态NET仍active。

## 2026-12-02：Ring3查询与DHCP配置四启动及独立回放通过

15497已终态exit0，完整新批次实际通过841项共享身份、query/dhcp/output/deadline四原生阶段，以及允许/拒绝两独立镜像各初启重启，共4次完整exit33；旧43679的三次观察不计入本批。正式docs/network-config-acceptance-2026-12-02.json已存在且status=milestone_passed，SHA256为1b99dba851647f87b516f3ecd7119598cf3cba8794087f838dd5591bf4865503。67009独立执行config_ring3_acceptance.py --verify-receipt已exit0，recorded_boots=4/fresh_boots=0。允许镜像ip与netcfg实际ELF为9920/9136字节；未配置接口通过QEMU user backend获取、停止、再次获取，拒绝镜像精确Permission=13且零NIC帧。

source冻结743项/SHA256 c7ca621e6c19bb2bd60f65d018223d8eb5a1331363710a8ef11167ffca8be0ea。39份历史JSON、2份模块契约及主工作区其他会话11文件原SHA保持；源码无pycache，376本地引用有效，Python AST及diff空白审计通过。16 Rust文件静态检查和根Clippy沿用已实跑记录，其Rust输入与本批逐字相同，仅两个观察工具发生已复验的改动。中文提交/main快进/双端推送的确证写target/network-config-ring3-errno13/delivery.json，无该交付记录不得假定已推送。

并发仍为root集成/整机，加三个独立子agent：DHCP applied DNS发布、DNS/NSS命令接线、IPv6精确地址退休。DNS显式EDNS/NSS开发提交c70d20ec已交但尚未集成；agent所有native_development_passed与fresh_boots=0保留其证据层级。本批不包含常驻续租服务、系统DNS发布或DHCP后HTTP；公网新连接0，不修改Windows网络配置，完整七项与用户态NET仍active。

## 2026-12-02：配置整机首轮结束，修正oracle后同源重跑

43679已终态exit1，不再poll。实际已完成允许初启/重启和拒绝初启，三次均完整exit33；独立原始日志复核允许各10帧、拒绝零帧。失败根因是config_ring3_wire将公开Permission errno误写为内部序号8，而src/user_runtime/syscall.rs明确Permission=13；生产拒绝正确。仅修oracle为13、增加两项错误内部序号拒绝，self-test为24允许/8拒绝/22foreground及重传24/零UDP校验和24，均synthetic_only。旧原始结果与failure-observed.json保留，不拼入新正式四启动。

新批次完整入口为config_ring3_acceptance.py --full --output-dir target/network-config-ring3-errno13；增加每native阶段和完整guest组立即保存，避免后续验证失败丢失已完成证据。源码/工具/README/唯一账本重新冻结，正式JSON不存在前不认领交付。当前root负责本集成与QEMU，DHCP agent做applied租约DNS发布、DNS agent做EDNS流水线、IPv6 agent做地址失效退休；各独立树。Windows网络配置不动。

## 2026-12-02：配置正式门43679运行中，源码冻结743项

唯一活动整机批次session43679执行python -X utf8 -B -u tools/network/config_ring3_acceptance.py --full，输出目录target/network-config-ring3；743项source SHA256为7eb609d5846de8323b8bac8a8cc15b8a5c58abed279aa8d4bdff38eda487e251，39份历史JSON/2份模块契约冻结。查询841共享/14专项/2Network查询、565 native/8Rust反例/2C反例及no_std已实际完成，DHCP997 native/14专项及841共享已过，后续DHCP Rust反例/输出/deadline专项与4完整启动尚未全部完成，不认领Ring3 DHCP通过。源冻结期间不要改src/tests/tools/README/docs/network.md或模块README；本接续文件明确不在冻结内。

并行静态质量session75755已exit0：16个改动Rust文件rustfmt检查、根cargo clippy --offline --locked --all-targets -- -D warnings均成功，target/network-config-ring3/static-quality.json保存同源输入和原输出，drift0。main仍01abc6d，其他会话11个Shell文件原SHA实核全部相同。DHCP agent开发独立net_service用户态主体，DNS agent开发EDNS持久流水线，IPv6 agent先复现并修Service地址失效poll/close对账；三路均独立树，不碰root冻结，不QEMU、不改Windows网络配置。

## 2026-12-02：ip/netcfg真实Shell配置接线开发，尚未认领整机通过

root已按e0d62e83、023c84d6、13865e56、7fb2acbe精准no-commit接入查询/DHCP控制/单记录输出/查询授权与Cargo精确依赖门；11770df9仅新增独立配置抓帧oracle。新配置feature在未配置Ethernet上只授query/dhcp，不开阻止IPv4 epoch变更的TCP池，不隐含普通UDP/TCP权限。原静态getent/curl分支保持，由历史回执背书，本批不重计其公网成功。root配置分支cargo clippy --features network-config-probe -- -D warnings已exit0；不是启动证据。

新tools/network/config_ring3_acceptance.py包含同源native阶段、允许/拒绝镜像各初启/重启、立即保存原始capture以及完整六键全集/缺键反例。中央census更新841＝原811＋30项明确query/control身份。独立oracle自测已实际通过24允许/6拒绝变异及重传/零UDP checksum变体，均synthetic_only/fresh_boots=0，不能冒充真实DHCP。当前正式配置JSON尚不存在，未运行其4次完整启动，不认领Ring3 DHCP完成。

交叉审查已复现netcfg acquire控制调用跨绝对deadline却返回Bound会误成功；root已集成2ebc9b9的新鲜收后时钟门及旧app/三摘门对照。7b3124af修复oracle精确Shell foreground控制行，root实际100项合成反例通过；新runner精确核对capture原始命令仅允许串口改写，并逐项回放查询/DHCP/输出/deadline原生反例。即将冻结运行本批独立四启动；正式JSON仍不存在，不认领真实DHCP已过。DNS parser7aa6316e与resolver e5f95fe继续待独立集成；RA链终态0fc2d714通过382测试/80反例，尚未root集成，不冒充Ring3或公网。root加3子agent保持4路，只有root启动QEMU，Windows网络配置不改。

## 2026-12-02：DNS持久流水线正式双推，后续配置整机集成进行中

40482已完整exit0，44133独立只读verify已exit0，禁止再poll或重跑本批完整门。正式docs/network-user-dns-pipeline-acceptance-2026-12-02.json为milestone_passed，351152字节、SHA256 1ebd1ac97fc8ed2fea9779be8622cfb67d5fba29855a4569d735c8312fabf5ba。78库native/8摘门、旧one-shot20/原NET5组8192、fixture26/拆写反例1、生产server4场景502检查/旧close反例1及两权限镜像各初启重启4次完整exit33均已实际通过。正式ELF13360字节，零undefined/needed、4段及原16KiB/W^X门保持；不拿agent含EDNS的13392字节开发ELF充数。

720输入、38历史JSON、4契约保持原冻结；此前811共享仅继承，不重复执行/计数。每次完整capture已即时落盘，独立原始观察审计额外确认4份副本原始6键全集、身份/结果/非空完整UART与主回执一致，target/network-user-dns-pipeline-integration-confirmed-close/raw-observation-audit.json已往返验证。观察副本验证器目前逐键比较未限制键全集，删除副本键的secondary审计缺口不影响主回执对原始完整run/wire/场景的验证；交付前已独立补审实际副本，下一集成runner须收紧此门，不宣称旧工具已具备该防损坏检查。已点名19文件暂存并逐字节核对，以01abc6d20aaee9f73a9bbf25abf58c2ecb6df32b单中文提交、main保护快进并分别推Gitee/GitHub；实际git ls-remote已确认两端main相同。target/network-user-dns-pipeline-integration-confirmed-close/delivery.json已写后往返核对，主工作区其他会话11个Shell文件原SHA保持。

DHCP配置agent补query授权/pin边界及Cargo JSON精确依赖，IPv6agent收口三地址自主TCP、Pool/listener及生命周期；DNSagent转下一显式EDNS resolver单独增量，不修改本树冻结输入、不合并NSS/pipeline API。完整七项及用户态NET目标active；root独占QEMU，Windows网络配置不改。

## 2026-12-02：UDP确认关闭修复已精准集成，准备同源四启动

root已no-commit精准集成95a19c2296d19a98413488a116675b574e5ac854的app/tests/runner三文件，集成前逐字节核对旧parent与本树，集成后逐字节核对提交内容；未引入EDNS。正式wrapper新增生产server四场景/502检查及恢复旧关闭顺序的必要性门，保留原fixture26/日志反例；新增逐次capture即时保存和独立回放校验。AST与3项纯观察器建模检查通过，不计启动。源码720/历史JSON38/模块契约4预检通过；冻结source SHA256为378f7e65a597c9d7583ba82341c6fb6b279d1ab3c07b3c528a338b66215643e7，wrapper SHA256为f0b9b1694dd3fa9a2542e9db8773fad83b30f2529d729f51f6625bedb5000c8c。

下一唯一完整命令为python -X utf8 -B -u tools/network/user_dns_pipeline_integration.py --full --output-dir target/network-user-dns-pipeline-integration-confirmed-close。旧失败target保留，正式JSON尚不存在；修复后四次完整同源启动及独立verify前不得认领交付。此段记录明确不在冻结内；其他源码/工具/README/唯一账本冻结。root独占QEMU，三个agent独立树并行；Windows网络配置不改。

## 2026-12-02：DHCP已双推，DNS正式拒绝启动发现UDP生命周期缺陷

76018已终态exit1，禁止再poll或把它写为进行中；正式DNS流水线JSON未生成。允许权限镜像初启和重启均完整exit33，拒绝镜像第一启动在UDP对照回复入队后立即close，原Service清理撤销尚未出线的回复，客户端到期触发RING3_SOCKET_DEADLINE/exit35。不是Windows外网故障。失败观察与来源已保存target/network-user-dns-pipeline-integration/failure-observed.json（SHA256 75cc9089ee12ce77f12bc33fd889dc3ca9cac5c25d75df92902d3dd9b288b63e）；该次完整UART未落盘，只有工具输出摘录，不冒充完整raw日志。旧target及所有历史回执保留。

DNS agent正在独立树修正真实生产server：保留UDP能力至客户端接收并经原继承管道发D后再close，增加实际生产路径native生命周期测试与恢复旧顺序的必要性反例；不加sleep、不扩大deadline、不改原Service撤销语义。root为正式wrapper补每次启动即时写后回读日志，修复后新output-dir重新执行同源四次启动，不拼接旧源码的两次正例。DHCP agent继续精确Cargo依赖与query授权/pin门，IPv6 agent继续自动地址TCP；root加3 agent并发上限4，只有root启动QEMU，全程不改Windows网络配置。

以下为76018启动前记录，已被本段终态更正。

e3b885e8556934442a1ee665275fa5b5847d4640已单中文提交、main安全快进、分别push Gitee/GitHub，实际git ls-remote两端main均相同；target/network-dhcp-integration/delivery.json已写后往返回读，主目录其他会话11个Shell文件原SHA保持。正式DHCP回执SHA256为01a06ce48b636e2ceea2e5322d748b0761c873d1bed20906b8adf0d5355c4bb4，811共享/346核心/10必要性反例/4静态UDP兼容完整启动和独立verify已完成，不重复运行或计数。DHCP Ring3、NSS自动发布及长期配置服务不在本批结论内。

root已no-commit集成DNS持久流水线968a060b、夹具5b160e59及正式wrapper ec52f818，保留原SDK compiler-memory ABI。生产状态机/夹具/两处baremetal接线及全部runner已实读；wrapper补齐原开发复核缺少的完整场景/构建与内核身份/entry layout等门，720输入、38历史JSON及4份模块README现已冻结。唯一活动session76018运行python -X utf8 -B -u tools/network/user_dns_pipeline_integration.py --full，native78/8摘门、one-shot20/原NET5组8192、fixture26/拆写反例1已过，严格应用ELF已构建，正在允许镜像kernel build；四次真实QEMU尚未全部执行，正式JSON未生成，不认领本批交付。不得改冻结输入；本接续文件明确不在冻结内。此前811仅作为DHCP历史证据，不冒充本批重跑；EDNS 7aa6316e暂不混入本批。

DHCP agent正在收口op8独立授权及/bin/netcfg，14专项/835共享与C侧1040检查已报通过，最终必要性反例和提交尚未收齐；acquire只到Bound退出，不是常驻续租daemon。IPv6 agent在UDP自动地址冻结验收：原final-lifetime测试曾被新time退休行为掩盖，已恢复直接时钟故障注入的原隔离意图，原断言/脚本/生产门不改；旧exit1保留，完整终态前不认领通过。只读query/ip e0d62e83及RA/RS/candidate三个提交仍待root集成；TCP自动地址源码尚未开始。root加3 agent共4路已满，root独占QEMU，Windows网络配置不改，完整总目标active。

## 2026-12-02：NSS已双推，DHCP同源集成正式门及独立复核通过

c7a03ee0bed649d8732c846e001352e6c8e35a30已合main，分别推Gitee/GitHub且实际ls-remote核对一致。正式NSS回执SHA256为82f770daa0ba337d82579e3f951c367142b345d543066908e068c11f58949ab7，独立USER_NSS_INTEGRATION_RECEIPT_OK通过；42 native、8 NSS必要性及1旧诊断实现反例、4次完整启动均已完成，不重复计数。日志统一单次完整write，旧失败回执保留。

root已no-commit集成DHCP7240d145/f5943e88及中央811身份台账，完整session83702已exit0，禁止重复poll或重跑正式全门。811共享、346核心、83根网络Runtime、208根用户Runtime、no_std/格式/严格Clippy、10项摘门及4次完整静态兼容启动均实际通过。正式docs/network-dhcp-acceptance-2026-12-02.json已生成，独立命令输出DHCP_INTEGRATION_RECEIPT_OK shared=811 core=346 dhcp=28 controls=10 recorded_boots=4 fresh_boots=0 dhcp_ring3=0。输入源码/工具/README/network账本冻结，37份历史JSON原字节保持；dhcp_integration.py最终SHA256 e02de86bdaa59d1f05d886a7c32f9ee46661b7d3c40a9dcb1ab570ac71ac7fa9。四启动仅UDP4/UDP6静态兼容，不是DHCP Ring3；DHCP系统DNS发布/租约持久化仍未完成。下一步点名暂存、逐字节审查、单中文提交、main保护快进及双推/ls-remote，完成前不认领远端交付。

待root集成：DNS持久流水线968a060b及独立Ring3夹具5b160e59（78 native/8摘门/fixture26，真实启动0）；只读query与/bin/ip e0d62e8371c5178dc6ab0af3529f70e8ce56905f（821共享、native1199、6摘门、ip.elf9920B，真实Ring3未跑）；RA8cf40dd3、RS24775cb、SLAAC候选f69fdc89。IPv6 agent在独立树收口自动地址UDP：370核心已过，严格67反例尚未全部通过，不称交付。

root加3 agent已占满4路并发。DHCP op8独立控制权限与/bin/netcfg继续；用户态显式EDNS解析器7aa6316e已完成103 native/10摘门及旧API回归并暂停扩展，尚未接收发/真实启动；IPv6自动地址UDP后续TCP继续。DNS agent转为只读交叉审查/集成协助，不增加agent、不碰root冻结输入，root独占QEMU。主目录其他会话11个Shell文件保持原样。完整七项及用户态NET目标active，全程不改Windows网络配置。

## 2026-12-02：Shell NET已双推，用户态DNS TCP回退集成验收完成待交付

77e2ff8d37109f65b4a0b652bad9458c02bd6404已合main、分别push Gitee/GitHub，并实际ls-remote两端main与本地相等；target/network-shell/delivery.json已往返回读，主目录其他会话11文件原SHA保持。原Shell正式8启动及独立verify不重复。

root已no-commit接入9e3433ee用户态DNS TCP回退；9754完整exit0，20 native/原5组8192及私有hub允许/拒绝两镜像各新盘/重启共4次完整exit33。76509完整exit0，782共享、根库Runtime/User、no_std/格式/严格Clippy通过。3项新必要性对照均编译0、指定业务断言1。正式docs/network-user-dns-acceptance-2026-12-02.json已收集成功，保存原699执行输入与后补文档/验证器快照，生产/测试/原执行工具逐字节相同，未重放命令。下一步独立verify、点名17文件、单中文提交/main保护快进/分别双推并ls-remote；尚未完成前不认领交付。

agent提交待集成：NSS ce418c5d及双尾点fix18d415d5；DHCP7240d145及冲突fix f5943e88（346网络/10反例）；RA8cf40dd3及RS24775cb（338网络/31反例）。三个agent继续独立DNS持久流水线、只读配置查询/ip、SLAAC候选DAD及后续真实数据面，不增加并发agent。root仍独占QEMU，完整七项目标active，Windows网络配置不改。

## 2026-12-02：Shell NET正式8启动与独立复核通过，准备交付

15340已exit0，禁止重复poll/完整验收。正式docs/network-shell-acceptance-2026-12-02.json为milestone_passed，962219字节，SHA256 d449920813295b38ce29ddcc857e871eab32fc39ba17ec20fa18c598e648a660；独立命令已实际输出NETWORK_SHELL_RECEIPT_OK shared=782 boots=8 grant=required tls=false。693输入、678原保护源码、33历史JSON保持；782共享/根库318+82+208/no_std/格式/严格Clippy、新CLI19/旧5组8192及真实ABI摘门通过。

四次正例分别为INTx/块设备MSI-X共存下百度HTTP200与YouTube HTTP301，均真实Shell DNS→TCP→HTTP、完整wire/自己的命令窗口/零引用及DMA回收。无授权真镜像两命令失败且零NIC帧；两种内存ABI链接方式各自9类Ring3检查通过。原自动外网及原UDP4新盘/重启回归也完整exit33，共8次；不外推HTTPS/视频或整个七项完成。当前准备点名18文件、暂存原字节比对、单中文提交、main保护快进与分别双推/ls-remote，具体交付提交待Git实证。

跨agent交叉审查已确认NSS双尾点P2与DHCP ApplyBlocked期间候选冲突P1，分别交作者修复；原9e3433ee/ce418c5d/7240d145不amend，新fix另提交，原回执保留；root尚未集成这些源码。RA agent继续RS有界请求，12新测试与原RA合计338已过，17新反例加14旧反例/无增量目录环境告警Clippy继续。整体目标仍active，Windows网络配置不改。

## 2026-12-02：四路并行，Shell NET正式门15340进行中

已交付基线adb4eff8699deca1d9e27fd8c123d09c66a99402此前已合main、分别推Gitee/GitHub并ls-remote核对；父子公平782项/26启动不重复交付。root继续在network-stack，新增真实Ring3 getent/curl，开发30358已完整exit33，百度DNS/HTTP200、19帧、TX707/RX3651、零引用与原DMA回收通过。

统一修复SDK标准编译器内存ABI：四个hidden weak aliases复用原el_mem*并兼容原Shell contract strong包装。当前CLI13408B、默认probe7904B、contract覆盖probe7936B；移除ABI的实际构建131672B被原16KiB门拒绝。原强alias开发46589在Shell链接重复符号处exit1，未启动来宾；4587为修复命令窗口wire漏门主动停止，两个session禁止再poll。现wire按GETENT/CURL独立窗口与各自DNS因果校验，五类日志反例；两个内存probe均有自身唯一退出码和成功输出，四项模型反例已过。

当前唯一root活动完整门为15340：python -X utf8 -B -u tools/network/shell_acceptance.py --full。目标782共享、根库318/82/208、no_std/格式/严格Clippy、CLI19与旧5组8192、真实ABI摘门、8次完整启动。源码/README/唯一账本及工具冻结；正式docs/network-shell-acceptance-2026-12-02.json实际存在、milestone_passed且独立verify之前不认领交付。

三个agent共占满4路并发：RA首提交8cf40dd3完成326测试/14反例/严格Clippy，已转RS请求有界核心；DHCP首提交7240d145完成24专项/341网络/7反例/严格Clippy，现交叉只读审DNS/NSS；DNS首提交9e3433ee和NSS独立ce418c5d，20/36 native、NSS7反例及各4次Ring3均通过，现交叉只读审DHCP。上述提交均尚未由root合main或推送，中央矩阵不能提前认领。root正式Shell门后逐项审查集成与同源复验。整体七项与用户态NET仍active，全程不改Windows网络配置。

## 2026-12-02：父子争用完整验收与独立复核通过，准备交付

54774已exit0，禁止再poll或重复完整门。正式docs/network-fair-process-acceptance-2026-12-02.json已生成，6091752字节，SHA256 2fd46819e325e6ee646c598846fe58210eba8a775d7f76c9bfdf264eb7d43afc；独立verify实际输出FAIR_PROCESS_RECEIPT_OK shared=782 boots=26 inherited=real_child fifo=rejected retained=rejected。684输入/32历史JSON/676原保护源码保持；根库Network318/Runtime82/User208及no_std、格式、严格Clippy通过，26次均完整exit33。四次父子公平正例均[244,12]数据包、最大字节前缀差2646小于固定2756；实际FIFO两次差148680准确拒绝，父保留引用两次准确保持Creator并触发Inherited归属断言。

用户现已明确授权三个子agent并行，分别负责RA路由/前缀生命周期、DHCP受限bootstrap与原子IPv4配置、用户态DNS真实TCP回退；独立worktree隔离开发，中央能力账本由根agent统一集成。用户优先可体验的启动→网卡/地址/路由→ping→DNS→HTTP命令行链路，根agent在本交付后优先推进Shell NET并负责集成，RX归属设计保留后续；NAT/桥接/VPN/无线不抢占该链路。尚未领用新worktree前三个agent只读，不碰本冻结输入。整体七项与完整用户态NET仍active，Windows网络配置不改。

以下为本轮验收前状态，交付提交和双远端以Git实证为准。

8c7017e640eb34f81f85df5080cd81e05e13747a已合main，分别push Gitee/GitHub，实际git ls-remote两端main均与本地一致。原15890及开发12309均已终态，禁止再poll。主工作区另一个会话的11文件原SHA256保持，源码不混入网络提交。

父子夹具拆为src/user_runtime/apps/network/fair_process.c和fair_process.h，原network.c与16KiB门不动。开发两次完整exit33、[244,12]数据分配、最大前缀差2646/固定2756、父TaskKey[1,1,15]及子[1,0,27]归属均已实际核对；12309最后JSON往返因TaskKey元组变列表失败，未称整轮通过。修正为JSON原生列表后，现场重解原落盘两启动完全一致；正式门重新实跑。

当前唯一活动session54774执行fair_process_acceptance.py --full，正式目标docs/network-fair-process-acceptance-2026-12-02.json。684输入、32历史JSON和676保护源码冻结；目标782共享、根库/no_std/格式/Clippy、26次完整启动，包含实际FIFO及保留创建者引用两个镜像反例，正式回执加独立verify前不认领完成。源码、工具、README和唯一能力账本不再修改，当前只写本记录和target既有活动计划。下一生产增量为双族UDP完整RX来源/原任务桶收费，再补TCP listener/stream和分片重组成本，设计在活动计划中。RX及多队列/SMP等完整七项、用户态NET继续active，Windows网络配置不动。

## 2026-12-02：真实NIC完整验收通过，准备提交

15890已exit0，禁止再poll或重复完整门。正式docs/network-fair-nic-acceptance-2026-12-02.json已生成，3349683字节，SHA256 c5754842c4664b968ecd8d4a2a14a1b2d20d78d5549d71381806d445e55bdbbb。独立verify实际输出FAIR_NIC_RECEIPT_OK shared=782 boots=18 fairness=real_wire fifo=rejected。782共享、根库Network318/Runtime82/User208、no_std、格式及严格Clippy通过；681输入冻结、31历史JSON与670原保护源码保持。

INTx/块设备MSI-X共存正例各初启与重启，四次均256数据/256 ACK、517帧，前253次两socket持续积压，最大前缀差2646小于固定2756；两次FIFO镜像严格构建/Clippy与完整exit33后，实际差148680被同一公平判据拒绝。原UDP4/TCP4/listener4/UDP6/TCP6/listener6各两次完整exit33和逐帧原归属篡改门保持。NIC仍共享PIC INTx，争用仅同进程两socket，未冒充不同进程、RX归属或SMP完成。

源码/工具/README/唯一能力账本保持该验收原字节。当前准备点名13文件暂存与逐字节核对、中文提交、main安全快进、分别推送双远端和ls-remote。此前058ba8a已交付不重复。下一增量优先补实际不同进程socket争用与继承者收费证据，再继续RX归属、多队列/SMP及其余覆盖矩阵；总目标继续active。D盘其他会话11文件不动，Windows网络配置不改。

## 2026-12-02：公平Service已交付，真实NIC增量完整门准备

058ba8a59d88ca10c172416edf80397d47e78cf7已单中文提交、main安全快进、分别推Gitee/GitHub；实际git ls-remote两端main均与本地一致。此前17文件逐字节暂存审查及独立FAIR_SERVICE_RECEIPT_OK通过。主目录其他会话11文件哈希保持，wire文件仅索引状态刷新后安全快进，没有提交或还原Shell改动。

后续真实NIC默认transmit_fair，新增同进程两独立UDP socket持续争用夹具。1994首次开发因原32槽/30秒历史满而exit1，不计通过；采用原显式forget接口，仅私有测试在实际ACK经过原ingest后退休对应本地数据/ACK凭据，容量和期限未改。96297两次完整INTx启动及517帧独立判据通过；随后增加真实NIC空闲机会门，要求实测charged=completed。6050相同新节拍的FIFO对照两次完整exit33、每次最大字节差148680被原2756上界准确拒绝。上述session均已结束，不再poll。

接下来冻结README、唯一账本、工具和源码运行fair_nic_acceptance.py --full，目标docs/network-fair-nic-acceptance-2026-12-02.json；782共享及18次完整启动后独立verify、逐文件审查、单中文提交/main快进/双推/ls-remote。正式回执不存在就是本增量尚未验收交付。NIC仍共享PIC INTx；MSI-X仅块设备共存，RX归属和多队列/SMP等完整七项继续active。

## 2026-12-02：Service公平核心完整验收通过，准备交付

23072已exit0，禁止再poll或重复启动。正式回执docs/network-fair-service-acceptance-2026-12-02.json已生成，独立--verify-receipt实际输出FAIR_SERVICE_RECEIPT_OK shared=782 controls=8+3 boots=12 nic_fair=false；782共享、根库Network318/Runtime82/User208、no_std、格式、严格Clippy、11项必要性对照、原六协议12次完整exit33及48项逐启动归属日志篡改拒绝通过。正式回执SHA256为e6a1c2d93fddd214728f24ad0684d302f10e939c37b752f85995ba716116a7e5，30份历史JSON/663份原保护源码保持。

已逐项审查本增量：原队列/Runtime/IoShaper复用、实际owner、同流FIFO、失败完整费用、单后端尝试及单包refill饥饿均有正反例。接下来点名17文件、核对暂存原字节、单中文提交/main安全快进/分别推送并ls-remote；交付精确提交与远端证据以Git和target/network-fair-service/交付记录为准。提交前HEAD仍813eacc；其他会话Shell改动不纳入。下一增量为SocketProbe真实NIC公平接线和可证伪Ring3持续争用，设计见target/network-wire-attribution/task_plan.md。整体七项与用户态NET继续active。

## 2026-12-02：同源完整验收23072

96695已exit0，11项完整必要性对照及JSON往返完成，证据target/network-fair-service/controls-development-final.json。35632严格全目标Clippy已exit0。当前唯一活动session23072运行fair_service_acceptance.py --full --controls-receipt上述证据 --qemu D:/develop/workspace/rust_workspace/elara_os/target/platform-tools/qemu-20260811/qemu-system-x86_64.exe --zig D:/develop/workspace/rust_workspace/elara_os/target/platform-tools/zig-x86_64-windows-0.14.1/zig.exe --receipt docs/network-fair-service-acceptance-2026-12-02.json。工具逐项重建并核对精确mutated compiler input及所有同源/历史/依赖后复用11项，继续实跑782共享/no_std/Clippy/根库和原六协议12次完整启动。源码/README/能力账本/工具冻结，正式回执及独立verify之前不认领本里程碑通过。

## 2026-12-02：完整对照96695进行中

25046已exit1：前七项正确失败，第八项反例没有还原旧的turn_open=false而未命中，不能认领正式通过。已仅修反例构造，生产实现/测试判据不变；39200单门已exit0，严格编译后的原缺陷精确命中single-packet refill must not monopolize断言。当前唯一活动session96695执行fair_service_acceptance.py --controls --receipt target/network-fair-service/controls-development-final.json；全部11项完整回执通过后，以相同源码--full --controls-receipt该文件续跑782共享/no_std/Clippy/根库及原六协议12次完整启动，不重放已完成整批。源码、工具、README和账本继续冻结。

## 2026-12-02：当前公平Service正式验收25046

已交付HEAD/main/双远端main现场核对均为813eacc4a5f5b4a0dad47ff25b74ee425346e2ba。当前公平Service增量未提交；单包refill游标饥饿的两个新增测试先0通过/2失败，修复后Runtime完整82通过/0失败。正式session25046运行fair_service_acceptance.py --full，目标docs/network-fair-service-acceptance-2026-12-02.json，要求782共享、11项严格业务对照及原六协议12次完整启动；尚无正式结果，不认领通过。源码、工具、README、能力账本冻结，仅本记录和target活动计划可更新。

用户已授权清理无用旧包：已删除两个已核查目录内47个旧ZIP，共861396641字节，剩余0；旧包HEAD均在main历史内，唯一旧路径flow.rs已迁为flow/mod.rs，仅模块说明更新。下文旧归档路径、半小时保存安排及保留要求均为已失效历史，禁止据此恢复周期操作或再次提醒用户；源码/Git/正式回执均未删除。后续只汇报网络开发实际进展。

## 2026-12-02：准确选帧核心完整验收与独立复核通过

正式session13093已exit0，不再轮询或重复启动。正式回执docs/network-selection-acceptance-2026-12-02.json已生成，独立命令输出SELECTION_RECEIPT_OK shared=767 controls=13+31 boots=12 fair_queuing=false。672份当前冻结输入、657份原保护源码及29份旧JSON逐字节核对通过；原751项加16项新守卫、根库Network318/Runtime67/User208、no_std、格式及严格Clippy通过。44项必要性对照均先严格编译，再命中指定业务失败；六协议各新盘/重启共12次完整exit33，逐帧费用及48项日志篡改拒绝通过。

本次只交付原四深度队列候选/非队头提交及同流、分片、代际保序基础。fair_queuing=false、service_uses_selection=false；实际SocketProbe仍走原FIFO收费，RX仍worker，完整七项及用户态NET仍未完成。提交/双推证据以Git和target/network-selection/交付记录为准；下一步是原Service的实际wire字节公平调度与争用验收，设计约束已写target/network-wire-attribution/task_plan.md。

用户已取消断电周期保存，保持stopped_by_user/next_save_due=null，不运行checkpoint.py、不生成恢复ZIP、不建任务；旧恢复包保留。本记录是普通开发记录。Windows网络配置不改，不触碰其他会话源码，不派子代理。

## 2026-12-02T12:39:16.123526+08:00 准备准确选帧核心正式验收

此前18e2cf558c32e55b2a3e777345ec701cb6f3f458已交付main及两个远端，不能重复提交。本轮候选/非队头记录发送核心在codex/network-stack开发，原队列四深度及每流/分片顺序保持，未接Service公平调度。开发根库318项Network及767共享测试已通过；十三项新摘门已严格编译并命中指定业务失败。共享完整门因新增测试三处Clippy写法告警曾exit1，现只修正测试写法、增加no_std反例的测试std声明，未放宽生产门或期望；正式767/44门/六协议12次完整启动尚需全部通过并独立verify，之前不得认领交付。

正式入口tools/network/selection_acceptance.py，回执目标docs/network-selection-acceptance-2026-12-02.json。恢复先查Git、正式回执独立verify及target/network-wire-attribution/task_plan.md中的活动session；旧开发71543已exit0，20724已exit1，不重复poll。只完成并验收本核心后才单中文提交、main快进、分别推Gitee/GitHub及ls-remote；整体网络/用户态NET、字节公平、多队列/SMP继续in_progress。

用户再次取消断电恢复，现场RUNNING_CHECKPOINT_PY=0，periodic_power_recovery=stopped_by_user且next_save_due=null。不运行checkpoint.py、不生成双盘ZIP、不建任务，旧包保留；此文件只是普通开发与历史记录。Windows网络配置不动，不碰D盘其他会话文件，不派子代理。

## 2026-12-02T12:04:47.010335+08:00 实际wire计费完整门及独立回读通过

session78078已实际exit0，不再轮询或重复启动。正式docs/network-wire-charge-acceptance-2026-12-02.json已生成，独立--verify-receipt输出WIRE_CHARGE_RECEIPT_OK shared=751 controls=10+21 boots=12 fair_queuing=false。751共享、根库Network302/Runtime67/User208、独立no_std和严格Clippy全部通过；31项新旧必要性对照严格编译后命中指定业务断言，六协议十二次完整exit33及48次逐启动日志篡改拒绝通过。28份旧JSON和648份原保护源码原字节保持，当前冻结667文件；回执SHA256为4d564dcbcd74890100721449febae2b2de86533f1b873ae1e72202f66c0cb51e。

本轮准确范围是原Service/Runtime/Session/VirtIO的socket出站FIFO真实计费，包含准确accept进程、pending listener、继承引用与显式Control分账；RX仍worker，公平排队及多队列/SMP未完成，完整七项和用户态NET仍在进行。下一步逐文件复审后的单中文提交、main安全快进、分别双推和ls-remote；恢复时先核对git log/main/双远端与target活动计划，已交付则不重复提交。后续公平服务设计已写target/network-wire-attribution/task_plan.md。

断电恢复周期已取消，不运行checkpoint.py、不生成双盘ZIP、不建任务。旧恢复包和其哈希仍是历史；普通开发记录继续，Windows网络配置未修改，不动D盘其他会话文件。

## 2026-12-02T11:48:17.861889+08:00 正式完整门运行中

唯一活动session78078，命令tools/network/wire_charge_acceptance.py --full，正式目标docs/network-wire-charge-acceptance-2026-12-02.json。源码、工具、README及docs/network.md保持冻结；只更新普通活动记录。目标751共享、Network302/Runtime67/User208、no_std/Clippy、十项新门加二十一项旧门、六协议新盘/重启共十二次完整exit33。正式回执及独立verify之前不得认领交付。此前开发session49313已exit0，不再轮询；58378/15531/84771也已全部结束。

现场再次确认RUNNING_CHECKPOINT_PY=0，周期恢复stopped_by_user且next_save_due=null。两目录最后ZIP修改时间仍10:28:03/10:28:05，无新恢复包，不建定时任务。Windows网络配置不改。

## 2026-12-02T11:46:49.951099+08:00 实际wire接线完整门准备

58378已exit0：751共享、根库Runtime67/User208、独立no_std、严格全目标Clippy通过。84771已exit0：真实listener6新盘/重启两次完整exit33，逐帧计费及四项篡改通过。15531因检查器错误要求custom-message panic含英文assertion而exit1，不计通过；已按准确业务消息、测试FAILED及exit101收紧。49313余四项已全部严格编译后命中指定断言，exit0，开发回执controls-development-3.json已生成。所有这些session均已结束，禁止再poll。

两个新tests.rs已显式导入core::matches并通过指定格式检查。README及唯一能力账本已更新，下一步冻结源码工具与账本跑完整751/31门/12启动，独立verify，逐文件复审、单中文提交/main安全快进、双推及ls-remote。当前尚无正式回执，每socket只接出站FIFO，RX仍worker、公平队列/SMP仍待做。

用户已取消周期断电恢复：不运行checkpoint.py、不生成ZIP、不建定时任务，旧恢复包及历史哈希保留。普通开发记录继续，不改Windows网络，不动其他会话工作区。

## 2026-12-02 11:15：Runtime归属选择完整门及独立复验通过

session99637已实际exit0，不再轮询。正式回执docs/network-socket-owner-acceptance-2026-12-02.json已生成，现场独立执行--verify-receipt输出SOCKET_OWNER_RECEIPT_OK shared=739 new_controls=11 old_controls=10 boots=12 per_socket_wire_charging=false。逐文件复审确认原入口仅增加声明与导出；十一项新摘门和十项原Egress摘门均严格编译后命中指定业务assertion，原六种协议各新盘/重启共十二次完整exit33，二十七份历史JSON及原受保护源码保持原字节。此次只交付同provider、准确网络引用的创建者/存活继承者选择，实际每socket wire收费、公平队列和SMP仍未完成。

下一步为本里程碑点名暂存、中文提交、main安全快进、分别双推并实际ls-remote核对，完成后回到codex/network-stack继续真实Service/Runtime/VirtIO接线。后续必须明确实际accept调用者、pending listener子流及最后引用关闭后FIN/ACK的费用路径；不把listener创建者冒充accept者，不允许Unreferenced隐式借worker。

用户再次确认无停电；周期断电恢复包保持stopped_by_user，next_save_due=null，清空已退出的active_session。旧包和旧source_entries/head属于最后一次恢复快照，不伪称新包或重写历史。正常开发与本接续记录继续，不再运行checkpoint.py、不建定时任务、不改Windows网络配置。

## 2026-12-02 11:02：Runtime归属选择完整验收中

Egress来源核心6a04297d77f65dcc8266e4679f6c382da065322d已合main，分别推送Gitee/GitHub并实际ls-remote核对一致。当前仍在原network-stack worktree、codex/network-stack分支，新增src/user_runtime/sockets/ownership的特权选择核心及十项测试；先实跑九项根库通过，再补继承者原桶收费并严格编译独立harness后十项全过。十一项开发摘门全部严格编译后命中指定assertion，session75901已exit0，开发回执target/network-socket-owner/controls-development-1.json。

唯一活动完整门session99637，命令为tools/network/socket_owner_acceptance.py --full，目标docs/network-socket-owner-acceptance-2026-12-02.json；源码、工具、README/network账本冻结。目标739共享、根库Network300/Runtime57/User208、no_std/严格Clippy、十一项新门及十项原Egress门和12次原六协议Ring3新盘/重启。正式回执不存在且独立verify未过前不得认领。若通过则逐文件复审、中文提交、main快进、分别双推及ls-remote；git switch/merge/add继续使用core.autocrlf=false防止已验源码换行变化。

API按同ServiceKey、准确网络kind/object、owned及有效权限和原io_owner门选择Creator/Inherited/Unreferenced；创建者不再持有后选Pid最小的存活持有者，覆盖task槽位重用、dup/fork/exec/CLOEXEC、Executing/Zombie和退出。它尚未接到实际Service/VirtIO wire；每socket wire收费、公平队列和SMP仍待做。测试编写前已读原生命周期/句柄门，没有修改原预算或阈值。新Python反斜杠曾有显示歧义，未改写源码，已用AST提取正则并打印码点且实测识别测试身份通过。一次rg误猜adapter.rs不存在，后续不引用该路径。

周期断电ZIP已停止，旧包保留；只更新普通开发记录，不再运行checkpoint.py。Windows网络配置未改，不动D盘其他Shell会话改动，不派子代理、不建定时任务。

## 2026-12-02：Egress来源核心完整验收与独立复验通过

完整门session92864实际exit0，正式回执docs/network-egress-acceptance-2026-12-02.json已生成并独立执行--verify-receipt，输出EGRESS_RECEIPT_OK shared=729 new_controls=10 old_controls=15 boots=12 per_socket_charging=false。六种原协议各新盘/重启完整exit33，原Runtime57/User198/Network300、no_std及严格Clippy通过；26份历史JSON与原受保护源码保持原字节。三份Python AST通过，src/tools中无__pycache__，318处本地文档引用全部存在；第一次引用扫描正则误转义导致计数0，判据未采信，改为字面扫描并断言数量超过300后才认定通过。

此次只完成原完整出站报文来源、TCP transport epoch、双族tuple和真实分片费用观察；没有实现按socket收费、公平排队或SMP。下一步仍是同provider/网络类型/活引用的Runtime owner与继承接管，再接原Service/VirtIO费用与公平服务。用户已取消周期断电备份；不再生成双盘ZIP、不建自动任务，旧备份保留。Windows网络配置未改，本轮仅私有hubport，无新增公网连接。

## 2026-12-02T10:37:44+08:00：用户取消断电备份，网络工作继续

用户明确没有停电了，停止每半小时的手动双盘恢复包。没有创建定时任务；不再调用checkpoint.py生成周期ZIP，已有包不删除。最新检查点next_save_due已清空并标记stopped_by_user。网络完整验收session92864继续，源码与能力账本仍冻结；不得误停测试或把取消备份理解为取消网络开发。

## 2026-12-02T10:32:01+08:00：Egress完整门运行

42207已实际exit0，余四项开发反例先严格编译并命中指定assertion；此前前六项在8865已达到同一要求。当前唯一完整门session92864，正式目标docs/network-egress-acceptance-2026-12-02.json；尚未生成回执，不能报告交付。README/network唯一账本与全部源码工具冻结，只允许本记录及target计划变更；729共享、根库、no_std/Clippy、十新十五旧对照和12次六协议Ring3回归待完整执行后独立verify。原历史26份JSON不改，不动Windows网络或D盘Shell改动。

下一步完整通过则逐文件复审、点名中文提交/main安全快进/双推ls-remote；再做原Runtime按同provider/网络类型/活引用确定owner及继承接管。10:27双盘ZIP1307文件往返通过，下一到期10:57，以checkpoint-latest.json为准。已退出的旧session禁止重poll。

## 2026-12-02 10:27 接续：原队列Egress来源开发中

已核对10:11检查点，IPv6共享backlog真实Ring3由d2d5f77交付，main/双远端当时一致。网络worktree存在；D盘仍是Shell会话分支与其改动，不碰。当前未提交src/network/egress及engine/egress是本任务接续增量。十项专项曾实跑全过；随后加强TCP epoch/未绑定控制帧与历史回调守卫，待完整同源重跑。首轮分片夹具误用send_udp，已读原禁止分片门，仅改为已有send_udp_fragmented，不改生产容量/预算。

新tools/network/egress_acceptance.py开发反例：53214实际exit1，IPv6端口变异未消费peer而被-D warnings拒绝，不算通过；仅修变异消费后8865正在重跑全部十门。恢复先读该活动session，不重复旧退出session24184/18696/53214。新完整门尚未跑，无正式Egress回执；不能认领按socket收费、公平排队或SMP。旧26份JSON保持。下一步十门成功后更新README/唯一账本，冻结完整729共享、根库Network300/Runtime57/User198、no_std/严格Clippy、十新门/十五旧TCP6门及原六种协议12次Ring3新盘重启；独立verify、逐文件复审、单中文提交、main快进、分别双推与ls-remote。随后继续真实Runtime owner/继承接管和Service/VirtIO公平收费。

Windows网络不改，外网测试仅原QEMU路径和百度/YouTube；这次开发新公网连接0。每半小时手动双盘可恢复ZIP，不建定时任务、不派子代理；最新精确时间、phase、source_entries及两份ZIP以target/network-dns-pipeline/checkpoint-latest.json为准，活动计划target/network-wire-attribution/task_plan.md。

## 2026-12-02 10:09：真实IPv6共享监听完整门及独立回读已通过

session95757已实际exit0，禁止再轮询。新正式回执docs/network-listener6-ring3-acceptance-2026-12-02.json已现场独立verify：LISTENER6_RING3_RECEIPT_OK shared=719 boots=20 listener6_boots=8 regressions=10 hardware_controls=2 oracle_controls=12。18次完整exit33含原Shell/块设备/OOM/重启留存，两次实际Ring3反例严格构建后指定exit35；四组合新场景每次均独立核对两条流512/384字节、DAD/ND、4个FIN反向ACK和12项篡改。25份历史JSON和647份保护源码原字节通过，源码无pycache，315处本地文档引用与两份Python AST、diff空白已复验。

当前准备逐文件复审后的单独中文提交、main安全快进、分别双推及实际ls-remote；尚未提交前HEAD仍e0418f5。README/network账本及全部验收输入保持冻结字节，不能修改旧JSON。完成后继续每socket wire任务归属/公平服务；原外网历史已重新独立解码，百度HTTP200、YouTube301，未产生新外网连接，不把它说成HTTPS/TLS完成。整体七项和完整用户态NET仍在进行。

## 2026-12-02 10:02 接续：真实IPv6共享监听完整验收仍在运行

现场已接回活动 session95757 / Python PID31708，命令为 listener6_ring3_acceptance.py --stage full；不要重复启动。四组合8次新盘/重启已到达完整exit33，当前继续严格构建两项指定故障反例，再跑UDP4/TCP4/listener4/UDP6/TCP6共10次旧协议启动；尚未生成本轮正式JSON，不能认领完成。README、network能力账本及全部源码/工具保持冻结；只更新本恢复记录和target计划。最新HEAD/main仍e0418f5，Shell工作区的改动属于其他会话，不碰。

下一步：读95757最终结果，若成功，独立verify正式回执、逐文件复审、中文提交、安全快进main、分别推Gitee/GitHub并实际ls-remote核对；完成后继续每socket wire任务归属/公平服务。原外网证据为百度HTTP200及YouTube跳转，HTTPS/TLS仍未交付。每半小时手动保存双盘可恢复ZIP，不建定时任务、不派子代理、不改Windows网络。

## 2026-12-02T09:47:15+08:00 Runtime已交付，继续真实IPv6 backlog Ring3

提交e0418f530b5335da657cc8bbb85a49e8f1961fbc已合main，分别推送Gitee/GitHub，实际git ls-remote均与本地逐字一致。禁止重复旧提交/旧完整命令。target/network-listener6-ring3/candidate-development.json已存在，两次完整exit33；新独立oracle现场复验两连接512请求/384响应、DAD/ND及4个FIN反向ACK、原OOM真实工作集证据通过，12项日志篡改被拒绝。这仅是target候选开发证据。下一步最小迁入4项候选文件，正式同源多组合/旧场景/硬件对照后独立verify与单独交付。


## 2026-12-02T09:44:06+08:00 IPv6 listener Runtime完整门已通过，正在交付

上一轮完整命令已实际exit0；正式docs/network-listener6-runtime-acceptance-2026-12-02.json已独立verify：LISTENER6_RUNTIME_RECEIPT_OK shared=719 new_controls=18+2 old_controls=34 sdk_cases=50 listener6_ring3=false。正式SHA256 b1fb35ec1d3dffda1b45e0783751f81875b017cd7a14af023b0abb71225dca15。719项共享逐名保留原702加17；根库Network290/Runtime57/User198、no_std/严格Clippy/指定格式、18新Rust+2C+26旧Runtime+8旧核心门通过。没有新增QEMU启动，不外推IPv6 backlog Ring3或公网。现场无活动网络验收进程，旧71883已结束，禁止重试轮询。

逐文件复审后准备点名中文提交、main安全快进、分别双推和实际ls-remote；HEAD目前仍2e5f35c。冻结README/network账本/源码/工具及历史JSON原字节；本记录和target计划允许更新。下一里程碑真实IPv6共享监听/backlog Ring3，随后继续单一能力账本覆盖矩阵。Windows网络不改，不派子代理、不建定时任务；继续手动半小时恢复包。

## 2026-12-02 09:26 接续：修正反例后重跑完整门

上一轮73902已结束，现场无活动网络测试进程；不能再poll。其accept6-operation变异因V6枚举未构造导致-D warnings编译失败，整轮不能认领通过。现仅修反例构造，保留V6构造但仍故意把op6分发成V4；session34780已exit0，实际严格编译成功后指定accept6断言exit101。生产源码及断言/编译标准未放宽。即将冻结README/network账本/全部源码工具，重新完整719共享与54门；尚无本轮正式回执。下一步独立verify、逐文件复审、中文提交/安全合main/双推ls-remote，再接真实IPv6 backlog Ring3。所有半小时保存仍手动完成，不改Windows网络、不派代理、不建定时任务。

## 2026-12-02T09:12:09.376056+08:00：IPv6 listener Runtime 正式完整门运行中

17项新守卫已严格编译全部通过；50组实际C SDK编码模型及2项指定编码反例已通过；3项开发Rust摘门已严格编译命中指定assertion。完整门唯一活动session73902，尚无正式回执。README/network账本和全部源码工具已冻结，正在重跑719共享、根库Network290/Runtime57/User198、no_std/严格Clippy及18新Rust+2C+26旧Runtime+8旧核心，共54项门。不能将开发通过当作完整门；不能轮询已结束20555/89302/3371等旧session。

修订：首轮Clippy只因嵌套if失败，已等价折叠后由正式full重新验收；全仓fmt --check的旧格式差异未修改无关文件。下一步full完成后独立verify、逐文件审查、点名中文提交、main快进、分别双推与ls-remote，再接真实IPv6 backlog Ring3。冻结期间只更新本接续记录及target检查点，不改历史JSON或源码。

## 2026-12-02 交付后继续：IPv6 listener 原 Runtime / ABI / SDK

现场独立复验上轮正式回执 LISTENER6_CORE_RECEIPT_OK shared=702/new_controls=8/old_controls=15/boots=10；HEAD/main 及 Gitee/GitHub 实际 ls-remote 均为 2e5f35c8dd4a61a1daba7b08af38b083535683b4。上节“准备交付”已经完成，不再重复提交或轮询历史 session8959。

当前正在接 syscall49 protocol8/op6、独立 TcpAccepted6 和 20 字节 peer；复用原监听/流描述、四槽 Pool、TCP6 policy 和用户内存 pin/预算/阻塞门。尚未形成新正式回执，不算里程碑完成。开发计划及错误记录在 target/network-listener6-runtime/task_plan.md；手动保存入口 target/network-listener6-runtime/checkpoint.py，最新精确时间和可恢复 ZIP 以 target/network-dns-pipeline/checkpoint-latest.json 为准。D 盘 Shell 工作区的其他会话改动不碰，不改 Windows 网络、不建定时任务或派子代理。

## 2026-12-02T08:50:22.683221+08:00：IPv6共享监听核心完整门通过，准备交付

session8959已exit0，禁止再poll。独立verify实际LISTENER6_CORE_RECEIPT_OK shared=702 new_controls=8 old_controls=15 boots=10 listener6_ring3=false。正式回执docs/network-listener6-core-acceptance-2026-12-02.json，原SHA256 d398999d2c1dca91978e4ed8d353e192143006463715f0aefafd3a65b2a5d2ab。702共享、根库Network290/Runtime49/User189、no_std/严格全目标Clippy/格式、8新+15旧编译后指定断言、独立TCP6线包及篡改、UDP4/TCP4/listener4/UDP6/TCP6各新盘和重启共10次完整exit33，638份受保护源码及23份历史JSON原字节保持。306处本地文件目标已回读（现正式JSON已存在），Python AST及diff空白通过；无pycache。

本轮新增IPv6 bind_listener6/accept6与6测试，仍复用原四槽/缓冲、端口历史和完成FIFO；原Runtime/ABI/SDK/Ring3未改，不能将旧TCP6 Ring3回归冒充IPv6 listener用户接线。准备点名中文提交、main快进、分别双推ls-remote；实际提交号与交付结果由下一检查点记录。交付后直接接上节IPv6 listener Runtime/ABI设计；整体七项和用户态NET仍active。冻结源码/README/network账本保持正式原字节，不改JSON哈希绕门，Git切换/添加使用-c core.autocrlf=false。

## 2026-12-02T08:43:01.566000+08:00：IPv6监听核心正式完整门运行中

当前唯一活动验收session8959。702项共享全通过，根库Runtime49/User189已全通过，当前严格Clippy及后续root Network290/原15项TCP6对照/独立线包/10次旧Ring3回归继续执行；未产生正式回执，不得报里程碑完成。8项新摘门在本轮full已严格编译并命中指定断言。17757已exit1（RST对照命中unwrap，未被接受），16313剩余3门已exit0；此前所有59434/43043/78011/71626等均已退出，禁止再poll。RST guard已改为比较Result==Ok(53001)，业务期望和清退门未放宽。

冻结README、network账本和所有源码工具；仅本恢复记录及target计划可更新。新正式工具tools/network/listener6_acceptance.py，目标docs/network-listener6-core-acceptance-2026-12-02.json，独立verify通过后逐文件复审、点名中文提交、合main、双推ls-remote；Git switch/merge/add用-c core.autocrlf=false，本次改动字节已固定LF，历史JSON不改。

后续直接接IPv6 listener原Runtime/ABI/SDK：建议SocketServices新增open_listener6(TcpListen)/accept6(TcpAccepted6)，默认NotImplemented；复用原监听/流描述和四槽Pool，地址族与peer策略在发布流前检查。syscall49可分配protocol8和accept op6，20字节peer；旧未知号守卫8/6需明确迁到9/7，保留字不放宽。当前尚未实现这段，不能作完成证据。D盘其他会话不动，不改Windows网络配置，不派子代理，不建定时任务。

## 08:36接续增量：IPv6共享listener核心

原HEAD/main/双远端仍为ead2f22，未产生新提交。6项真实Ethernet/ND/TCP6 listener测试已经严格编译并全部通过；旧696项在前次整跑均通过，新FIFO夹具误将SynReceived等同于两个最终ACK同时产生，现已改为捕获并扣住实际ACK后逆序投递，未扩大容量/栈/等待。新增listener6_acceptance.py，census为702，8项新摘门开发预检session17757正在执行，尚无正式IPv6 listener回执，也还未接Runtime/ABI/Ring3。最近08:30完整ZIP710文件逐字节/fsync通过，下一次最迟09:00，最新索引仍target/network-dns-pipeline/checkpoint-latest.json。前轮594/696等均为历史冻结数量；不修改历史JSON。

## 最新交付与下一步（08:21，以检查点时间为准）

TCP6真实Ring3正式里程碑已完成中文提交ead2f22058b650d10600d0d84edf98a2c79366f4，main已安全快进，Gitee/GitHub分别推送后两次实际ls-remote与本地完全相同。最终现场verify仍通过shared696/boots18，源码与正式回执原字节一致；整体七项与用户态NET仍active。现在开始IPv6共享listener/backlog核心，再接原Runtime/ABI/Ring3；下面08:17“准备提交”等为历史。

交付后发现系统级Git core.autocrlf=true在switch时把11份已验源码及本轮JSON改成CRLF。已逐文件证明仅换行差异、与HEAD blob及正式SHA256完全匹配后恢复验收原字节，22份历史JSON原字节从未改变，独立verify再次通过，点名git add仅刷新stat/index并确认没有新diff。未修改全局/系统Git或Windows配置。后续所有git switch/merge/add明确使用git -c core.autocrlf=false，冻结前统一当前改动文件字节并核对；不靠改JSON哈希绕门，也不再裸switch触发转换。


## 最新正式验收：TCP6 Ring3完整门已通过（08:17）

session9951实际exit0，禁止再poll。正式回执docs/network-tcp6-ring3-acceptance-2026-12-02.json已独立verify：TCP6_RING3_RECEIPT_OK shared=696 boots=18 tcp6_boots=8 regressions=8 hardware_controls=2 isolation_controls=1。SHA256 d7cb467c784f691b0367800369f3f28719fa21bb0348d5ecf486b537ba25d770。四组TCP6新盘/重启共8次、原UDP4/TCP4/listener4/UDP6各2次共8次均完整exit33（含Shell/块设备/重启留存）；两项实际Ring3指定失败exit35，另IPC类型门摘除严格编译后指定Return(1)/Invalid断言exit101。每次TCP6的7项独立oracle篡改均被拒绝，22份历史JSON及631份受保护源码保持。

当前准备中文提交、main快进、分别双推和实际ls-remote。未推前HEAD仍是1e9d8ba，交付后精确HEAD/远端以checkpoint-latest.json为准。README/network账本/源码工具保持回执冻结字节，不改历史JSON；本记录允许更新。新公网连接0，不改Windows网络。总体七项与完整用户态NET仍active；下一个增量为IPv6共享backlog及Runtime/ABI，再沿覆盖矩阵推进。下方08:00等“当前”描述已成为历史。


## 下一增量复审笔记（08:07，仅设计，尚未改生产源码）

已实读src/network/tcp/channels/listeners/mod.rs、tcp/ipv6/mod.rs、tcp/flow/mod.rs及Runtime/用户ABI listener入口。IPv4 backlog底层虽然tuple和完成序号已经双族，监听队列仍固定Accepted.peer:Endpoint、fill_listener仍只调IPv4 listen_shared_reserved；Runtime listener授权和accept peer输出也固定IPv4。IPv6共享监听应复用同一4槽/端口历史/ListenerId代际/FIFO，给listener加显式family，内部ready队列只持Channel（peer在出队前按family验证）；保留原bind_listener/accept的IPv4签名，新增IPv6入口，错族调用在pop前拒绝。再向原Service/syscall49补独立Tcp6授权与20字节peer，不能另建池、默认Runtime或按整数猜族。下一里程碑测试需覆盖共享端口多peer、完成FIFO、错族不出队、backlog半开计数/满、原buffer回收、listener关闭后accepted存活、拒绝peer与继承/退出，不将本设计当完成证据。

## 当前状态：TCP6 Ring3与IPC类型隔离增量，2026-12-02早晨

08:00接续核对：HEAD仍为1e9d8baf695d7dc614b4c01e5070e6af90758adf，网络worktree全部16处增量存在，没有本轮正式JSON或活动验收进程。29600开发双启动实际exit0，两次完整exit33，独立线包及7项篡改控制通过。26622正式完整门已主动停止，exit1；此前696共享、根库49/189及no_std通过，但不得算完整验收。40288及以下所有旧session已退出，不再poll。

本次补C探针开流成功'C'回执：服务端发送listen-ready后等待客户端成功或IPC EOF，客户端开流失败能令服务端明确退出，不再阻塞到watchdog；IPC仍仅载启动状态，网络载荷只走syscall49。controls session10965已exit0：SDK地址顺序实际Code207/231，open分发实际Code203，均先严格构建/Clippy再命中RING3_SOCKET_PROGRAM、exit35；IPC隔离摘门严格编译后实际Return(1)/Invalid指定断言、exit101。开发回执target/network-tcp6-ring3/development-controls-handshake.json只算对照，不算完整验收。已核对所有Python语法、1099条Markdown本地文件引用、diff空白及src/tools无pycache。现在冻结README/network账本/源码工具，重新执行696/18完整门；实际新session以checkpoint-latest.json为准。

TCP6 Runtime里程碑已提交1e9d8baf695d7dc614b4c01e5070e6af90758adf，合main并分别推Gitee/GitHub，实际ls-remote两者与本地一致。07:39:49完整恢复ZIP703文件已fsync及逐字节往返通过，SHA256 39179dac87072594a72df8e2dd7f8f10e58cf75dac55c50e97771ef6a7819a4f；更晚检查点以target/network-dns-pipeline/checkpoint-latest.json为准。以下07:40提交前描述均为历史。

本轮新增network-tcp6-probe、socket_probe/tcp6/mod.rs及apps/network_tcp6.c，复用原IPv6 DAD配置/worker、Runtime、两VirtIO和readiness IPC。独立tcp6_ring3_acceptance.py/tcp6_ring3_wire.py核对真实Ethernet/IPv6/ND/TCP、完整地址和checksum、256字节含NUL请求、128字节首次部分写、13/3字节短读、EOF后15字节响应、双方FIN真实反向ACK、dup/fork/exec/cloexec与清零。仅QEMU hubport，不改Windows网络。当前开发probe session40288运行，恢复先查其结果；完整正式18次门尚未执行，没有本轮正式回执或提交。

首轮22288真实启动触发Code210：原generic read/write漏掉NetworkStream类型，可能走IPC对象命名空间。先新增精确对象号碰撞回归，在未修原实现上严格编译后实际读出Return(1)，而非预期Error(Invalid)；99619实际exit0确认指定红断言，不能再次poll。仅在syscall.rs原Network/NetworkListener早拒门加入NetworkStream；27435严格编译后TCP4/TCP6、0/1/22/23及长度1/0全部通过，双向IPC原字节及预算/pin保持。新增1项共享身份，总696项；待正式完整重跑。20737仅新测试借用临时值编译失败，不计摘门；已对Copy句柄copied修正。

74821实际经过DAD/ND/握手、双向数据及FIN，但新探针错假定半关闭后发送应EPIPE，原tcp_ready明确返回EIO，故Code218/226退出，无通过回执。已读原状态门，仅纠正探针精确期望为EIO(5)，不改生产关闭语义或放宽可接受错误集合；40288重跑。所有旧session均已退出，仅40288可能活动。下一步probe与7项独立oracle篡改、两项实际Ring3摘门及1项host对象号隔离摘门；随后冻结源码执行696共享/18启动完整门，verify后中文提交/合main/分别双推/ls-remote；再继续IPv6共享backlog及全覆盖矩阵。

## 07:40 TCP6 Runtime交付前历史

静态TCP6核心已完成中文提交144cdfda4581a5445148454e299a57839afb7eaf，合main，分别推Gitee/GitHub并实际ls-remote核对；以下07:01提交前描述为历史。本轮TCP6原Runtime/syscall49/C SDK完整门session56076已exit0，回执也已独立verify成功；695项共享、根库284/49/188、no_std/严格全目标Clippy/格式、SDK及26项指定断言摘门全部通过。正式回执docs/network-tcp6-runtime-acceptance-2026-12-02.json，SHA256 a91867a2669b0e1d0b906358f8cfec3bb48c5bbfe861898d976944db164b5430。当前准备逐文件复审后的中文提交、合main、分别双推及实际ls-remote；未交付前实际HEAD仍为144cdfd。网络worktree现场存在，D盘Shell工作区不碰。没有TCP6 Ring3或IPv6公网证据。

新增Tcp6Open、protocol=6主动/7单被动流（不是共享backlog）、独立Protocol::Tcp6授权与四协议PolicySet，复用原NetworkStream、TCP Pool/4槽、原Runtime预算/描述/收发及关闭；两个被动peer授权入口统一按族检查。新增Runtime10项及用户ABI10项，与原15项核心共35项TCP6已正式通过。旧未知协议测试6改8系ABI分配6/7的必要更新，原未知协议拒绝判据不变。不改历史JSON或放宽资源/等待阈值。当前无活跃测试session，56076及所有旧session均已退出，禁止再poll。

每半小时手动保存未提交源码和上下文，精确时间/恢复包hash以target/network-dns-pipeline/checkpoint-latest.json为准；不自建定时任务。总体七项与用户态NET仍active，后续还需实际TCP6 Ring3及覆盖矩阵其他项。

## 本轮正式验收结果

完整命令为python -X utf8 -B -u tools/network/tcp6_runtime_acceptance.py --full --zig D:/develop/workspace/rust_workspace/elara_os/target/platform-tools/zig-x86_64-windows-0.14.1/zig.exe --receipt docs/network-tcp6-runtime-acceptance-2026-12-02.json，实际exit0。独立--verify-receipt实际输出TCP6_RUNTIME_RECEIPT_OK shared=695 controls=26 new_tests=20 tcp6_ring3=false。最后network-retain/exec-cloexec对照均先严格编译成功，再命中指定失败断言，正式工具最终TCP6_RUNTIME_OK。README/network账本和源码工具保持正式回执冻结字节。下一步提交、main安全快进、分别双推和ls-remote后保存检查点，再继续真实TCP6 Ring3。最新保存和下一截止时刻以checkpoint-latest.json为准。

## 下一里程碑设计：真实TCP6 Ring3（尚未写入）

已读原socket_probe.rs、socket_probe/udp6/mod.rs、apps/network.c与network6.c、udp6_ring3_acceptance.py、tcp6_wire.py。没有独立network_tcp.c，TCP4在network.c；误探policy_set/service.rs也不存在，后续只用实际rg列表。下一步须在当前Runtime正式交付后再改冻结文件。

拟新增network-tcp6-probe feature、socket_probe/tcp6/mod.rs及独立C程序network_tcp6.c。复用原SocketProbe、两VirtIO/原Runtime/DMA/IoOwner；IPv6地址及DAD配置复用已验UDP6，仅按TCP6协议授权23000/23001并打印独立TCP6 DAD标记。原IPC readiness负责先listen再connect，不当网络载荷；主动open在DAD未Preferred时明确Again，用户睡眠后重试，不绕开DAD。C程序覆盖错误IPv4/UDP6/IPv6地址或端口拒绝、原NetworkStream句柄、dup及client fork/exec/cloexec、256字节含NUL请求/15字节EOF后响应、短读/半关闭及最终清退。探针可为本场景选128字节调用者缓冲来验证256请求的实际部分写，不增加任何生产容量。

独立Python按实际SOCKET_NIC_TX解Ethernet/IPv6/ICMPv6/TCP，核对两端DAD真实handoff后等待1000ms、双向NS/NA、完整128位地址/端口/checksum、seq/ack/请求与响应及双方FIN的真实相反方向ACK；不能仅看OK标记或把ClosedUnconfirmed当ACK证明。检查listen readiness在任何SYN之前、实际fork/exec及资源清零、原块设备/Shell完整回归。保持仅QEMU hubport；INTx/MSI-X块设备共存及max/core2duo四组合新盘/重启，旧UDP4/TCP4/listener4/UDP6回归、两个实际Ring3变异（SDK地址顺序与open分发）另行严格构建。新正式JSON不得覆盖历史；用户ABI共享测试不是Ring3。后续仍有IPv6共享backlog及RA/完整NUD、wire归属/公平/SMP、配置服务、DNSSEC/NSS/权限、TLS等矩阵事项。

## TCP6用户态完整门前状态

35项TCP6开发测试全部通过（原15核心+新增Runtime10/用户ABI10）。新增Ethernet夹具栈溢出仅由构造时临时大副本导致，已分离构造和attach，默认栈通过。后台peer拒绝单独在同步I/O前验证被动端口已回收，避免同步门遮蔽。695共享census与26项必要性对照工具已写入；SDK真实freestanding ELF64严格编译通过，object SHA256 18cd0dcfdee608b92e4aa7cae6fed095e965a6067924434638900b5d1ee9f2f4。

预检53957因复用旧IPv4-only smoltcp缓存编译失败，不算对照有效；已根修dns_pipeline_acceptance.dependency，统一锁定离线Cargo选当前features。预检78023的canonical/local-port已严格编译并命中断言；因需合入Clippy要求的4..=6等最终源码修订，已按精确PID29908主动停止自身预检树，不作为完整验收。Clippy首轮96791因manual_range_patterns失败；已仅等价改为4..=6，17808为新Clippy进程。没有正式TCP6 Runtime回执、没有新提交或TCP6 Ring3证据。两个工具调用字符串解析错误均未执行命令、无文件或系统影响。

下一步冻结README/network账本/全部源码工具，执行tcp6_runtime_acceptance.py --full及新docs/network-tcp6-runtime-acceptance-2026-12-02.json，完整695共享、根库284/49/188、no_std/Clippy/格式、SDK和26项摘门必须全部通过。实际verify-receipt回读之后逐文件复审、中文提交、main快进、分别双推/ls-remote、保存源码检查点，随后实际TCP6 Ring3。不能覆盖历史JSON或放宽门。原21份历史JSON及58份TCP6核心字节已核对。

## 07:01核心验收交付前记录（已完成交付）

本轮静态TCP6原核心/原Pool正式完整门session53106已经exit0，禁止再poll；--verify-receipt也实际exit0，输出TCP6_RECEIPT_OK shared=675 controls=15 new_tests=15 regression_boots=8 tcp6_ring3=false。正式回执docs/network-tcp6-core-acceptance-2026-12-02.json，SHA256 d77a1b8d7cc67938e0376afdf065de5e0baee9408091a1744a52e1a5c10d0b76。675共享逐名保留原660身份，根库network284/network_runtime39/user_runtime178、no_std/严格Clippy/格式、15项严格编译后指定业务断言摘门全部通过。公开程序独立16帧、20/15字节、两端DAD/ND/FIN ACK及四项oracle篡改拒绝；四条UDP4/TCP4/listener4/UDP6真实Ring3各新盘/重启，共8次exit33，Shell和原块设备完整回归。20份历史JSON原字节不变。

当前准备逐文件复审后的中文里程碑提交、main安全快进、分别Gitee/GitHub推送和实际ls-remote；完成精确HEAD/main/远端及恢复ZIP以最新target/network-dns-pipeline/checkpoint-latest.json为准。未双推核验前不报告已交付。README和network账本/源码/工具保持正式回执冻结字节，不改历史JSON。目录与新增文件、生产双族tuple/清退/初始化回滚、15项测试、两个新验收工具均已审查，Python语法、Markdown本地链接、diff及无pycache检查通过。

接下来继续TCP6原Runtime授权/syscall49/C SDK，再做真实Ring3；还未实现该用户接线、IPv6共享backlog或公网。拟复用SocketAddress6、原tcp_descriptions/Pool，四种协议独立PolicySet；必须修同一个Pending授权门的poll_tcp和tcp_ready两条调用路径，按族验证被动peer，不能只接open。先读旧保留字/测试；协议号与正式ABI待实现时确认，不能将本段设计当代码。不得扩大原4槽、8槽、栈/内存或等待阈值让测试通过。

整个七项与全部用户态NET仍active；IPv4百度HTTP200和YouTube301为27fa073历史实测，没有新公网或TLS/HTTPS证据。网络工作区C:/Users/Administrator/.codex/worktrees/network-stack/elara_os，codex/network-stack；D盘其他Shell会话不碰。绝不改Windows网卡、路由、DNS、代理、防火墙、服务、注册表或驱动；不派子代理、不建定时任务；中间产物仅target/。每半小时手动完整ZIP逐字节/fsync回读，下一保存时刻以checkpoint-latest.json.next_save_due为准。

## 以下为历史执行记录

当前状态以上节和最新检查点为准；下文保留历次失败、修正及交付的溯源，不把其中“当前/正在”当现场状态。

更新时间：2026-12-02 05:11，北京时间。当前任务继续执行；每半小时或关键阶段额外保存可恢复源码和上下文，不建立定时任务。最新完整恢复索引为target/network-dns-pipeline/checkpoint-latest.json，下一保存时刻仅以该JSON的next_save_due为准。能力唯一权威是[网络账本](network.md)。

当前父基线为cc316cb4c8dd99b8960fdda188ad19f62baadbab；本轮静态Ethernet UDP6/有限ND/DAD正式full session88206已exit0，--verify-receipt也实际exit0。正式回执docs/network-ipv6-nd-acceptance-2026-12-02.json，SHA256 c8ce241f7c543676373dbcc89f06ff3a379890b7714a5d69e6d4a6165698a039。643共享、根库network269/network_runtime31/user_runtime169、严格no_std/全目标Clippy及70项指定业务断言摘门全部通过；三个Ethernet及五个回环独立向量通过。没有新QEMU/IPv6公网证据。

05:18正在逐文件审查后的中文里程碑提交与双远端交付。提交精确HEAD/main及推送结果以target/network-dns-pipeline/checkpoint-latest.json和现场ls-remote核对为准，不凭本段当推送成功。之后继续connected UDP6的原Runtime/用户ABI接线，整体网络目标仍active。冻结README/network账本与源工具不再修改；下文运行中描述为历史。

## 05:03最新执行状态

session58568已退出1：70项摘门全部严格编译且命中指定业务断言，但shared643在旧Runtime分片测试栈溢出，无正式ND回执。已独立复现旧二进制；仅将src/network/engine.rs的interfaces/sockets和src/network/queue.rs的entries由from_fn改为[const { None }; N]。没有改测试或扩大栈/内存。session77922已exit0：原溢出测试1项及完整643项共享均通过；它是开发诊断，不替代正式full。当前正式完整ND门从头执行，session88206；恢复先查其进程/正式JSON。运行中不得修改冻结源码、README、network账本或工具；本接续记录除外。最新恢复包04:54，676文件，SHA256 0b96dc1acf2592f4921922ccde51e1489c1cf8f70bfefcc6727fa80987d4db47；下一次保存最迟05:24。新增queue.rs改动须逐文件审查并点名提交。

## 04:51执行历史

剩余13项摘门预检实际exit0（ND_REMAINING_CONTROLS_OK 13），严格全目标Clippy实际exit0。正式完整门重新从头执行，当前session58568；完整命令仍为IPv6 ND工具--full及docs/network-ipv6-nd-acceptance-2026-12-02.json。恢复后先核对是否产生正式JSON及进程；不得poll已退出的98518、10727、70596、71154。运行中不得修改README/network账本/源码/工具；本接续记录不在冻结集合。当前没有ND完整验收通过或提交声明。

## 04:49执行历史

04:46恢复包676文件已逐字节/fsync通过；ZIP SHA256 a3510b4776bfeaecb69a843e4db1c04c3742a3b3f6df5c4ea67b064c682871c7。下一次保存最迟05:16。session70596已退出1，无正式ND回执；第10项nd-checksum变异多余括号触发-D warnings，已仅移除工具变异外层括号。现在session98518检查剩余13项摘门，session10727预检严格全目标Clippy；它们成功也不替代正式full，须新启动完整门。

## 04:43继续开发记录（当前执行，以新检查点为准）

04:26、04:36均已生成包含未提交源码的完整恢复ZIP，逐字节回读及fsync通过。当前IPv6 Ethernet/有限ND/DAD的23项新增、原246项网络测试，共269项已实际通过；公开程序--ipv6-nd及Python独立三组Ethernet/五组回环向量也已通过。尚无正式ND回执；本轮没有新QEMU启动/IPv6公网验证。

完整门：python -X utf8 -B -u tools/network/ipv6_nd_acceptance.py --full --receipt docs/network-ipv6-nd-acceptance-2026-12-02.json。session71154已退出1，不再poll；nd-hop-limit变异严格编译并命中拒绝断言，但自定义assert消息没有验收器要求的assertion字符串。04:45只移除该自定义消息，保留原is_err拒绝条件及验收器要求，需从头重新完整验收。此前session16420因旧格式入口需要模块排序而主动终止；上述两轮均无正式回执、不计通过。

下一步：完整门须通过643项共享、根库269/31/169、严格Clippy和no_std、22项新摘门加24+14+10项旧对照；实际--verify-receipt回读成功后，逐文件复审、点名提交、合main、双推和ls-remote。新源码使旧EDNS回执冻结不匹配是预期，历史JSON绝不能改。执行期间下一次周期保存最迟05:05，北京时间；关键阶段还应额外保存。完成本局部里程碑后继续RA/TCP6/UDP6 Runtime/Ring3及覆盖矩阵其余项。

## 下一增量接线备忘（设计，尚未实现）

当前ND子集交付后优先接connected UDP6的原Runtime/Ring3能力，沿现有src/network_runtime/sockets/mod.rs、src/user_runtime/sockets/mod.rs及src/user_runtime/sdk/elara.h，不另建Runtime、socket池或宿主网络后门。

- 拟用显式SocketAddress6/Udp6Open与独立UDP6授权，Description的peer改成有类型的V4/V6枚举，收发保留同一8槽、短缓冲、端口/前缀/读写限制、继承和关闭清退。
- ABI设计候选：原64字节syscall49 open protocol=5，八个u64为[5,local_port,IPv6高64位大端整数,低64位大端整数,rights,cloexec,peer_port,0]；旧协议和保留字段继续严格校验。必须先读旧门及测试，再落实设计，不当成已交付ABI。
- 受信Service显式驱动同一Network的DAD和既有时钟；Tentative映射可重试，Duplicate/溢出不能偷偷可用。单Network多接口须同一now批次poll，不能逐个ready时把全局时钟倒回0。
- 新门必须覆盖地址族/授权不混合、错误服务身份、用户拷贝/pin、阻塞重启、dup/fork/exec/exit、原8槽耗尽及真实Ethernet ND后的UDP6双向收发。
- 实际Ring3需走原VirtIO/DMA/IoOwner，并检查33:33多播是否真的到达两NIC；进程内字节比对不当QEMU或公网证明。任何外网仅指定百度/YouTube路径，绝不调整Windows网络。

## 工作区与硬约束

- 开发目录 C:/Users/Administrator/.codex/worktrees/network-stack/elara_os，分支 codex/network-stack，worktree恢复保护锁保留，禁止prune/删锁/擅改refs。
- 主目录 D:/develop/workspace/rust_workspace/elara_os 为另一会话 codex/shell-script-lab，HEAD 8f37ebe73c27e023ed3c6e2230418d8ba7c37a11；未跟踪docs/examples/shell-lab/不得混入。不要checkout/reset/stash主目录。
- 绝不修改Windows网卡、路由、DNS、代理、防火墙、服务、注册表、驱动。实际外网仅www.baidu.com和www.youtube.com的/robots.txt。
- 不派子代理；一个里程碑一个中文提交，点名git add，安全快进main，分别push Gitee/GitHub，再git ls-remote核对。中间产物仅target/。不覆盖历史JSON、不改判据让测试变绿。

## 已交付

bc687bc1453ecb45bcffddc991f2c0342d462ab1：DNS持久连接/4槽流水线，608项共享、14项新增测试、10项严格编译后的指定断言摘门、根库31/169及DNS46、no_std/严格Clippy通过；已经合main、推两个远端并ls-remote核对。正式回执docs/network-dns-pipeline-acceptance-2026-12-02.json，SHA256 bf936035385f691f247f9193c3ee5254ebcdfd1ea2adc697c5b593508e67f5af。

其父27fa0731f2d7d927d5e401c27dd72f933f4a6d0a才是实际外网轮：594共享/10次QEMU；真实Ring3百度HTTP200/2814正文，YouTube HTTP301指向HTTPS。尚无TLS/HTTPS内容，不把本轮核心测试冒充新外网启动。

## EDNS提交前开发记录（以下最终结果为最新）

原Resolver新增显式EDNS0，复用原UDP、单次TCP及流水线TCP；payload512..1472、唯一additional root OPT、12位RCODE、typed legacy策略、有界32选项；DO不代表DNSSEC认证。源码在src/network/dns/edns/，原mod/wire/stream/pipeline作局部接线；新增tools/network/dns_edns_acceptance.py，census/socket门更新620身份。README及network账本已更新。

实际已跑12项EDNS（包括原Network UDP大应答/扩展错误/严格降级、原TCP两种路径）全部通过；此前DNS58与严格全目标Clippy通过。第14项摘门曾因工具super层级写错而编译失败，失败不计通过；现仅修工具为super::wire::query。当前正式full已在03:34启动，session66020；必须先读最终回执/进程结果，不凭本记录认定full成功。

完整命令：python -X utf8 -B -u tools/network/dns_edns_acceptance.py --full --receipt docs/network-dns-edns-acceptance-2026-12-02.json。正式门要求620共享、DNS58、根库31/169、no_std/严格Clippy、14项EDNS+10项原流水线摘门和16份历史JSON原字节。fresh_qemu_boots=0。回读用同脚本 --verify-receipt 加正式JSON路径；正式文件不存在就是尚未完成。普通/controls仅development_passed。

## 开机后的顺序

1. 先读target/network-dns-pipeline/checkpoint-latest.json，并现场git status --short、git log -3 --oneline、git worktree list --porcelain、git ls-remote核对；不信过时session和本文件的提交前描述。
2. 若EDNS正式回执存在，运行--verify-receipt；如果当前源码已改变，须另名完整重跑，不覆盖历史文件。若完整门未完成，读取checkpoint的失败/剩余项继续，不跳过摘门，不放宽门。
3. 正式门通过后逐文件审查、文档链接/无pycache/diff检查，点名提交；确认没有其他worktree检出main且merge-base --is-ancestor成功，再git fetch . refs/heads/codex/network-stack:refs/heads/main。分别push gitee/github main并实际ls-remote核对。
4. 更新最终检查点并生成新的恢复ZIP；必须含完整源码清单、正式/开发回执、diff和manifest，逐字节往返回读及fsync。最终精确路径和hash以checkpoint为准。旧bc687bc恢复ZIP保留。
5. 继续网络剩余七项和用户态NET；尚缺Ethernet IPv6/TCP6/UDP6 Ring3、ND/DAD/RA、每socket wire归属/公平队列/多队列SMP、NAT/conntrack/桥接/VLAN/DHCP/配置服务、DNSSEC/NSS/权限、VPN/TLS/完整HTTP/Shell诊断、物理网卡公网验证。不把本增量当成全部完成。

## 断电前最终结果（2026-12-02 03:44）

最终结果将追加在这里，并记录到target/network-dns-pipeline/checkpoint-latest.json；上一完整恢复档target/network-dns-pipeline/recovery-2026-12-02-bc687bc.zip已逐字节回读，SHA256 17c82c589535dd5d62fc35a9503c15f9e8b757b4b115d674dcf78708c2adc110。

EDNS完整门已经实际结束，session66020为exit0，禁止继续poll。输出DNS_EDNS_OK status=milestone_passed shared=620 new_tests=12 edns_controls=14 pipeline_controls=10 fresh_boots=0；--verify-receipt也实际通过，输出DNS_EDNS_RECEIPT_OK shared=620 edns_controls=14 pipeline_controls=10 fresh_boots=0。根库network_runtime31/user_runtime169、DNS58、严格no_std/全目标Clippy全部通过；16份历史JSON原字节保留。上文03:35的full运行中描述是历史记录。

本记录与EDNS源码/正式JSON将属于同一个中文里程碑提交。提交自身精确HEAD、main、两个远端及恢复ZIP路径/hash由target/network-dns-pipeline/checkpoint-latest.json记录；开机必须现场核对。停电前不再开启新模块或长测试。整体网络目标未完成，下一步回到网络账本覆盖矩阵，优先推进Ethernet IPv6/ND及对应原Runtime/Ring3通路，再逐项收口剩余能力。

2026-12-30执行接续修订：r4外层退出1且无Python结束回执，formal仍running，另存interruption.json判定interrupted_not_passed；冻结输入无漂移，父进程缺失后仅停止该批遗留QEMU，不改原formal。r5不拼r4成功片段，使用同一冻结的prepare/逐step/finalize模式，controls0/1/2分别7/7/5业务变体且最后一段加worker正反；各段独立实际退出/完整日志，最终全体齐全并重核输入/工具/保护才生成通过回执。

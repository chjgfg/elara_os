# 系统诊断、结构化事件、追踪、性能与崩溃取证

本文件是本模块唯一能力账本。phase27 必选实现与同源验收已在历史开发提交 `722446c656a03df69441521b8e79c41e3b2e28ee` 通过，开发分支为 `codex/system-diagnostics`；[正式总回执](../target/diagnostics/phase27-final.json)和[独立原件审计](../target/diagnostics/phase27-final-independent-1796343323389811300.json)均为passed、unverified为空。该结论仅背书其历史冻结源码及本账本列明的真实/模型/库验证范围，不能背书随后合并主线产生的源码；正常日志首轮timeout根因仍未定位。原分支起点 `e3b885e8556934442a1ee665275fa5b5847d4640`（2026-12-02 开始实施时的本地 main），原工作区 `C:/Users/Administrator/.codex/worktrees/system-diagnostics/elara_os`。历史开发交付当时未合入 main、不推送远端 main、不自动创建 PR；2026-12-07 用户已授权尝试合入最新主线，当前集成状态另见下节。

## 2026-12-07 主线集成验收

本次集成以已提交 main `2d79ce9030d4356c3f7b74ea51ecf951030f8ec3` 为起点，合入上述诊断开发提交；集成分支 `codex/diagnostics-main-integration`，独立工作区 `C:/Users/Administrator/.codex/worktrees/diagnostics-main-integration/elara_os`。该起点已经包含网络、可信熵、大型 ELF 与服务管理的交付，原模块能力和资源生命周期门完整保留。正式源码为[第三轮冻结](../target/diagnostics/integration-freeze-r3.json)：1168项输入，冻结文件SHA256为 `818a37402bcb9b268bb5798e08d8dfee72a3ec3d747db02943fe5ade8643b963`；[独立冻结审计](../target/diagnostics/integration-r3-freeze-audit-1796660876781392500.json)确认相对r2仅统一内核main.rs增加资源取证快照复用。本轮12道原命令验收门均已通过，包括完整库、17套离线、附加构建和11次真实启动；全部使用这份冻结的新原件，不将phase27、首轮或r2的成功项改绑到r3。

当前 ABI 适配将诊断 syscall 从历史开发分支的 50 调整为 51；主线原 entropy syscall 50、网络 syscall 49 和服务管理 syscall 63 保持原编号。请求布局与诊断操作版本仍为 v1，内核、SDK、命令和测试须同步使用 51；本节以下历史修订中的 syscall50 保留当时语义。

旧账本实际链接的历史证据仅按文件复制到本工作区相同 target 相对路径，范围为 target/diagnostics 内的直接链接文件及 target/h27n-observed/receipt.json。原件不改、已有文件只允许字节相等，逐文件来源及 SHA256 见[历史证据迁移溯源](../target/diagnostics/integration-history-provenance-v2.json)，引用自洽检查见[集成引用审计](../target/diagnostics/integration-history-references-v2.json)。首轮审计因后者位于 target/diagnostics 之外而报告 incomplete，原报告保留并由 v2 溯源记录修订。这些副本维持原来的源码身份与失败/通过口径，不能作为本次集成验收。

当前集成保留三类首轮失败：[root原回执](../target/diagnostics/integration-root-1796656526753700500.json)实际2255 passed、32 failed、4 ignored；[offline原回执](../target/diagnostics/integration-offline-1796656836930485300.json)与[large-exec原回执](../target/diagnostics/integration-large-exec-tests-1796656926915679500.json)为failed；[服务AVX原回执](../target/diagnostics/integration-service-avx-1796657513128049600.json)也未通过。诊断专项编号与CRLF夹具适配后的局部通过仅背书当时输入；本轮冻结后的全量回归另取新原件。

服务失败的[原镜像栈取证](../target/diagnostics/service-stack-forensics.json)确认：原Config::parse局部帧17032B，trap到配置解析的主路径合计66528B，超过原64KiB栈下界992B，初始化直接写入邻接SHOOTDOWN、Runtime锁及计时静态。该静态取证不单独证明后续timeout的完整运行因果。const EMPTY的[target内中间对照](../target/diagnostics/sc/stack.json)将解析局部降到10200B、主路径降到59696B；[原启动结果](../target/diagnostics/sc/resume-command-1.json)虽到SERVICE_INIT_RING3_RUNNING，随后start/wait仍发生用户fault、wait timeout并exit35，因此不是已完成修复。当前正式源码同时采用const EMPTY并将Configure拆到独立禁止内联的函数边界，普通dispatch不再承担整块配置临时量；原64KiB栈、TLB发布/确认及fail-closed门继续适用。r3真实服务max/SSE四次启动已由下表新原件通过，接线与历史边界见[服务管理账本](service-manager.md)。

第二轮[冻结原件](../target/diagnostics/integration-freeze-r2.json)的完整root实际2287 passed、0 failed、4 ignored，17套离线均通过；但[服务max原失败](../target/diagnostics/integration-service-max-r2-1796659474231618000.json)在重启后的start/wait失败，[服务SSE原失败](../target/diagnostics/integration-service-sse-r2-1796659630591163200.json)在首启wait失败，不能因其他门通过而合并发布。[原失败解码](../target/diagnostics/service-timeout-probe-r2-1796659900/original-failure-decode.json)只能确认已launch后出现TERM，不能从胶囊确定Manager的Phase或stop cause。追加仅改init超时观察分支的[max重启对照](../target/diagnostics/service-timeout-probe-r2-1796659900/commands-timeout-probe-run.json)输出beta failure=1、cause=4，确认该对照运行发生StartTimeout并回滚，不是仅停在Queued；这一结论不反绑到原SSE失败。r2成功、失败及对照共128份原件固定在[历史清单](../target/diagnostics/integration-r3-r2-history-1796660752233701200.json)，全部只保留历史身份。

新定位的重复成本是cache_diagnostics在用户trap及dispatch持原Runtime锁反复调用stats，扫描32768物理项及spaces/maps/cache。r3按同一Kernel的完整Runtime Stamp复用资源取证快照，每个Stamp最多由cache_diagnostics完整扫描一次；health自身仍独立扫描，不改变原tick、阈值或检测门。每次用户trap及新context仍实时查询实际CPU和完整任务身份；ring0 IRQ维持原cached identity语义。缓存保留真实采样tick、标记RESOURCES_CACHED，仅供peer/fatal取证，不参与授权或回收。[独立语义复审](../target/diagnostics/resource-memo-review-r3-1796660937409063200.json)核实上述边界。target内[单变量对照身份](../target/diagnostics/cs-r2/probe-identity.json)、[max双启动](../target/diagnostics/cs-r2/baremetal.json)及[SSE双启动](../target/diagnostics/cs-r2/baremetal-sse.json)均通过，保持相同用户镜像、1500tick原deadline、64KiB栈及原服务业务门。在这组对照中，仅增加同Stamp资源快照复用后，max/SSE四次启动均通过，支持持锁重复扫描是该回归的触发因素；尚不能据此穷尽证明所有timeout的因果，该对照也不替代正式r3原件。

[正式r3 ELF栈预算](../target/diagnostics/formal-service-stack-r3-1796661095682020100.json)绑定2677192B、SHA256 `812410f65d6088257e416951adecd60c03521e0c3f3586079ff8e234a75a1bd2`的真实service内核。主要配置链60304B，parse非panic深链60888B；配置copy-in缺页分配保守整帧深链65024B，仅余512B，尚未计嵌套IRQ、panic及tail call，不构成全局栈安全证明。普通dispatch上层前缀10960B，不保有configure的39032B局部帧。该预算排除了原配置主链越界，仍保留狭窄余量风险。

本次新收口使用[target内严格证据入口](../target/diagnostics/integration-closure-usage.md)，从协调者显式提供的精确文件、SHA256和argv核验12个gate及11类原件payload。每份当前gate要求before==after且完整manifest逐项匹配当前1168输入；服务生产者的额外ps1集合按其原函数单独核验，artifact递归重算hash/bytes，offline精确要求17个脚本各一次，并从原stdout提取root/large测试数。旧收口脚本的两个测试文件差异例外不用于本轮；历史失败与可变磁盘前后观察保留原身份，不晋升为当前通过。工具[35项正反对照](../target/diagnostics/integration-closure-selftest-1796659462006806800.json)及[r3计划13项对照](../target/diagnostics/integration-r3-builder-selftest-1796660892546850500.json)只验证证据工具，不代表操作系统验收；旧31项工具回执保留历史。

本轮原命令结果如下；12道门、11类原生payload的完整argv、stdout、源码集合及递归产物统一由[唯一严格总回执](../target/diagnostics/integration-acceptance-r3.json)收口，正式判定以该原件实际状态为准。Git发布以包含本账本的实际合并提交、两个远端main及git ls-remote核验为准。

| r3项目 | 实际结果与原件 | 范围 |
| --- | --- | --- |
| 完整库及严格Clippy | [root回执](../target/diagnostics/integration-root-r3-1796660756457750900.json)，2287 passed、0 failed、4 ignored，测试922.68秒 | 当前冻结的宿主库回归 |
| large-exec附加测试 | [原三命令](../target/diagnostics/integration-large-exec-tests-r3-1796661717853418400.json)，严格Clippy及user_runtime 357、service_manager 21项通过 | feature下库测试，不是大型ELF来宾专项启动 |
| 17套离线 | [原生汇总](../target/diagnostics/integration-offline-r3-1796660758917944900/summary.json)，17脚本全部exit0；[target-trace原件](../target/diagnostics/target-trace-native-1796661344509045000/receipt.json)6正例、10必要性反例通过 | 全部前后源码与r3冻结精确一致，不使用r2成功项替代 |
| 普通诊断 | [真实启动](../target/diagnostics/integration-normal-run-r3-1796661091602046000.json)，58.484秒、exit33，11类事件、20项权限拒绝、边界/取消/短写守卫通过 | 原Ring3及Shell门、真实采样与精确镜像匹配 |
| 服务AVX及SSE | [max双启动](../target/service-manager-r3/baremetal.json)43.015/37.687秒；[SSE双启动](../target/service-manager-r3/baremetal-sse.json)33.547/32.719秒，均exit33 | 原依赖/重启/强停/风暴/失败/重复生命周期、epoch/PID/TaskKey变化及资源回收门 |
| panic与page-fault | [崩溃原生回执](../target/diagnostics/integration-crash-r3-acceptance.json)，两probe/四boot verified | 两个故障注入预期exit35、两reader exit33；4096B恢复/导出/重导入/clear通过；六probe未重跑，status仍partial |
| 正常日志跨重启 | [往返证明](../target/diagnostics/integration-log-r3/proof.json)，30.953/31.453秒、均exit33 | 同一独占诊断盘重启后完整256B marker字节相同 |
| 附加构建 | [feature构建](../target/diagnostics/integration-feature-build-r3-1796660900036094500.json)及[服务构建](../target/diagnostics/integration-service-build-r3-1796660756363808200.json)通过 | entropy-probe、diagnostics-interactive、默认/network-shell-probe/large-exec内核构建和严格Clippy；不声称这些feature均实际启动 |

以上真实范围合计11boot：9个exit33及两个符合预期的故障注入exit35。此次没有重跑phase27三档九启动性能、完整设备四启动、完整八crash probe及所有专项交互/健康启动；它们只保留原冻结历史证据。服务16MiB启动盘没有独占诊断盘，四次服务启动均为DIAG_STORAGE Unavailable reason=Identify，不算诊断持久化成功。IRQ栈仍Unavailable reason1，QEMU PMU仍Unsupported；真硬件PMU、真实断电与更大SMP规模未验，原phase27正常日志首轮watchdog根因仍未知。

## 覆盖矩阵与实施顺序

下表的初始覆盖与后文phase历史记录各自保持当时范围；当前主线集成的新源码及实际重跑范围以本文件顶部集成节和其严格总回执为准。

2026-12-04 健康检测复审修订：phase25 的完整源码验收已停止收口。复审确认原生产接线只计设备在途数、不取真实 Deferred 起始时刻，检查又遗漏全员 Blocked 的 idle，且日志使用跨 CPU 共用进展与旧代际游标，存在漏报和误报。phase26 补齐健康接线后，两份真实专项仍为 incomplete；其中一次另暴露 UART 控制键早于前台交接标记的验收驱动窗口。当前已修驱动并转入 phase27 冻结重验；旧回执保留历史范围，不用于证明随后修改的源码。

本次修复沿原 Runtime 读取真实已发布设备请求（包括 cancelled/Draining）的数量和最早起始 Stamp；不把合法的任意 sleep/read/follow/child 等待一概判为故障。BSP 在原 timer 和 idle 路径按 Runtime Stamp 去重检查，真实设备与正常日志取最老有效年龄，原阈值仍为 queue_depth=8、lost_per_check=8、free_pages=16、stalled_ticks=100、consecutive=3、cooldown_ticks=100。诊断仍只报告。

正常日志健康状态由 [health_progress.rs](../src/diagnostics/health_progress.rs) 的每 CPU 固定容量 tracker 管理：首次非空、闲置后新积压及 clear 新代分别起算；仅真实 write、flush、ledger confirm 全部成功后发布该 CPU 的进展，不让另一 CPU 掩盖停滞。保存的 tick 是候选/费用准入的观察时刻，不是硬件 flush 完成时刻。确认进展发布竞争明确返回 ProgressUnavailable，时钟域、倒退、未来时刻与耗尽明确拒绝，不填零或截短为正常值。

新增 [diagnostics_health_probe.rs](../src/user_runtime/baremetal/diagnostics_health_probe.rs) 仅在 diagnostics-health-probe 验收 feature 下暂缓原设备适配层 poll：原 VirtIO 提交、IRQ、Runtime、费用与 DMA 生命周期保持原门。phase27 真实双启动已经看到日志扇区确认进展、少于积压阈值的两请求仍保留、idle 发出停滞告警，随后恢复原 poll 并完成回收；两项真实摘门反例另由原年龄断言判红。完整root、normal、设备、日志、模块回归及三档九启动的新回执均已通过；最终八业务角色、十七套离线测试及两路独立复核已收口，旧失败按各自历史范围保留。

| 能力 | 已有实现 | 本次新增 | 真实接入位置 | 验收 | 状态 |
| --- | --- | --- | --- | --- | --- |
| 宿主日志与日志存储 | [logging.rs](../src/logging.rs)、文件系统 LogStore 的授权/轮转/恢复 | 保持原协议；诊断事件单列来源 | 宿主原 Logger | phase27全库1841通过、4忽略 | 原能力回归通过 |
| 内核结构化事件 | 现有串口文本标记 | no_std 固定版本 wire、原身份、单调时域、损失状态 | 统一启动、Runtime、trap、syscall | core/11类真实事件/17套离线 | 本轮范围通过 |
| 用户日志与权限 | 原 Pid/TaskKey、能力、copy/pin、预算门 | 独立诊断权限、服务端来源身份 | 原 Runtime syscall、SDK | 原Runtime及真实Ring3四守卫 | 本轮范围通过 |
| 有界追踪 | 原睡眠/唤醒/中断/重启 | 配置和会话代际、游标/缺口/冻结 | 原阻塞机制、Ring3 diag | core必要性、真实target TRACE/取消/短写 | 本轮范围通过；生命周期实测限下文 |
| 系统快照与健康 | 原 Scheduler/MemoryManager/IoShaper/FD/IPC | 有界采样摘要与阈值 | 读取原权威对象 | 快照、每CPU核心对照、真实idle/恢复双启动 | 本轮范围通过 |
| 性能统计与实际采样 | 原 tick、trap 保存帧、CPU/GPR 上下文 | 明确单位直方图、IRQ 实际 RIP、镜像匹配 | 原 timer/trap，不伪造栈 | 6真实样本、双CPU六帧耗时、三档九启动 | 本轮范围通过；IRQ栈Unavailable/PMU受限 |
| 用户异常 | 原隔离、停止、off-CPU 回收 | 原现场诊断记录 | 原用户 trap/fault 路径 | 原业务19场景及精确异常事件 | 本轮范围通过 |
| kernel fault/panic 与 SMP 协调 | 原 fail-stop、原 IPI/TLB 协议 | 预分配现场、单主采集、有界 Partial、二次故障 | 统一内核真实故障入口 | 八probe/16boot及协议必要性 | 本轮双核范围通过 |
| 正常日志持久化 | 原块驱动与用户文件授权 | 有界后台排出与费用分账 | 原预算与独占诊断设备 | r2真实跨boot/历史clear、满容量及失败模型 | 本轮范围通过；原timeout根因未知 |
| 崩溃跨重启恢复 | 原 ATA PIO、SectorDevice | 提前准备的独占诊断设备、双 bank 提交/校验 | panic 不取 Runtime 锁 | 六持久化probe恢复/导出/clear、两存储typed降级 | 本轮范围通过；降级不认落盘 |
| Ring3 命令与离线工具 | 原 Shell fork/exec、SDK、ELF门 | diag、版本化导出/重新导入 | 原 syscall/SDK/构建打包 | 真实交互6命令、4096B导出往返及离线恶意输入 | 本轮范围通过 |
| 网络与服务适配 | 集成起点的网络及服务管理 | 公共事件入口、syscall49结果薄接线；保留服务ABI63 | 原Runtime/IoShaper及服务资源门 | 本次集成的库回归、附加构建与服务双平台启动 | 网络内部完整追踪未接；服务接线范围见顶部集成节 |

本轮已按代表性基线、协议/缓冲/权限/工具并行实现、统一内核接线、正常排出/实际采样/崩溃跨重启、774输入冻结与正式回执完成验收。各阶段历史失败不被随后通过覆盖；下述实现边界与未定位风险继续有效。

## 采样与栈捕获协议

- 性能采样事件的 `values` 保存 IRQ 实际保存帧中的 RIP、RSP、RBP 与 RFLAGS；离线解码器把它们分别标为 `instruction_pointer`、`stack_pointer`、`frame_pointer`、`rflags`。这些寄存器值来自该样本的保存帧，不代表已经成功读取调用栈。
- 保存帧索引已修正为 `sample.values=[frame[17],frame[20],frame[10],frame[19]]`；其中frame[18]是CS，原先误当RFLAGS，现取frame[19]。phase15-normal-r2已用真实QEMU timer sample和精确ELF通过该门，详见该冻结历史节；旧镜像样本不就地改写。`events --hex`及`trace export --hex`输出每条完整256B的`event_hex`；文本中有RIP字段本身不等于符号化通过。
- 当前 IRQ 路径没有经过验证的栈映射读取能力，因此采样不沿栈链解引用。样本用 `SAMPLE_STACK_UNAVAILABLE` 和 reason code 1（`IRQ path lacks validated mapping access`）说明栈帧不可用；解码结果保留寄存器并报告 `stack_frames=[]`。不得把空栈帧解释为已采集到零层调用栈。
- ELCTX001 的 512 字节布局保持不变。Context flags 的 bits 16–23 承载栈捕获 reason code；reason code 1 表示 `capture not attempted`。离线解码器检查栈状态、长度与原因码的一致性。为兼容旧记录，栈状态为 unavailable 且 reason code 为 0 时仍可解码，并标记为 `legacy_reason_unspecified`。
- 合成样本和Context fixture只证明编码/解码约定。phase15的真实timer样本另由独立严格门验证，不能将该结果外推为IRQ栈展开；源码改变后须重跑。当前phase27真实normal有6条timer样本、4条精确符号解析、2条明确Unavailable，计算函数命中1条；旧回执仍不重绑，也不外推每个线程均被解析或IRQ栈展开。

## 已核实的复用边界

- [用户运行账本](user-runtime.md)：统一 Runtime 独占 Scheduler、MemoryManager、PhysicalMemory、IoShaper，用户地址完整预检/pin，停止与 off-CPU 回收。
- [设备账本](device-model.md)：原 ATA/VirtIO/IRQ/DMA 驱动和停止门。诊断不复制驱动。专用诊断磁盘与原 primary-master 的 swap、启动卷、/data 分开，实际隔离及设备身份见下文。
- [内存账本](memory-management.md)：静态诊断缓冲计入内核镜像静态保留；不自建物理页池。
- [内核调度账本](task-runtime-kernel.md)：统一内核不可抢占和双核共享 Runtime 锁的既有边界，诊断不能依赖该锁处理 panic。
- [文件系统账本](filesystem.md)：宿主日志现有提交协议保持权威。
- [时间账本](timekeeping.md)：时间 V1 当前未接统一 Ring3，诊断保留原 tick/TSC 域；tick 不是毫秒，UTC 可用性不能臆造。
- [Shell 账本](shell-improvements.md)：真实 Ring3 Shell fork/exec 与共同语法门；不放宽 ELF、用户窗口、栈容量。

## 模块入口与生产路径

| 入口 | 职责和边界 |
| --- | --- |
| [diagnostics/mod.rs](../src/diagnostics/mod.rs) | no_std、安全 Rust 核心，集中导出，禁止 unsafe |
| [event.rs](../src/diagnostics/event.rs)、[buffer.rs](../src/diagnostics/buffer.rs) | 固定 wire 编解码、有效性检查、每 CPU 有界保留和损失计数 |
| [trace.rs](../src/diagnostics/trace.rs)、[stats.rs](../src/diagnostics/stats.rs) | 追踪/采样控制、过滤、固定直方图及只报告的健康检测 |
| [crash.rs](../src/diagnostics/crash.rs)、[persistence.rs](../src/diagnostics/persistence.rs) | 固定胶囊、单主协调、串口帧、双 bank 提交；不获取 Runtime 锁 |
| [user_runtime/diagnostics.rs](../src/user_runtime/diagnostics.rs) | syscall 51 ABI v1、原进程授权、用户地址预检/pin、原 I/O 费用门 |
| [baremetal/diagnostics.rs](../src/user_runtime/baremetal/diagnostics.rs) | 双核静态保留、独占 secondary ATA、正常排出、IRQ 采样与 fatal 汇集 |
| [main.rs](../src/user_runtime/baremetal/main.rs)、[context.S](../src/user_runtime/baremetal/context.S) | 统一启动、真实保存现场、用户异常隔离、panic、stop IPI 和 Ring3 接线 |
| [diagnostics.h](../src/user_runtime/sdk/diagnostics/diagnostics.h) | C 端操作号/权限位/布局、128B 请求及小端读写/CRC |
| [Ring3 main.c](../src/user_runtime/apps/diagnostics/main.c)、[checks.c](../src/user_runtime/apps/diagnostics/checks.c) | 原 SDK/Shell fork/exec 的 diag 与权限、地址、取消、短写检查 |
| [tools/diagnostics](../tools/diagnostics)、[tests/diagnostics](../tests/diagnostics) | 分阶段验收、离线取证、回执生产及独立校验 |

源码接线存在不等于真实内核验收已通过。process/exec/threads 沿原路径记录创建、退出、fork、exec、线程；调度派发记录切换与运行/等待统计；syscall 结束记录调用和结果，并为代表性的内存、设备、IPC、文件、授权拒绝分类。原缺页处理结果和 async I/O 完成也接入原停止/取消门。IRQ/Sample 从真实保存帧读取，启动、健康、用户异常及 fatal 分别由统一入口产生。事件身份包含真实 TaskKey 的 namespace/slot/generation 与 Pid/Tid，不能只凭可复用 PID 关联历史。

网络目前只有 syscall49 的代表性结果事件及公共 Kind::Network 接口，不是协议栈内部完整包/连接追踪。当前集成起点已包含服务管理，保留其真实Ring3 init、服务ABI63及原监督/停止/回收门；服务管理仍以[自身账本](service-manager.md)为权威，不因此新增服务专用全生命周期诊断事件协议。原 logging.rs/文件系统 LogStore 保持宿主/文件系统日志的原权威协议；诊断专用盘 ELDE 事件另有来源，不替代原日志和不可丢失安全审计。

## 版本化格式、时间与离线取证

所有整数显式 little endian，不转储 Rust/C 内存布局。ELDE v1 每条256B：

| 字节区间（左闭右开） | 内容 |
| --- | --- |
| 0–8 | magic、u16 version、u16 declared length=256 |
| 8–24 | u16 kind、u8 severity、u8 source、u32稳定事件ID、u16 module、u16 CPU、u32 flags |
| 24–56 | u64 boot、session、每CPU sequence、buffer generation |
| 56–108 | 时钟domain/ticks、TaskKey namespace/slot/generation、Pid/Tid、clock flags、text length |
| 108–112 | 必须为零的保留区 |
| 112–144 | 四个由kind/id解释的u64 values，不是任意用户缓冲转储 |
| 144–208 | 最长64B UTF-8，控制字符净化，不拆UTF-8字符 |
| 208–240 | 32B镜像build identity |
| 240–252 | 必须为零的保留区 |
| 252–256 | CRC32C覆盖前252B，反射多项式0x82f63b78 |

kind稳定数值：Boot=1、Task=2、Schedule=3、Syscall=4、Exception=5、Memory=6、Device=7、Irq=8、Ipc=9、File=10、Authorization=11、UserLog=12、Sample=13、Health=14、Network=15、Crash=16。`--kind` 使用 `1 << (kind-1)` 掩码，例如Sample=4096、UserLog=2048。severity为Trace=0到Fatal=5；source区分Kernel=0/User=1/Firmware=2/External=3。flags明确身份有效、截断、不完整、抽样、地址载荷、boot/build有效、栈不可用和脱敏，未知值不能填零冒充有效数据。

游标为(cpu,generation,sequence)。控制/摘要为256B ELDS0001帧，CRC32C同样覆盖前252B；它不是ELDE事件，事件导出中Gap/End/Scan控制记录也须保留语义。崩溃列表为ELCDIAG1专用固定布局。胶囊ELCRSH01 v1固定4096B、CRC32覆盖前4092B；ELCTX001上下文固定512B，由外层校验保护。事件CRC32C与崩溃CRC32不可混用。

Runtime事件时钟域取原namespace，值是共享scheduler tick并带可比较标记；硬件IRQ/崩溃TSC域按CPU为0x100+cpu，不声称跨CPU同步。只在可靠相同域内算时间差，tick不是毫秒，TSC不是UTC。当前无可靠UTC接线，不写宿主时间冒充来宾UTC。按CPU/序号稳定合并展示不是全局因果顺序。boot来自专用盘启动ledger代际，不是安全随机数；无后端时标未知。

phase20新增syscall同步服务计时使用独立`0x200+CPU`本地TSC域；它不能与`0x100+CPU`的IRQ分布直接合并，仍不承诺跨CPU时钟可比较。STATS metric2/3的ELDS type7原w2..25保留，w26..30为`[请求CPU,0,0,missing,flags]`；flags唯一来源位为`1<<16`（原coarse Runtime ticks）或`1<<17`（硬件TSC）。coarse分支是原共享Runtime域累计统计，w26仅回显请求，不冒充CPU局部分账。低7位依次为Busy、时钟不可用、时域不符、倒退、溢出、missing为下界、零时差。Busy无法取gate时只置原因和下界标志，不用无界原子重试伪造精确missing；有效missing大于0必有原因，原因非零不保证missing大于0。syscall分布的contention目前为是否曾Busy的0/1下界，不是精确次数；原因与missing下界必须一并解释。平台Unavailable返回Again，不静默降成coarse或有效零耗时。`diag stats`的syscall两行显示missing/flags，完整字段可从原binary导出读取。新硬件实现的历史见phase20节，当前phase27冻结的双CPU正式结果见后文normal及独立回读。

同步I/O的metric12复用同一个平台`ServiceStamp`和真实`0x200+CPU`时钟，存入独立`SYNC_IO`；它与`SYSCALLS`共享[单一计量算法](../src/diagnostics/syscall.rs)，不相加为互斥时间，因为syscall包括其内部I/O服务及观测开销。metric12的w26..30与上述五格相同，普通查询读all，内部错误子账也先预检后联合发布。仅包围原stream/read/write backend，排除授权、admission、用户copy/pin、后续阻塞与off-CPU；零进度Again不记完成样本，短传输与硬错误仍可形成服务样本。读TSC前后有硬件及编译器顺序门，分布包含该窗口的测量成本，不作校准扣除。平台硬件丢失只记typed missing，不静默降级；默认宿主适配器显式coarse，`0x400+CPU`仅为该来源/单位标签，不能冒称跨Runtime共享的原绝对时钟，同步零差值也只记missing。phase27真实双CPU六帧metric2/3/12均有正TSC耗时；CPU0/CPU1同步I/O分别有1/6条missing，flags均为131076，缺失仍按原原因解释，不记为零耗时。原analysis分别保留每CPU总量、极值、桶及missing，不把两种本地时域相加为全局延迟。

[decode.py](../tools/diagnostics/decode.py) 支持events/crash/serial/logs/log-disk，原始输入上限16MiB、JSON导入上限48MiB；检查长度、版本、保留字节、CRC、序列/缺口和语义。events可含ELDE及ELDS的Gap/End/Scan，逐CPU拒绝游标回退或隐式跨代；混合流以frames/controls保留原顺序，纯ELDE的JSON结构兼容。控制游标允许因过滤合法前进，不能解释为跨CPU或跨boot的全局因果。导出schema elara.diagnostics.export.v1保留原始字节，重导入复核解码语义及原字节。符号化须同时提供精确ELF和symbols.json，校验ELF SHA256/build/load bias；不匹配拒绝，不用最新产物猜旧现场。导入路径/命令/文本只作数据，不执行。

## 并发、缓冲与退化契约

当前Recorder<2,32>为每CPU32槽，共64条、16KiB wire payload。核心泛型可配置CPU数，但统一内核、CLI、排出和胶囊仍是双核接线，不能只改泛型宣称任意SMP规模。

同CPU读/写/status/clear/freeze共用单次CAS try gate：Acquire取得，Release释放，不循环等锁。IRQ打断持锁写入、嵌套记录和读写竞争有界返回Busy并计Contention，不等待被打断者。槽先清published，写32个原子字，最后Release发布sequence；读侧Acquire取得完整序列、解码校验，并复核cpu/generation/sequence，不读取半发布记录。Runtime在原迁移/调度门内确定CPU，IRQ从本地APIC确定，不能相信用户自报CPU。

满载覆盖最旧槽，status暴露earliest/latest/capacity/used；旧游标返回Gap，清空后旧generation返回Stale。clear校验预期代际并checked_add递增，清publication、next=1，保留损失计数；freeze保留预触发数据，emit返回Frozen并计损失，thaw恢复。sequence/generation耗尽以Exhausted失败，不回绕ABA。损失分Filtered/Sampled/Overwritten/Capacity/Contention/Backend/Encoding/Frozen；损失计数fetch_add回绕会置overflow，不是饱和计数。

热路径不堆分配、不等盘、不持诊断锁回调其他子系统，不递归记录自身失败。基础记录默认开启，trace/profile默认关闭；活跃trace的过滤/确定性抽样改变保留观测，不能改业务授权/调度。Trace/Profile各是一个全局有界会话，以真实owner和generation校验；命令沿同会话且有相应权限的父Shell链确定controller（最多64层），短命令退出后仍可由父Shell控制。任务退出/权限下降仍沿原Runtime门调用revoke；已修复其竞争Busy时丢失清退的问题：活动状态改为AtomicU64会话代际，0表示关闭，start在写完owner/配置后Release发布非零代际；revoke不取gate，Acquire读取活动代际、核对owner，再以单次CAS仅关闭所观察的那一代。status/select/sample_due等常规操作仍保留try-gate，不承诺竞争时成功。是否停止/可回收仍由原Runtime证明。follow无记录进入Pending::Diagnostics原阻塞/唤醒/中断机制，不忙轮询。NMI安全未承诺。

撤权线性化边界：独立控制API中，revoke若先观察到0，或所观察代际已被停止/替换，会返回false；它可线性化在随后独立start之前，不是禁止owner今后重新启动的永久封禁。新start使用checked_add且不回绕，旧撤权即使与新owner写入交错，也不能以旧代际CAS关闭新会话。实际权限下降、退出与同Runtime命令启动仍复用原授权/生命周期串行门，不能通过直接重建Runtime绕过。Trace/Profile持gate清退、旧代际及耗尽门已由仍适用的core必要性对照及phase27 root验证；Runtime权限降低/退出调用同一diagnostic_revoke。真实Ring3本次专门验证targeted TRACE：starter退出仍active、target退出后同session停止，不能外推PROFILE退出、controller退出或权限降低的额外真实实验。

## 权限、ABI和费用

syscall51、请求版本1、严格128B/16个u64字：version/cpu/buffer-generation/sequence或offset/pointer/bytes/flags/kinds/module/severity/begin/end/domain/every/session/event-id。module=65535全选，event-id=0全选；flags bit0限定CPU、bit1 own、bit2时间范围，FREEZE单独用flags0/1。输出每次最多256B，CRASH_READ分块读取4096B。Rust入口和C头共同定义操作号与错误码，ABI测试核对。

稳定操作号：STATUS=0、LOG=1、EVENTS=2、STATS=3、SNAPSHOT=4、TRACE_START=5、TRACE_STOP=6、TRACE_SHOW=7、TRACE_EXPORT=8、PROFILE_START=9、PROFILE_STOP=10、PROFILE_REPORT=11、CRASH_LIST=12、CRASH_READ=13、CRASH_CLEAR=14、CLEAR=15、FREEZE=16、FOLLOW=17、RESTRICT=18、HISTORY=19、HISTORY_CLEAR=20。HISTORY请求word3为磁盘序号，0表示最早；普通记录返回正序号，下一次用返回值+1，NotFound表示结束、Stale表示轮转或已清空缺口。word3=u64::MAX查询同一IO_BUSY门内历史边界，仅此请求允许返回0及带CRC32C的ELDS0001 type11；word2..6为earliest/latest/capacity/floor/clear-generation，capacity=128、floor>=1、earliest=max(latest-127,floor)，空时earliest=latest+1；word7..30保留零。查询只需DIAG_SYSTEM，经原用户页检查/pin及512B I/O费用门，不借用RAW权限；Runtime验证类型、CRC、范围和保留区，普通记录零返回仍拒绝Io。HISTORY_CLEAR的代际/权限/费用详见phase17节。SDK el_diag_init初始化16字，el_diag通过原el_call提交，不把请求内存强转Rust结构体。

| 权限位 | 值 | 允许操作/边界 |
| --- | --- | --- |
| DIAG_LOG | 1 | 提交1–64B用户日志，server填写User来源和真实身份，仅Info/Warning |
| DIAG_OWN | 2 | status/events/snapshot/follow；无SYSTEM时仅本进程可见记录/线程 |
| DIAG_SYSTEM | 4 | 扩大系统查询；history需此位，stats需OWN与SYSTEM |
| DIAG_TRACE | 8 | trace start/stop/show；export另需OWN |
| DIAG_CLEAR | 16 | clear/freeze/thaw；清崩溃另需RAW |
| DIAG_RAW | 32 | crash list/read；普通事件无RAW清values并置REDACTED，防地址载荷泄露 |
| DIAG_PROFILE | 64 | profile start/stop/report |

全部掩码127；RESTRICT仅减少已有权限，用户不能自行grant。授权绑定真实进程行/TaskKey，旧PID和跨实例不能成为授权。所有操作先权限、后用户指针，不先清空或消费游标。copy-in/out复用原完整区间校验/pin，跨页失败回滚、结束释放pin。Permission/Again/Busy/Stale/TooBig/Fault/NotFound/NotImplemented/Io分别保留，不用空数组吞原因。

请求沿原Runtime的IoShaper admission/complete计费，不建默认Runtime。BSP空闲排出每tick至多一候选，以原诊断owner申请512B service I/O lease，释放Runtime Guard后写独占盘，再完成同lease；不持Runtime大锁等盘。ELDE逻辑256B，对应normal-log实际512B扇区与flush，logical/attempted/confirmed/flushes及后端损失/游标缺口分账。失败不假报确认写入；预算/取消/停止/回收仍服从原协议。

### 磁盘查询的 Busy/Again 重试契约

CLI 仅对 HISTORY、CRASH_LIST、CRASH_READ、CRASH_CLEAR 的 Busy/Again 作有界重试：首次调用加至多64次重试，共至多65次诊断调用、64次等待；其他操作不套用此规则。每次等待使用调用者原 Runtime 的绝对 tick sleep，下一次调用重新经过原权限、地址、代际和 I/O admission 门。sleep 返回 Interrupted 或其他错误立即向上传播，CLI 将中断映射为退出码130；不自动 restart，不忙等，也不新建 Runtime。诊断返回前释放本次用户页 pin，等待期间不保留 pin。

这四项的后端 Busy 来自访问 STORAGE、磁盘或写出结果之前的单次 IO_BUSY try gate；Again 则可来自取得 I/O permit 之前的预算等待。它们不是“零副作用重试”：syscall 在后端 try gate 之前已经完成用户区检查/pin，并可能取得 permit；取得 permit 后即使 Busy、实际完成0B，也保留整笔原 I/O 费用。当前请求上限分别为 HISTORY 512B、CRASH_LIST/READ 256B、CRASH_CLEAR 1024B；若65次都获得 permit 后返回 Busy，累计收费上限分别为33,280B、16,640B、66,560B，不能把这些失败尝试记为确认写入。后台 drain 同样先申请原 Shell owner 的512B lease，Busy 返回0B仍结算原费用；只有正常 flush 确认后才推进该条 Record 的持久化游标。候选选择的 tick/CPU 轮转及已检测 Gap/Stale 的游标处理另行发生，不保证整个排出尝试无状态变化。

HISTORY 没有隐式消费游标；原请求可在 Busy/Again 后重放，但 sequence=0 会重新选择当时最早保留记录，并非固定快照。等待中历史记录可能覆盖，显式 sequence 之后返回 Stale 必须保留，不能静默跳过。CRASH_CLEAR 的 Io 错误也不得自动重试：一个或两个 bank header 可能已经写入，flush 可能尚未确认；存储先进入未准备状态，仅全部清除及 flush 成功才发布空状态。CLI 只重试上述 Busy/Again，不重试 Io、Stale、Permission 或其他错误；普通 Recorder 的 Frozen 也可映射 Busy，因此不能把本规则扩展到所有诊断操作。

显式history --tail先取上述边界，再从max(earliest,latest-limit+1)读取至查询时的固定latest；空盘直接结束，--tail与--sequence冲突。它选择近期固定终点窗口，避免从恰好即将覆盖的最老槽起步，也不持续追逐活动尾部；它没有pin住磁盘槽，writer足够快时仍可能返回Stale并以部分失败退出。默认history和显式--sequence保留原最早/精确游标语义，不重置游标、不吞轮转缺口、不扩大环容量。CLI以固定256B缓冲合并格式化输出，在完整记录换行、二进制256B块、退出和错误FD切换处flush，保留正短写循环与失败前缀。phase27 normal真实执行history --limit 6 --tail及cancel/shortwrite等四守卫并通过；显式sequence、逻辑clear及重启另由phase27 admin与normal-log r2原证明覆盖，不把后者当作tail的重启专项。

当前统一内核的全局桶配置为1,048,576B/tick、同值 burst；Shell 和其派生 diag 的 client 桶各为81,920B/tick、同值 burst，并共享原 IoShaper 的全局门。此配置下单项65次 Busy 的上述最大费用小于独占 client burst，且一 tick 可补满该 client 桶；其他在途请求和全局竞争仍须服从原 admission。当前 PIT 使用除数0x2e9b，但 tick 不是通用毫秒单位，64次 sleep 也不是媒体完成时限：正常 ATA flush 的单阶段预算可达15秒，BSP 后台排出只在原调度器没有可派发任务时启动，try gate 不提供公平性保证。该重试只缓解短暂竞争，耗尽后保留原错误，不承诺覆盖所有合法媒体延迟或持续竞争。

## 快照、健康与性能边界

status/snapshot读原Runtime/Scheduler/MemoryManager/PhysicalMemory/FD/IPC/I/O账目，不另建总账。首行含进程/线程和运行状态计数、IPC流/排队字节、可见设备在途摘要；线程行含TaskKey/Pid/Tid、状态/FD、committed/resident/compressed/swapped页、限额/pending/retry、execution/blocking预算和权限。每行在Runtime串行点采样，有begin/end tick和一致性等级；多行不是全局同时刻，独立设备在途缺失项保留标记。fatal缓存只是一致的最近权威观测，带CACHED，不是新账本。

13类统计为Runtime/Wait/Syscall/SyscallError/Irq/IoQueue/IoComplete/PageFault/Reclaim/AllocationFailure/UserLog/Drop/SyncIoService，原0..11编号不变，SyncIoService追加为12，每类16桶。IoComplete6仅记录异步请求启动到终态的原Runtime tick，可含取消/drain等待；同步backend服务独立为12，不混成同分布。Runtime为每CPU/task的tick占用记账；PageFault/Reclaim/AllocationFailure的0值观测用于计次，不宣称测得服务延迟。输出domain、count/total/min/max/buckets/contention/exhausted；服务计时另带source/missing/flags。末桶含所有>=32768的值；是粗分布，不是精确百分位，无样本的零值不是零延迟。健康默认阈值queue_depth>=8、每次lost增量>=8、free_pages<=16、stalled>=100源tick，连续3次、冷却100tick；status可查，不自动kill/reset/reboot。

timer采样按每CPU IRQ stride启停，读真实RIP/RSP/RBP/RFLAGS；无映射验证就不读栈，具体不可用理由见前节。phase16新增受限Intel fixed0真实计数后端及类型化能力分支，范围、恢复门和原因码见“phase16 冻结与 PMU 受限支持”；当前QEMU实测architectural PMU absent，返回Unsupported reason1，不能据此认领Available硬件验收。performance.py使用相同原用户fixture，disabled/base/heavy各3次交错启动；host wall time仅描述QEMU TCG环境，不是硬件周期或硬实时保证。

## 崩溃协调、持久化和恢复

用户异常记录真实保存帧后沿原隔离/停止/off-CPU回收，不变成系统panic。内核异常取真实GPR/向量/error/CR2/CR3；PanicInfo没有的寄存器/异常号/error标不可用，不推算。panic入口输出固定11B标记后进入fatal，不格式化可变PanicInfo。

Coordinator固定CPU槽、唯一Primary、每槽一次发布且同boot不重置。Secondary保存有限现场后halt；stop IPI不取Runtime锁，不回收未证明停止peer资源。Primary有限collect，未响应保留Missing/Busy并标Partial。freeze每CPU只try一次，Busy可能未冻结；最近最多8事件是逐条完整的best-effort，不是全局原子快照。CPU各保留最多4项：CPU0在原32槽内有限扫描，若仍可读到初始化时发出的原始Boot，则保留该项及最近3个其它事件，代价是少1个近期槽；否则保持最近4项。CPU1仍保留最近4项。Boot被环形覆盖、读取Busy或clear后不保证保存，不重新发出Boot、不另建池、不伪造时钟或任务身份。早期8类fatal探针必须通过原始胶囊Boot业务门：ELDE CRC32C、boot/build、生产ID及availability均与真实初始化hook匹配；初始化时钟与task为不可用。reentrant只发固定ELDCR_SECONDARY_FAULT标记后fail-stop，不重写首份胶囊，也不假称保存了第二份现场。fatal不任意遍历用户栈、不解析ELF、不调用普通文件系统。

胶囊两个512B上下文各含availability、Identity/时域、22个保存帧字与mask、异常/页表信息、有限栈字段和build；资源/栈缺失显式标记。串口ELDCR01每帧有record sequence、chunk编号/总长/长度/CRC32/hex；4096B拆64帧、每帧64B，缺帧/重复/截断/损坏可拒绝。保存串口到宿主文件不是来宾持久化。

任务独占secondary ATA master和虚拟raw盘，primary仍给原启动卷/swap/data，不读写宿主实体盘。盘布局：sectors0–1双份boot ledger，2–3双份normal clear ledger，16–33两个9扇区crash bank，64–191为128扇区normal-log环，提前证明不重叠。身份为ATA字段指纹+generation1，不是加密随机身份。后端预先准备，IO_BUSY单次try门防止panic覆盖正常在途I/O；忙返回SerialOnly(Busy)，未准备返回SerialOnly(Unprepared)。

persist写8个payload扇区、emergency flush，再写版本/长度/设备代际/boot/record序号/payload CRC/commit marker/header CRC的header并flush；仅最终flush确认才Persisted。失败Partial/Unavailable并隔离不确定后端。record序号在I/O前已赋值，所以Partial串口也可能非零，不能凭非零序号判落盘。双bank保留旧记录，有界恢复，半写/未知版本/身份变化/两份均坏不格式化；ledger读取不确定fail-closed。normal-log每扇区ELDLOG01+身份/序号/boot+256B事件和CRC，有界128槽恢复。

UART每字节最多100,000次状态轮询，4096B胶囊固定64帧；collect使用显式次数上限。secondary ATA emergency 的每个状态等待在原TSC阶段期限之外再受1,000,000次状态轮询门限制，任一先到即失败，TSC停滞不再使该循环无限等待；normal flush仍使用原媒体期限，不把应急轮询上限套在正常路径。该结论有严格编译后的协议必要性对照，仍不是整个fatal路径的单一墙钟期限或硬实时认证。双故障/peer不响应/存储失败/串口不可用须分别真实probe。QEMU退出、来宾重启/reset也不是物理断电认证。

## 静态成本与复杂度

16KiB只是wire payload。reserved_bytes按实际目标size_of计Recorder/Trace/Profile/Metrics/Health与硬件Coordinator、缓存、后端最新4096B胶囊、游标/原子元数据；status static_diagnostic_bytes与crash资源可核对。不含ELF节对齐/代码、Runtime嵌入新增字段、每调用栈和原驱动保留，完整增量须比较同fixture基线/最终ELF allocated sections；没有旁路物理页池。

phase27 的[同夹具 ELF 回读](../target/diagnostics/phase27-footprint.json)绑定774个冻结输入和新 normal reader：fixture 10888B、SHA256 `8cd7e0cdfc656fef277b89475b8878b7070ba66937c894de7d63ac22dea5836c` 与基线逐字节一致；allocated memory/file 各增132200B，分节为.text增90112B、.rodata增12288B、.data增29800B、.bss不变。diag/diag-check/diag-admin/diag-admin-check/diag-sample-workload 映像分别为16344/16200/10632/15976/5056B，均不超过16384B。原normal的status实际报告static_diagnostic_bytes=28148，包含新每CPU健康tracker。[独立回读](../target/diagnostics/phase27-doc-readback.json)从两侧精确ELF重算一致；该增量包括代码、对齐和Runtime嵌入字段，不等于单独堆占用或任一操作延迟。

phase9历史镜像的只读ELF符号统计：EVENTS=17,128B、TRACE=176B、PROFILE=200B、METRICS=2,208B、HEALTH=120B、CRASHES=1,048B、CACHED=224B、STORAGE=4,296B，其余诊断输出原子/游标合计115B，诊断STT_OBJECT总计25,515B。该优化镜像未保留ENABLED独立1B对象，reserved_bytes声明口径仍计它，所以崩溃胶囊resources[0]报告25,516B。此数只绑定该次reader ELF SHA256 `e367185a721f9950410db7ae94229f6b4885b65fc94b79c69f400e062bfae9df`，不是未来源码或所有架构保证。胶囊原字节offset3584与JSON读数均为25516，胶囊SHA256 `b86f6919b3f33b08061348e28a866c089e71fbff032e9fa7c90c2e3aec3ee84b`。

| 操作 | 当前边界/复杂度 |
| --- | --- |
| emit/read一条 | O(256B)编解码/CRC、一次try gate，无堆/磁盘 |
| set_text | 先校验完整UTF-8，O(输入长度)，输出最多64B；用户LOG入口已把输入限为64B |
| clear/status/freeze | clear O(32)槽，其余固定元数据 |
| 查询/过滤 | syscall至多扫描32条，CLI默认limit64、上限4096，最多2CPU，分块输出 |
| 会话/统计 | 固定字段/原子计数，统计每类16桶，不随历史总量增长 |
| snapshot | 扫描原Runtime固定进程/线程/句柄容量，每行最多256B，非全局原子 |
| normal drain | 每源tick最多1条/512B+flush，O(1)，积压显式覆盖/缺口 |
| fatal存储 | 固定2CPU/最多8事件/4096B，9次扇区write+2次emergency flush |
| IRQ timer采样 | O(1)保存四个真实寄存器及try emit；不读栈/ELF、不分配；不可用栈带reason |
| 合并与导出 | 单次内核查询最多扫描32槽/输出256B；CLI最多2CPU、limit4096，O(limit×32)，暂存固定256B；稳定显示不是全局因果顺序 |
| 离线解析与符号 | 输入有上限，事件O(记录数×256)；S符号排序O(S log S)，A地址线性匹配O(A×S)、临时matched最坏O(S)，输出另计；只在离线阶段 |

phase27同源三档各3次实测及独立重算已通过，完整统计见后文phase27三档九启动性能；phase24旧结果保留其历史冻结范围。TCG墙钟波动大，不能给出稳定开销比例、生产或全部硬件保证。降级损失：Filtered/Sampled减少观测、Gap/Overwritten丢历史、Busy丢该请求、Partial缺peer/字段、SerialOnly无确认落盘、Unsupported无相应能力；不改变原业务授权/调度/取消语义。

## 命令、SDK与复现入口

以下PowerShell命令从已核实工作区根 `C:/Users/Administrator/.codex/worktrees/system-diagnostics/elara_os` 执行；产物只进入target/diagnostics。当前已构建并验证同冻结源码的正常交互镜像，可直接启动：

```powershell
python -B -u -X utf8 tools/diagnostics/acceptance.py interactive --name phase27-interactive
```

该镜像的release build、strict Clippy和用户程序原16KiB门均通过；[交互feature实机回执](../target/diagnostics/phase27-interactive/interactive-receipt.json)记录158.719秒exit33。通过原Shell实际执行help/status/log/events/crash-list及exec /bin/linked共6条命令；[独立原boot回读](../target/diagnostics/phase27-doc-readback.json)核对前后774输入、原命令及stdout的UserLog文本interactive-final，最后DIAG_INTERACTIVE_EXIT Code(47) resources_reclaimed=true，且无diag error。自动验证只替换UART传输为socket，仍是真Ring3与交互feature；不将其计作原19场景或性能样本。上面的stdio入口供人工交互，exec /bin/linked正常退出VM。源码变化后必须用全新name执行acceptance.py build --features diagnostics-interactive，不能重用旧identity冒充当前验收。

来宾 `/bin/diag help` 的命令范围：

```text
diag status|stats|snapshot [--cpu N] [--binary]
diag log TEXT [--warning]
diag history [--sequence N | --tail] [--limit N] [--binary | --hex] [--text TEXT]
diag events [filters] [--generation N --sequence N] [--limit N] [--follow] [--binary | --hex]
diag trace start [filters] [--every N]
diag trace stop [--session N] | show | export [filters] [--session N] [--limit N] [--binary | --hex]
diag profile start [--every N] | stop [--session N] | report
diag crash list | show | export [--binary] | clear
diag clear --cpu N --generation N | freeze|thaw [--cpu N]
diag-admin trace start --task NS SLOT GEN PID TID [filters] [--every N]
diag-admin history clear [--generation N --through N]
diag-admin stats [--cpu N] [--hex]
diag-admin snapshot [--hex]
filters: --cpu N --kind MASK --event N --module N --severity N --own --from N --to N --domain N
```

这些是实际Ring3程序，不转调宿主命令。所有数值只接受非负十进制，limit=1..4096；默认limit64、默认最多两CPU。events --follow要求显式--cpu，走原阻塞机制，Ctrl-C取消。trace/profile stop省略session时CLI先show/report取会话代际；旧session拒绝Stale。时间过滤须使用匹配domain/from/to；clear需先status取得当前cpu/generation再显式提交。crash clear具有破坏性，需要RAW|CLEAR并应先保留所需取证。

常用来宾示例：

```text
/bin/diag status
/bin/diag log hello-diagnostics
/bin/diag events --cpu 0 --kind 2048 --limit 6
/bin/diag trace start --kind 65535 --every 4
/bin/diag trace show
/bin/diag trace export --limit 32
/bin/diag trace stop
/bin/diag profile start --every 10
/bin/diag profile report
/bin/diag profile stop
/bin/diag stats
/bin/diag snapshot
/bin/diag history --limit 6 --tail
/bin/diag crash list
/bin/diag crash show
/bin/diag crash export
```

--binary给出保留版本/CRC的机器流；普通文本净化控制字符。stdout使用原write_wait分段至多256B，背压/短写继续按实际完成推进，部分失败可识别。退出码：0成功、1操作或部分I/O、2参数错误、77拒绝、130中断。表格/事件流/崩溃文件的机器协议分别检查，不把所有256B输出都当ELDE。

分阶段自动入口如下；正式JSON不能覆盖旧文件，需选择未用name/prefix/output。这里列的是复现入口，实际通过状态见证据段：

```powershell
python -B -X utf8 tests/diagnostics/abi_test.py
python -B -X utf8 tests/diagnostics/decode_test.py
python -B -X utf8 tests/diagnostics/report_test.py
python -B -X utf8 tests/diagnostics/verify_test.py
python -B -X utf8 tests/diagnostics/normal_log_test.py
python -B -X utf8 tests/diagnostics/crash_acceptance_test.py
python -B -X utf8 tests/diagnostics/pic_mask_test.py
python -B -X utf8 tests/diagnostics/cli_retry_test.py
python -B -X utf8 tests/diagnostics/sampling_test.py
python -B -u -X utf8 tests/diagnostics/event_acceptance_test.py
python -B -u -X utf8 tests/diagnostics/device_regression_test.py
python -B -u -X utf8 tests/diagnostics/admin_cli_test.py
python -B -u -X utf8 tests/diagnostics/irq_workload_test.py
python -B -u -X utf8 tests/diagnostics/irq_policy_test.py
python -B -u -X utf8 tests/diagnostics/target_trace_test.py
python -B -u -X utf8 tests/diagnostics/admin_acceptance_test.py
python -B -u -X utf8 tests/diagnostics/health_acceptance_test.py
python -u -X utf8 tools/diagnostics/core_acceptance.py all
python -u -X utf8 tools/diagnostics/crash_negative.py
python -u -X utf8 tools/diagnostics/acceptance.py policy
python -u -X utf8 tools/diagnostics/report.py root
python -u -X utf8 tools/diagnostics/acceptance.py build --name normal-final
python -u -X utf8 tools/diagnostics/acceptance.py run --name normal-final
python -u -X utf8 tools/diagnostics/crash_acceptance.py all --reader normal-final --prefix crash-final
python -B -u -X utf8 tools/diagnostics/health_acceptance.py --output target/diagnostics/health-final
python -B -u -X utf8 tools/diagnostics/health_acceptance.py --verify target/diagnostics/health-final/receipt.json
```

以上十七套Python离线测试与report.py的OFFLINE_TESTS清单一致，路径已逐个确认存在；入口齐备不代表最终全部通过。health_acceptance.py的生产命令要求health-final为尚不存在的全新输出目录，随后独立进程以--verify复核其receipt；命令示例不代表两次真实启动已经通过。phase15 sampling_test.py实跑10项，检验真实wire的时域/寄存器/精确ELF/往返，并用CS误作RFLAGS及去work取消检查的生产表达式变体判红。CLI原25项在phase16生产CLI上复跑通过，另新增PMU完整七字段/Unavailable/17B短写/binary原256B一项定向通过，最终实际项数以phase24 final的原CLI测试stdout为准，不把历史26项当当前计数。fixture编译完整生产CLI和原diagnostics.h，仅适配LP64整数并拦截int0x80；Busy/Again、65调用/64sleep、取消、时间溢出、导出offset、短写/部分失败及完整hex门不变。四项原retry摘门均先编译后由业务断言判红；这些不是QEMU设备或持久化证据。

normal默认流程的`/bin/diag-check events`按kind限定trace窗口、真实工作负载、冻结双核buffer并输出完整ELDE，覆盖Task/Schedule/Syscall/Exception/Memory/Device/IRQ/IPC/File/Authorization/UserLog。`production_events`独立保存原字节/解码/统计/精确diag-check ELF/runtime及身份，最终门重新校验，不只收成功标记。当前phase27的[normal原boot](../target/diagnostics/phase27-reader/boot-1796340853120901300.json)为39.218秒exit33，原19场景、四守卫、该11类门及严格采样均经[独立原角色回读](../target/diagnostics/phase27-doc-readback.json)通过；Device在此仅代表获准UART，IRQ仅timer，不冒充原驱动DMA。Boot由真实崩溃胶囊单独验。

performance.py的--root-receipt取root命令真实输出receipt路径，--normal normal-final绑定同源用户产物。module_regression.py命令须同时传入四项真实同源证明：--log-restart-proof需normal-log写入→重启→history读回，--device-regression-proof需[device_regression.py](../tools/diagnostics/device_regression.py)在max/qemu64各首启和重启的真实异步IRQ/DMA回执，--admin-proof需真实Ring3定向trace及逻辑clear后重启回执，--health-proof需health_acceptance.py的真实idle设备停滞告警与IRQ恢复回执。汇总另执行代表性network_runtime库回归，共五门；缺任一项保持incomplete。report.py final --evidence可重复传入baseline/root/core/crash-controls/normal/crash/performance/module-regression八类回执，--output使用新的target/diagnostics路径。verify.py独立要求八类唯一角色、原始JSON与投影一致、逐角色业务门和全部离线测试，不能只凭capability matrix自报passed。缺项保持incomplete，aggregate的partial不能升级成全完成。

以下离线例子绑定本轮phase27真实page-fault启动保留的独占虚拟盘副本和精确ELF；原验收reader已验证读取及clear，此副本保留clear前的committed内容，不向盘写入：

```powershell
python -B -u -X utf8 tools/diagnostics/decode.py target/diagnostics/phase27-crash-a-page-fault/committed-crash.raw --disk-sector 16
python -B -u -X utf8 tools/diagnostics/decode.py target/diagnostics/phase27-crash-a-page-fault/committed-crash.raw --disk-sector 16 --symbols target/diagnostics/phase27-crash-a-page-fault/symbols.json --elf target/diagnostics/phase27-crash-a-page-fault/kernel/x86_64-unknown-none/release/elara-user-kernel
```

JSON导入使用decode.py的--import-json和显式--output，导出后会重读确认原字节一致；输出仍限定本工作区target/diagnostics。串口原始数据可用--kind serial，normal-log磁盘可用--log-sector 64 --log-capacity 128；不向盘写入。本轮再次实际执行上例page-fault原盘的精确ELF解码并输出到[交付导出](../target/diagnostics/phase27-delivery/page-fault-export.json)，命令exit0、DIAGNOSTICS_EXPORT_OK kind=crash bytes=4096，CPU0的kernel_main+35522及CPU1的ap_main+114精确解析；再用--import-json导入[4096B原始胶囊](../target/diagnostics/phase27-delivery/page-fault-reimport.bin)，exit0、DIAGNOSTICS_IMPORT_OK bytes=4096。[逐字节回读](../target/diagnostics/phase27-delivery/readback.json)与[独立重新导入/符号重算](../target/diagnostics/phase27-doc-readback.json)均核它与八crash原件中page-fault的胶囊完全相等，SHA256 `1d50e6239e1df126e88ee297197a8bfc0ef562ee62d9eed3389e96c81319e07f`；此为既有启动证据的离线复核，不计作新增boot。

## phase27 收口状态与外部适配边界

1. 同源normal已通过原19个业务场景和真实diag denied/boundary/cancel/shortwrite四项断言；交互feature另有6条真实Shell命令和资源回收证据。
2. 八项crash probe已由16次真实启动和独立审计闭合：六项持久化恢复并逐字节导出/清空，两项storage-busy/storage-absent明确typed降级；不把降级路径报告成ATA落盘。
3. 正常日志已真实write/flush，r2后续独立boot恢复同marker/序号/介质；normal/emergency flush代价在性能和回执中分开。首轮180秒watchdog的现场根因仍未知，r2成功不改判该风险。
4. timer真实样本已在phase27冻结重验：6条样本中4条精确符号解析、2条Unavailable；三档九启动性能及独立重算均通过。受限Intel fixed0 PMU后端已有实现、策略及编译门，QEMU Unsupported不能冒充Available硬件计数认证。
5. 最终冻结后已重跑strict Clippy、全库/原模块代表性回归、核心格式/权限/必要性反例，并生成[正式总回执](../target/diagnostics/phase27-final.json)及[独立原件审计](../target/diagnostics/phase27-final-independent-1796343323389811300.json)。网络库回归不外推来宾外网或所有设备IRQ认证。
6. 开发分支里程碑提交由交付步骤完成；最新本地main及公共文件同文件交叉清单见下节，尚未合并或进行真实冲突解析。用户Runtime/内存/device/task policy/统一入口薄接线未来合并时仍须逐项回归，网络协议内部和服务分支适配未做就保持未接。
7. fatal没有整个流程的单一墙钟deadline；各有限阶段及ATA emergency独立轮询上限保留失败路径/必要性对照，不外推硬实时保证。Trace/Profile持gate清退的安全原子代际门已由适用core必要性对照及phase27 root验证；真实Ring3生命周期专项限targeted TRACE的starter退出保留及target退出停止，不将PROFILE退出、controller退出或权限降低写成额外实测。

phase27开发阶段的原范围是不自动合main、不推远端main、不自动建PR；随后用户已授权本文件顶部的独立主线集成与双远端发布。原TaskKey/CR3/TLB/Io停止与回收门仍是集成契约。宿主exec事务测试不能证明裸机故障已修：须保留真实owner/caller，等scheduler current与各CPU旧CR3 detach再回收；旧回执与当前源码不同只列历史范围。

### 原设备 IRQ/DMA 回归边界（phase24 已验）

本轮修改了统一 trap 的 PIC 保存/恢复，因此原设备异步 IRQ 必须另走真实回归。[原设备平台入口](../tools/device/platform.py) 的 `user-build` 后接 `user-vm` / `user-sse` 才是统一 Ring3 异步 VirtIO 路径；后两者各自包含首启和重启。最小 feature 为 `device-async`，`device-model` 和 `device-virtio` 分别仍可处于 polled ATA / polled VirtIO，普通空 features 的 normal 启动不能为异步 IRQ 背书。MSI-X 和 VT-d 使用原入口对应的 `user-msix-*` / `user-vtd-*`，按各自范围单独验收。

原平台接线把启动盘绑定为 `virtio-blk-pci,disable-legacy=on,drive=asyncblock`，保留末扇区 `ELAR` 与 byte252=73 的读取 fixture，并在原场景中插入 `ring3_async_device_block_irq_wake_shared_runtime`。首启、重启均须有 `DEVICE_FRAMEWORK_BOOT virtio=true completion=interrupt`、`DEVICE_ASYNC_SUBMITTED 2`、`DEVICE_ASYNC_COMPLETED 2 irq=`、该场景的 PASS、完整原业务和 exit33；VT-d 还须 `DEVICE_DMA_PROTECTION Vtd`。仅向诊断内核 build 增加 feature、仍用默认 IDE 启动参数，不满足这些门。

2026-12-03 只读检查时，本 worktree 的 `target/platform-tools`、`target/device-model`、`target/device-platform` 均不存在；原 runner 的默认工具路径不可直接运行。新增 [device_regression.py](../tools/diagnostics/device_regression.py) 已在进程内显式复用外部既有 QEMU/Zig，覆盖重新导入的 user-runtime runner 及其 base 工具绑定，不修改 Windows 配置。wrapper 为 suite 隔离 OUT，并串行运行 build / max / qemu64 和同套 `swap.raw`；源码快照显式剪枝各层 target，避免原 device snapshot 遍历构建产物。16 项离线工具测试不计作真实设备启动。正式命令为 `python -B -u -X utf8 tools/diagnostics/device_regression.py --output target/diagnostics/<全新目录>`；本轮phase27 [四启动原回执](../target/diagnostics/phase27-device/receipt.json)及独立verify均passed，max及qemu64各首启/重启均exit33、各20场景通过，两笔异步完成均有非零IRQ，DMA仍显式为ExplicitUnisolated。历史 [设备平台回执](device-platform-acceptance-2026-11-30.json) 不是本轮同源证明。

### 本地 main 的历史交叉接线观察（phase20，2026-12-03）

2026-12-03 本轮只读观察本地main为`660c670afd905b553075d6562fa907bb3ca543c2`，相对本任务起点`e3b885e8556934442a1ee665275fa5b5847d4640`前进14个提交、改动204个文件；两者merge-base仍为该起点。[交叉文件回读](../target/diagnostics/phase20-main-overlap-1796306493305046600.json)记录实际内容hash及五个交集，均不相同；这五处从前次观察feb8528到本次660c670没有新增diff。此前feb8528/12提交/191文件、f445ae9/11提交/150文件及c22432d/10提交/143文件均为历史。开发分支HEAD仍为起点，诊断增量在工作树中。本次没有fetch，以上只说明已存在的本地引用，不代表远端最新状态；没有切分支、合并、提交或推送。

比较 `git diff --name-only <起点> main` 与当前工作树相对起点的已跟踪改动，交集为以下五处；这是同文件交叉清单，尚不能据此断言存在或不存在 Git 文本冲突：

| 公共文件 | main 自起点的新内容 | 将来适配与回归门 |
| --- | --- | --- |
| [README.md](../README.md) | 网络 EDNS、受权 DHCP 配置和持久 DNS 流水线入口与状态文字 | 保留网络唯一账本入口及本诊断唯一账本入口，不能用任一分支历史回执给另一分支背书 |
| [baremetal/Cargo.toml](../src/user_runtime/baremetal/Cargo.toml) | RX owner、DNS pipeline及拒绝对照、Shell config及拒绝对照、DHCP-DNS共六个feature，并扩充smoltcp iface-max-addr-count-3 | 合并保留诊断十个feature与原网络feature/依赖，不扩大默认功能；分别重跑相关正例/拒绝镜像构建和原门 |
| [baremetal/main.rs](../src/user_runtime/baremetal/main.rs) | `finish` 的 DHCP-DNS、RX owner、DNS pipeline、Shell配置标记及 `launch_network` 的 pipeline分派 | 保留诊断trap/PIC、panic和Ring3接线，同时逐项核对原网络完成/清退断言、Shell启动和参数分派；同源重跑对应Ring3回归 |
| [process.rs](../src/user_runtime/process.rs) | 测试专用 `write_user_for_test`，复用原 MemoryManager 写入及 Copy 错误 | 保留诊断生命周期接线和网络用户拷贝测试入口，不能另建用户内存旁路；重跑 Runtime 与 DHCP/DNS 授权测试 |
| [syscall.rs](../src/user_runtime/syscall.rs) | 新增 `Errno::Stale = 116` | 与诊断既有 Stale 错误合并为同一枚举项，保留 syscall49/50 各自 ABI 和原授权门，重新核对 C/Rust 错误码 |

main 同期还更新了原网络 Runtime/socket/DHCP/DNS、SDK、应用、验收工具及 [baremetal/external/mod.rs](../src/user_runtime/baremetal/external/mod.rs)，但这些路径不在上述工作树已跟踪改动交集内。无同文件交叉不等于没有语义依赖：未来合并仍须保持 syscall49、原 Runtime/IoShaper、网络授权与清退门，并重新核对网络协议内部事件和服务适配的实际范围；当前仅有代表性 syscall49 结果事件和公共 Network 事件入口，未因此升级为完整网络内部追踪。

### 当前已观察本地 main 的合并接线清单（phase27）

[最新只读交叉回执](../target/diagnostics/phase27-main-overlap-1796341955264118600.json)在生成时实读本地main为`772d159e6bb3a9dab9854702be2642355f5341f5`，开发分支当时HEAD为起点`e3b885e8556934442a1ee665275fa5b5847d4640`。该段只描述只读观察时点；本轮最终开发分支提交由交付步骤另行核对，不能用本文旧观察替代最终Git证据。没有fetch，观察只代表当时本地引用。phase20五交集与phase24的b604332观察均为历史；当前交集仍为下列七文件，回执逐个核对内容hash均不同；同文件交叉不等于已证明文本冲突，也不等于已经完成合并适配。

| 当前交叉文件 | 合并时须保留的接线与回归 |
| --- | --- |
| [README.md](../README.md) | 同时保留诊断与网络各自唯一账本入口，不把历史状态覆盖当前证据 |
| [baremetal/Cargo.toml](../src/user_runtime/baremetal/Cargo.toml) | 保留诊断受控features、网络features及依赖；逐镜像strict build/Clippy，不扩大默认功能 |
| [baremetal/main.rs](../src/user_runtime/baremetal/main.rs) | 同时核原网络完成/清退及诊断启动、trap/PIC、panic、Ring3与真实保存帧路径；重跑原业务、device IRQ/DMA和八crash |
| [ipc.rs](../src/user_runtime/ipc.rs) | main新增NetworkEcho的流类型排除与peer分类；与诊断IPC事件薄接线合并，不将网络echo当本地stream |
| [mod.rs](../src/user_runtime/mod.rs) | main新增EchoOpen导出，与诊断SDK/状态入口共同保留；重跑Runtime和网络共享授权测试 |
| [process.rs](../src/user_runtime/process.rs) | 保留main的write_user_for_test原MemoryManager入口及诊断身份/生命周期、CR3停止后回收门 |
| [syscall.rs](../src/user_runtime/syscall.rs) | Stale=116只保留一个枚举项；保留NetworkEcho transfer排除、syscall49与50各自ABI、原授权/copy/pin/费用门 |

未来合并必须在合并后的新源码冻结上复跑相关网络及本模块正式门，不能拿本次774输入给合并结果背书。网络协议内部和外部服务分支仍只预留公共事件接口；不复制其他会话未提交源码，不直接编辑主目录。

## 证据与限制

开发前在本分支对应基线运行：`rustc --edition 2021 -D warnings --test src/user_runtime/harness.rs -o target/diagnostics/baseline-user.exe`，随后 `target/diagnostics/baseline-user.exe --test-threads=1`：297 passed、0 failed、0 ignored（3.16 秒）。这只证明原用户/内存/任务策略基线，不证明新增诊断，也不是全库回归。

截至 2026-12-03，诊断核心和 ABI 有模型/静态验收证据：`python -B -X utf8 tests/diagnostics/abi_test.py` 为 4 项通过；`python -u -X utf8 tools/diagnostics/core_acceptance.py positive` 为 127 passed；`python -u -X utf8 tools/diagnostics/crash_negative.py` 的 5 个损坏/提交门反例通过。历史 `python -u -X utf8 tools/diagnostics/report.py root` 曾为 1,754 passed、0 failed、4 ignored；随后[冻结快照 root 回执](../target/diagnostics/root/checks-1796279775276297700/receipt.json)记录 strict Clippy 通过及全库 1,770 passed、0 failed、4 ignored（测试段 823.16 秒），回执 SHA256 为 `0a83fb41260a4919c89fb7a589c1a4f0b1de3038af3d526bf73656fd82f63879`。这些结果各自只绑定回执中的输入清单；后续 trap/PIC 修复已改变源码，因此 1,770 项结果也已成为历史同源范围，不能作为当前源码验收。受影响用户 Runtime harness 在加入 `current_thread()` 一致性查询及测试后为 323 passed、0 failed、0 ignored；`normal-disabled` 的 strict Clippy/内核构建也曾成功，但该构建后源码快照已改变，不能作为当前源码验收回执。

并行局部复核实际命令：`rustc --edition 2021 -D warnings --test src/diagnostics/harness.rs -o target/diagnostics/panic-review.exe` 后执行 `target/diagnostics/panic-review.exe --test-threads=1`，129 passed、0 failed、0 ignored；`rustc --edition 2021 -D warnings --test src/user_runtime/harness.rs -o target/diagnostics/exec-investigation/tests.exe` 后执行 `target/diagnostics/exec-investigation/tests.exe user_runtime::tests::service_tests::exec_tests:: --nocapture --test-threads=1`，18 passed、0 failed、0 ignored、314 filtered out。后者没有新增owner主动退出专门用例，也不等于解决裸机Memory(Invalid)。panic handler固定输出回读为11B，main.rs针对性diff --check通过；这些是局部编译/策略证据，不是同源全模块正式回执。

随后Trace/Profile清退修复新增5项确定性测试，位于[trace.rs](../src/diagnostics/trace.rs)的内部tests：trace_revoke_bypasses_busy_gate_and_preserves_foreign_owner、profile_revoke_bypasses_busy_gate_and_preserves_foreign_owner、trace_stale_revoker_cannot_stop_replacement_session、profile_stale_revoker_cannot_stop_replacement_session、trace_profile_generation_exhaustion_never_reuses_revocation_key。实际执行`rustc --edition 2021 -D warnings --test src/diagnostics/harness.rs -o target/diagnostics/revoke-contention/tests.exe`和`target/diagnostics/revoke-contention/tests.exe --test-threads=1 --quiet`，134 passed、0 failed、0 ignored；`rustc --edition 2021 -D warnings --crate-type lib src/diagnostics/harness.rs -o target/diagnostics/revoke-contention/core.rlib`成功。局部[清退验证回执](../target/diagnostics/revoke-contention/revoke-acceptance.json)绑定本次输入源码清单/hash、编译/测试命令及完整输出、二进制hash；trace.rs SHA256为`74e96b37df87bb45a59f49df89b724dbbf87f3fee907cfe52bd2b7a30aef256f`。3个隔离反例均先在`-D warnings`下编译成功：分别恢复Trace/Profile撤权先抢gate，持gate时真实owner清退从Ok(true)退化为Err(Busy)，各1项业务断言失败、exit101；把代际CAS改为无条件关闭，则两项旧代际测试失败、exit101。原trace-owner权限门的必要性anchor保留。此回执是宿主核心局部证据，不是已纳入最终正式核心回执或已通过Ring3整体验收的声明。

历史失败：`normal-frozen` 与早期crash reader曾在Shell ready前于trap的current_task().unwrap() panic，exit35且uart_commands为空；一次Runtime查询取得相互校验TaskKey/Pid的改动当时没有同源成功结果，不能反推它就是根因。后续crash-persist reader又曾在多线程exec门触发Memory(Stale)/Memory(Invalid)，不同boot必须按各自source/ELF解释，不能合并旧日志推断。

phase9有新的真实Ring3读取进展，但正式结果仍失败：冻结source SHA256 `80324c8793747d0355f625f8ead9687ecd090bb8bc2ae3d29aaced97d78fd4db`。panic boot `target/diagnostics/phase9/phase9-panic/boot-1796278289626364200.json` 返回Persisted(sequence1,bank0,logical4096,written4608)、partial=false。重启reader `target/diagnostics/phase9/phase9-reader/boot-1796278361338550800.json` 进入Shell并实际执行crash list/show/export，读取sequence1/boot1以及完整块；但clear后第二次list仍sequence1，后续Shell exec触发TLB acknowledgement timeout并再次panic，exit35。原始TLB行记录wait_epoch49722、ack/global_epoch50738，不能把更大的ACK直接当本请求停止证明。phase9-acceptance.json仍status=failed、error=unexpected VM exit，未闭合清空、原业务完成和完整重启验收。此记录不声称Memory(Invalid)根因已修，也不把新的失败归因未经验证的生命周期假说。

### phase10：真实栈越界与 PIC 重入

phase10 reader ELF 的 SHA256 为 `f51221d7f5d20737040f55d515258f664bd3804685587483d06db86c7876f0cd`。[来宾 GDB 写观察回执](../target/diagnostics/phase10-watch-1796280782652368200/receipt.json)绑定 source SHA256 `fb4a82c992dfae5c31cccf0d934176e4ff549f60233d4bb4b31a9aeecb3d411c`、build `cb5bd7b7ca9d17637165ae438600731cd2203afccacaa5eddf41274b242d058c`，165 次 watch 命中中抓到 `SHOOTDOWN.epoch` 从 164 被改写为 32。写入后 RIP=`0x15f8b6`，即 `memcpy` 的 `rep movsq` 之后；RSP=`0xd6cd98`，已低于 CPU0 trap 栈底 `0xd6cf40` 共 424B。栈顶返回地址 `0x13aa06` 位于 `diagnostics_hardware::irq`，其 `0x13aa00` 调用把本地 240B Event 从 `rsp+8` 复制到 `rsp+0x118`。这直接证明该镜像发生越界栈写并覆盖 TLB mailbox，不是用 ACK 大小猜测根因。回执 SHA256 为 `229593cde75c5964debf6e0c13f365b4f7c1d0575565f15b8e9830f7ad8a7396`；该观察运行仍 exit35，记录有调试连接重置，不能记为成功启动或模块验收。

同一 ELF 中，CPU0 trap 栈为 65,536B，紧邻其下的 mailbox epoch/root/publishing 到栈底仅 40/32/24B。只读反汇编取得可到达 `smp::invalidate` 开 IF 点的深链：下表 frame 包括函数 prologue 保存寄存器，不包括调用者压入的 8B 返回地址，也不包括最外层汇编 trap 的保存现场。

| 函数 | phase10 地址 | frame 字节 | 下一层调用点 |
|---|---:|---:|---:|
| `process_interrupt` | `0x156080` | 7,832 | `0x15ad78` |
| `file_calls::execute` | `0x109300` | 9,960，另压参数 32 | `0x10a7da` / `0x10adf0` |
| `spawn_path` | `0x128ef0` | 1,928 | `0x1299b6` |
| `spawn_set` | `0x127be0` | 20,920 | `0x128320` |
| `spawn_set::closure` | `0x128b90` | 120 | `0x128bd3` |
| `LinkPlan::load` | `0x11a8a0` | 536，另压参数 16 | `0x11a9bb` |
| `MemoryManager::transfer` | `0x1476c0` | 4,280 | `0x1477d8` |
| `MemoryManager::fault` | `0x143fe0` | 9,640 | `0x14460f` |
| `MemoryManager::install` | `0x146510` | 56 | `0x1465be` |
| `Swapping::install` | `0x102180` | 136 | `0x1022ae` |
| `Paging::demote` | `0x1490f0` | 8，尾跳前已释放 | `0x1491b2` 尾跳 |
| `smp::invalidate` | `0x13cd00` | 88 | `0x13cd2c` / `0x13cead` 内联 `sti` |

该链累计 `55504 frame + 10×8 call + 32+16 参数 − 8 已退出 demote frame = 55,624B`。在最外保存现场约 1KiB 之外，同栈 Ring0 IRQ 又无条件分配旧 `process_interrupt` 的 7,832B，再加第二层汇编现场、IRQ 函数 568B 及返回地址，静态可达路径约 66.1KB，超过 65,536B；对齐和具体动态分支影响精确峰值。静态路径与上述动态越界写相符，但不把整条最大路径冒充已完整恢复的动态 backtrace，也不将未穷尽的间接调用当作全图上界。

源码审计同时定位两项叠加问题：shootdown/分配器等待可临时执行 `sti; pause; cli`；旧 vector241 和 Ring0 返回无条件 `restore_pic()`，会把外层 trap 为保护深 syscall 栈而设的 master mask `0xff` 恢复为普通路由 mask。PIC 是 BSP/AP 共享设备，AP 的旧恢复操作也可能覆盖 BSP 的保护。当前开发源码把 Ring3 大帧移到 `#[inline(never)] process_user_interrupt`，保留轻量 `process_interrupt` 处理同环 IRQ/IPI；`TrapPicMask` 只由 BSP 读取并恢复入口前的 master mask，AP 不触碰共享 PIC，正常路由恢复也限于 BSP。IRQ measurement 后创建、先析构，PIC mask 最后恢复；Guard 仍在原 Ring3 生命周期内释放，原 TaskKey/CR3/TLB 停止门未被绕过。

上述修复针对正常同环 IRQ/IPI 的重复大帧与 PIC 提前放行，不构成深 syscall 上任意同步异常/fatal 的应急栈保证。fatal 自身在 phase10 ELF 仍需约 14KiB，未实现专用应急栈时，不承诺栈已耗尽情况下仍能完整取证。后续phase11读回结果见下节；真实ELF栈帧上界审计、正反对照及本节先前列出的最终验收仍分别按证据范围判断，不能只因单次不再panic就全部认领。

### phase11：原业务完成，崩溃完整读回仍失败

[phase11 reader回执](../target/diagnostics/phase11-reader/boot-1796282233823426500.json)绑定 source SHA256 `6939d0e3e3349888a6d8f84d22046ef071e3dc1a925cea31a9b5e8acfaad46cd`、build `3f32c6a86477731141fda7800b920194e26b2e6a34b30776815526de84aa271d`，source与observed_source一致；kernel ELF SHA256为`4606dd9307f16bdad8ed9f55ea5319a0cc52a9903f535a6d7dd8c664b3fb7c8d`。该次QEMU正常exit33，84.579秒，最终`USER_ACCEPTANCE_OK ticks=5052 switches=1806 faults=1817 free=1188 cpu-irqs=[3212, 1142] migrations=9`，多线程exec标记和原业务场景走完，未出现该回执中的TLB timeout或panic。回执SHA256为`7c9abefaa2e74068f3a3f21637acc88d7956a999540fcab1c37231a37fc0d54e`；后续CLI重试及hex接线已改变源码，因此本回执也不能作为当前源码最终验收。

该次启动恢复sequence1/boot1，真实Shell的第一次crash list读到state1。随后show输出offset0至2048的9块（2304B）后返回`diag error=16`，export输出offset0至2560的11块（2816B）后同样返回Busy；两份都不足4096B，不能作完整胶囊、逐字节导出或往返成功证据。clear返回`diag_result=0`，其后list为sequence0/boot0/state0，只证明该boot内的清空局部进展，尚不证明再独立重启后的清空状态。原业务通过不能遮盖这两项命令失败；后续有界重试修复必须在新冻结源码上重新验证完整读取、精确字节和跨重启清空。

`python -B -u -X utf8 tests/diagnostics/cli_retry_test.py` 在生产CLI重试与hex接线后实跑18项通过、0失败（7.660秒），包括四项先编译成功后的必要性对照。此结果只证明宿主拦截边界下的生产CLI行为，不把phase11中的Busy失败回执改写为成功。

Busy与hex同时接线的生产C严格构建回执见[CLI容量复核](../target/diagnostics/cli-hex-size/receipt.json)：原freestanding/`-Oz -Werror -Wall -Wextra`命令exit0，实际装载区15,624B，不超过原16,384B门；这是本次实际数字，与仅Busy版本的15,752B不是同一产物。回执SHA256为`d1309f29c3815fb05051fb24aa5275bc2dbaa7ab2a30123fa074f1be76cf0f2f`，production main.c SHA256为`7f162c5bcbb78860d991d081232f3af9736b2480ef2b5f35400d261232cf8256`，ELF SHA256为`0f6dc4070d78fb773f565197ff760a7fc86d8cfd56ad8af77d48c3d985d748c5`；文件已回读核对一致。容量构建不替代新版QEMU读取/采样验收。


panic 探针的历史 QEMU 原始输出证实了“故障 CPU 持有 Runtime Guard 时，本地独立 ATA 后端仍能写入”：记录中 `DIAG_PROBE_RUNTIME_LOCK held=true`，随后返回 `Persisted { sequence: 1, bank: 0, logical_bytes: 4096, written_bytes: 4608 }`，QEMU exit 35。panic 写盘无需 `Guard`，通过一次 `IO_BUSY` 门和 emergency ATA flush，存储布局显式分离 boot ledger sectors 0–1、crash 区 16–33、normal log 区 64–191。此证据只覆盖该 QEMU 写入阶段；持久化身份使用设备指纹并固定 generation=1，不是安全随机身份。

更早崩溃存储探测曾离线恢复并完成JSON往返，SHA256 `db774249bd7abd400fb8d7ab9ea99f99184787e5f103e38651004e4f76e9f06f`；那次Ring3 reader未进入Shell，crash-persist-acceptance.json失败，只保留历史离线范围。phase9的Ring3读回进展如上，不把前一份离线证据改写成Ring3成功。双bank损坏/提交门/不确定读取有模型测试；ledger任一读取不确定使后端fail-closed；fatal累计deadline/TSC停滞限制见前节。

### phase12：panic 完整闭环通过，默认 normal 的新增事件/采样门失败

[phase12 源码冻结](../target/diagnostics/phase12-source.json)含 754 个输入，源码 SHA256 为 `5a17bd855ded82c2766ab8a3c179d8d1636ce8bc3e49f06733e3d1d2d3c0c743`。本节结果仅绑定该冻结，不把后续修复重绑到旧镜像。

`crash_acceptance.py all --reader phase12-reader --prefix phase12 --probes panic` 的[正式回执](../target/diagnostics/phase12-acceptance.json)为 partial：其中唯一 panic stage 为 verified，其余七种 probe 明确未验。真实 panic 持有 Runtime 锁仍返回 `Persisted { sequence: 1, bank: 0, logical_bytes: 4096, written_bytes: 4608 }`、serial `Ok(64)`、exit35；reader 独立重启恢复后，show/export 均输出 offset0..3840 的完整 16 块，原字节与胶囊一致，clear 后两个原始 bank 均为空，原 19 个场景通过，exit33、89.515 秒。原始胶囊 Boot 事件经 CRC、原启动 ID/build/availability 独立复核通过。总回执 SHA256 为 `bb7716d12fb08b1e0a178f5b9730a8c7553bcbea69746f5b8d18999d83cadbb3`。这修正了 phase11 不完整读回的当前判断，phase11 原失败记录保留。

默认 [phase12-normal boot](../target/diagnostics/phase12-normal/boot-1796285447924639100.json)的 QEMU exit33、162.797 秒，原 19 场景及 denied/boundary/cancel/shortwrite 四项标记齐备，source 与 observed_source 均等于本冻结；但是 Python acceptance exit1，不能作为正常启动验收成功。生产事件仅完成 kind2/3/4，真实 UD2（vector6、RIP `0x4000458f`）后 `diag error=5`；新增 Exception 事件门尚未通过。独立采样分析也拒绝本次唯一 RIP `0x40001ea0`：其 build `ddb2c310cb89277fc106c7e33a394d6c09236c077e772ee2f45119141d6a98b4` 精确匹配 diag runtime，ELF SHA256 `0f6dc4070d78fb773f565197ff760a7fc86d8cfd56ad8af77d48c3d985d748c5` 也与 manifest 一致；但去除 load bias 后的 `0x1ea0` 位于首个有界函数前的入口汇编区域，没有任何 resolved 函数。两个失败分别调查，不能以原业务通过掩盖，也不能放宽精确镜像或函数范围门。boot SHA256 为 `64d7c5b04bf3714f9ec70b97b9e7060a79fa18b8afa44ca9d5f7773a1a90ac57`。

并行正式 [core all 回执](../target/diagnostics/core/acceptance-1796285070649480600/receipt.json)通过 134 项核心测试、TLB4/ATA3 正向、14 个 core 摘门和 2 个硬件协议摘门；所有反例均先严格编译0，再命中指定单测业务101，独立验证器回读通过。SHA256 为 `60946e0a7a8656a1274e728b182e5a24b243278f46a08c9c2c1ffe35a5b696c1`。[crash controls 回执](../target/diagnostics/crash/negative-1796285070491958900/report.json)的五个正反对照通过，含 `read-uncertain-quarantine`，SHA256 为 `b63b02a0a383f216b39dc97eb983fa001b948e037e2d8604e47ea49fc45dd097`。两类回执各自只证明其明确源码清单；后续是否仍匹配须由正式门逐项重读，不按本节文字直接复用。

`cargo fmt --all -- --check` 当前会因仓库内既有格式差异失败；未对无关文件全库格式化。`git diff --check` 最近一次通过。尚无可验证的诊断最终回执。默认 normal 的新增事件与采样、双核八种故障集合、同源正常日志重启、三档开销及原模块最终回归仍待验收。当前 QEMU architectural PMU absent，只认领有原因的 Unsupported，不认领可用硬件 PMU；Linux 尚无本轮执行证据。NMI安全、物理断电认证、通用DWARF展开、全内存转储、任意架构/主板、远程遥测及自动修复不属本轮承诺。

### phase13：panic 再次闭环，normal 的轮转与取消失败保留

[phase13源码冻结](../target/diagnostics/phase13-source.json)含755项，源码SHA256为`6830b0a53ebf0bcf4a882b047a0d6a05921b2ce7408584171f18495dc5c6f2bc`。新[core all正式回执](../target/diagnostics/core/acceptance-1796286523243193300/receipt.json)通过134项核心测试、TLB4/ATA3正向、14个core必要性门和2个硬件协议必要性门，回执SHA256为`e115d989d036c8dbfeba5b3df6521d1253c463a6380685b19ddcd94da30524bb`；[独立复核](../target/diagnostics/core/acceptance-1796286523243193300/phase13-independent-validation.json)回读单变异、严格编译、指定业务失败及二进制hash，通过时源码仍匹配该冻结。五门crash controls沿用phase12所列同输入回执，经新门重新读取通过，原始raw未改。正式聚合与独立校验器现把五门的十个候选源码/二进制依赖纳入artifact闭包；report_test.py实跑32项、verify_test.py实跑33项通过，缺清单/错hash/缺文件均被拒绝。这些分别是核心或离线工具证据。

`crash_acceptance.py all --reader phase13-reader --prefix phase13 --probes panic`的[正式回执](../target/diagnostics/phase13-acceptance.json)仍为partial，仅panic stage verified，其余七种probe明确未验。panic真实持有Runtime锁，返回Persisted(sequence1,bank0,logical4096,written4608)、partial=false，exit35、3.359秒；reader独立重启后exit33、109.390秒，原19场景齐备。show与export各16块，offset0..3840，两份4096B均逐字节等于重新导入的胶囊，胶囊SHA256为`c513bb7ab65a079a39f62795102816297c07d0771355075c3684a5cfc90a2bbc`；原始Boot事件的CRC/build/availability门verified，clear后两个bank为空。panic与reader的source/observed_source均一致。总回执SHA256为`8030c35a96b8401c0d1eaa96dc08483a37726fdf42ba7e23f46ce3fbf7741655`。本次panic成功不能代替八类故障集合。

默认[phase13-normal原始boot](../target/diagnostics/phase13-normal/boot-1796286788673523600.json)为exit1、182.781秒，驱动配置180秒watchdog；仅18个原业务PASS，缺最后interactive_user_shell_uart_cat_spawn_exec与USER_ACCEPTANCE_OK。HISTORY先返回disk_sequence30，随后diag error=116；cancel另报diag error=11且缺DIAG_CHECK_CANCEL_OK。denied/boundary/shortwrite标记齐备，生产事件则实际完成kind2..12共11类并输出DIAG_CHECK_EVENTS_OK，不能据此把整个normal改判成功。workload虽报告target_ticks=64的共享Runtime墙钟窗口及工作开始/结束（不表示每线程取得64个on-CPU tick），但本boot未产生最终sampling proof；已有样本不足以认领workload精确函数采样。后续workload的CPU mask即便为3，也只证明整个workload在两CPU执行；正式符号门仍须有冻结前原timer样本命中精确PID、leader/worker TID及对应CPU函数，缺样本仍失败。boot SHA256为`3429a10faad322c335df8a1306803bd173554ca569b6118ab8f7b1f3c6096c9e`。cancel错误与最后超时是否具有因果关系，当前证据不足，不合并归因。

轮转边界审计确认后端Stale门正确：首条disk_sequence30若恰为当时earliest，则latest157；下一游标31只需再追加2条即可能落到新earliest32之前，不必等新增128条。逐字段/逐字节输出造成大量write syscall和调度事件，会加重自激与耗时；256B输出缓冲减小成本，显式--tail固定近期窗口改善起点，仍不宣称无条件稳定快照。新增Rust边界门经`rustc --edition 2021 -D warnings --test src/user_runtime/harness.rs -o target/diagnostics/history-bounds-tests.exe`严格编译，再执行该exe的`diagnostics_tests:: --nocapture --test-threads=1`，19 passed、0 failed、322 filtered、0.35秒；覆盖空盘/序号上界、仅SYSTEM授权、原预算/pin、十种metadata损坏及非sentinel零返回。[CRC必要性对照](../target/diagnostics/history-bounds-necessity/receipt.json)的正反源码均先严格编译成功，生产指定单测exit0；仅摘掉bounds CRC检查后，同一单测在bounds corruption 0处由预期Io变为Return(0)，真实exit101。此后源已区别于phase13冻结，CLI缓冲、tail、取消和采样修复须在新冻结下重跑；本节不将局部测试、历史panic或旧normal重绑为新版整体验收。

### phase14：正常业务与生产事件通过，严格 CPU 循环采样仍失败

[phase14 源码冻结](../target/diagnostics/phase14-source.json)共755项，源码SHA256为`ff8493bdaee06e355e9e773526fe93637c4f97ea20846b193b04bf3eb8ad44ca`。reader裸机构建与严格Clippy均exit0；最终运行映像为diag 16,120B、diag-check 15,272B、diag-sample-workload 4,992B，均未超过16,384B容量门。

[normal原始boot](../target/diagnostics/phase14-normal/boot-1796288839948786100.json)为QEMU exit33、119.297秒，原19场景、USER_ACCEPTANCE_OK及denied/boundary/cancel/shortwrite四项检查全部通过，未出现diag error。HISTORY显式tail与取消状态/pending门在该次真实运行通过。[独立复核](../target/diagnostics/phase14-normal/independent-review-1796288956824750000/receipt.json)重新解码11类生产事件并完成二进制/JSON往返，结果通过；boot SHA256为`af64a8668cc6b4c5032248db7943b7af90449482d564e3bf9c463a460429b214`。

整个normal仍不通过：Python严格验收exit1，原因是`no exact bounded CPU-loop symbol sample`。实际导出6条样本，其中4条精确匹配本次workload build和线程，但RIP均位于burn函数`[0x400020fe,0x400021e8)`：worker三条为`0x40002184`，leader一条为`0x400021b4`。真正的纯整数循环diagnostics_sampling_work范围为`[0x40002210,0x40002240)`，零命中。符号及原字节匹配，不能把该失败改称未知build，也不能以负载完成、双CPU执行或原业务成功替代目标函数样本。失败采样产物与原boot保留，后续修复须另冻新源码。

[panic正式回执](../target/diagnostics/phase14-acceptance.json)仍为partial，仅panic stage verified：真实持有Runtime锁的panic返回Persisted(logical4096,written4608)、serial Ok(64)、exit35；reader重启后exit33、91.281秒，show/export各16块共4096B与胶囊逐字节一致，clear后双bank为空，原19场景全部通过。回执SHA256为`0670556eebd740621325278b1d13c02ba46b00c21f3f517c88557e5029e4d980`。其余七probe未在phase14执行，不重绑后续源码。

### phase15：严格计算函数采样通过，保留 SDK 阶段超时

[phase15 源码冻结](../target/diagnostics/phase15-source.json)共755项，源码SHA256为`2b59a4b545bb75f9a2b0efc9ed11a439af4f05ddf47606481be901e295d2978b`。reader build为`464a96e0a0d195b1dbf227a19a14dd1cf72b2094801fd5813a099fce59e16df6`，裸机构建与严格Clippy均exit0；diag 16,216B、diag-check 15,272B、diag-sample-workload 5,056B，原16,384B容量门不变。CLI完整help及短写门25项、采样离线门10项已通过。

phase14的计算循环零命中通过改变生产负载比例修复：每块从4,096增至1,048,576步，总块数从65,536减至256，每线程总上界仍为268,435,456步，每4,096步检查取消。ready/gate独立等待上界仍为65,536，不放宽真实vector32、镜像、线程、会话及目标函数门。[生产函数必要性对照](../target/diagnostics/sample-preflight-ratio-1796289463166011800/receipt.json)中去取消检查的变体先严格编译，再运行exit12，正向exit0；宿主固定256块旧负载3ms、新负载1,568ms只计成本，不冒充来宾采样证据。

同源首轮normal仍失败：QEMU exit1、182.953秒，仅13个原业务PASS，最后标记SDK_THREADS_OK，未进入Shell且`uart_commands=[]`。失败boot SHA256为`bd8c3244994983bae36e8a017ccb1fd9f1572f27c98e0a3227ecc2b882960edd`，[独立失败审计](../target/diagnostics/phase15-normal/independent-review-1796290310782630300/receipt.json)保存原180秒watchdog结果。新增采样工作负载当时尚未开始，不能归因采样修复。

等待另一VM结束后，同一冻结/同一build单VM复跑normal-r2：QEMU exit33、113.469秒，原19场景、USER_ACCEPTANCE_OK、四项诊断失败路径断言及11类真实生产事件齐备；sampling.verify、events.verify、report.check_receipt(normal)独立回读全部通过。[独立成功审计](../target/diagnostics/phase15-normal-r2/independent-review-1796290894979607700/receipt.json)SHA256为`5fa926ab94118e985b658182d49df4be9d0f0f61e84dbbc2baf920e2e8d45869`，boot SHA256为`1cebd7326428d7bbd108cf9e97971695811e0c51caa95e5c2173116de1d470ea`。导出6条真实timer样本：5条精确ELF解析，1条未知build如实unavailable；其中3条命中69B纯计算函数diagnostics_sampling_work的范围`[0x40002232,0x40002277)`，tid105的`0x4000223b`两条、tid103的`0x4000224d`一条，另2条在burn。停止、双CPU冻结、join及回收门全部成立。该成功不抹去首轮失败，也不证明IRQ栈展开。

[phase15 panic回执](../target/diagnostics/phase15-acceptance.json)仍为partial，仅panic verified：真实持有Runtime锁，Persisted(logical4096,written4608)、serial64、exit35；reader重启exit33、109.141秒，原19场景、show/export各16块、4096B逐字节一致及clear双bank空均通过。回执SHA256为`10d6721cad0d85ab05bfa1b45ab58caee3d5e5916796a58176f2e80b6f357a01`，其余七probe未在该冻结执行。

独立源码审计另确认SDK测试可达活锁：原child sleep(ticks+10)自然到期返回0并退出122，未wait的Zombie仍被lookup，parent对interrupt(Again)无限yield。[真实Runtime正反对照](../target/diagnostics/sdk-restart-readonly-1796290790425267600/receipt.json)严格rustc exit0，运行exit0；实际自然到期、exit122、released=true之后连续64次interrupt仍Again，原waitpid(child,1)才精确回收122。缺少首轮进程现场，不能断言此路径就是首轮超时的实际根因。修复将保留10tick和实际EINTR/restart/二次Invalid成功门，明确自然到期状态、interrupt已接受状态、有界尝试及kill后wait原回收门；源码改变后另冻phase16，不将phase15回执重绑新版。

### phase16 前置 SDK 修复的限定证据

SDK生产helper现保留原10tick窗口，子进程将自然到期精确返回WindowElapsed=201，真正错误122，只有EINTR、restart0及第二次Invalid才返回37。parent最多8次fork，每轮最多64次未接受interrupt的查找；只有waitpid(child,1)已消费201且本轮从未接受interrupt时才重试，任意其他状态立即失败。interrupt成功后立即复用原blocking wait，只接受37，不再interrupt或按64次yield计时，避免在原deadline尚未到达时误杀正确restart。错误/耗尽时若仍持有child则kill后仍wait回收，晚到37也不能转成成功；kill NotFound只是竞争退出，不是已释放证明。主入口直接返回child helper状态，不能继续父进程数据业务。

[最终严格C编译回执](../target/diagnostics/sdk-restart-final-1796291449546573300/receipt.json)为exit0、1.636秒，SDK运行映像14,880B，小于原16,384B门，较phase15增加144B；sdk.c SHA256为`68ee8052b4b05deb935b8f7738793f2c436dc07c62f5d43d571aad0bc22b280a`。此前accepted后仍64次NOHANG计数的过渡版本已弃用，其回执只列历史。固定次数只约束寻找interrupt窗口的主动尝试，不证明故障调度器下整个blocking wait的墙钟上界；原off-CPU/context stopped/PhysicalMemory回收门保持权威。同一时刻最多一个未回收child，每次重fork新增TaskKey/COW/句柄继承及客户端bucket，不能声称没有重试成本。

### phase16 冻结与 PMU 受限支持

[phase16冻结](../target/diagnostics/phase16-source.json)共757项，源码SHA256为`55901755af7514cef09144c8285f55d4db1ff70bcab50d61b335907a433fcd74`。除SDK修复外，新增[安全PMU策略](../src/diagnostics/pmu.rs)及[独立baremetal shim](../src/user_runtime/baremetal/diagnostics_pmu.rs)，硬件unsafe未进入根库。探针在BSP启动、用户Runtime运行前一次执行，AP已启动但仍在原mailbox待命；不向Windows执行MSR或改变配置。

只有可信GenuineIntel、未标记hypervisor、architectural PMU version≥2、fixed0存在且宽度32..64才访问MSR。先保存本地RFLAGS并cli，再读ctrl/global；fixed0低nibble或global bit32已占用则Unavailable(Busy)且零WRMSR。可用路径保存原值、将停用的fixed0归零，OS-only且AnyThread/PMI关闭，实际执行4096迭代整数work并读取退休指令模宽差，delta非零、完整恢复并回读吻合才Available。4096不是精确退休4096条，delta含测量封装间ring0指令，不是cycles或连续PMU profile。结束先停fixed0，只W1C本probe新置的overflow bit32，恢复counter/ctrl/global再恢复flags，不清原sticky或其他计数器状态。

MSR接口没有#GP fixup；CPUID不是异常恢复器。未验证vendor/HVP明确Unsupported，不声称任意虚拟机、谎报/截获MSR硬件或NMI/SMI并发PMU使用者安全；支持范围是符合Intel枚举且允许这些MSR的可信接口。Current-counter busy、invalid state、no progress及restore mismatch分别类型化，不用软件递增冒充计数。当前已知QEMU TCG缺PMU，只能在后续真实boot验收Unsupported；策略mock或shim编译都不能声称真实硬件Available已通过。

syscall操作号及原256B ELDS不变。status仍保留四个PMU字段原位置，profile type6的word9..15依次为supported/version/fixed-counter-count/reason/启动probe退休指令差/计数宽度/logical CPU；C头、Runtime及CLI同步。reason为0可用、1架构缺失、2未验证vendor/HVP、3旧版本、4无fixed0、5非法宽度、16占用、17非法状态、18不推进、19恢复不一致。supported=0时后三字段为明确不可用零值，不是测得零。缓存新增56B，计入reserved_bytes。

PMU七项生产策略测试、strict no_std策略及shim编译已通过，[预检回执](../target/diagnostics/pmu-preflight-1796292327809404900/receipt.json)不包含特权指令执行。Runtime诊断20项包含新增平台元数据逐字传输/CRC/权限前置检查，20 passed、0 failed、0.26秒；是平台fixture，不是硬件计数证明。[本次CLI严格尺寸](../target/diagnostics/phase16-cli-size/receipt.json)为16,040B，低于16,384B，新增字段通过复用循环反而比phase15减少176B。完整同源正式回执仍在执行，不先升级为全完成。

### phase16 当前正式验收进度

[core all正式回执](../target/diagnostics/core/acceptance-1796292583663105400/receipt.json)已通过，SHA256为`fff1c37019a0957f732cf09780e7dfb2deea78d8d73ba87ffe7fc7a997090003`。正向141项，其中`diagnostics_tests`为46项、含PMU7项；14项core摘门与2项硬件协议摘门均先严格编译0，再命中指定业务断言101。TLB4项、ATA3项正向通过；独立进程重调两组verifier通过，源码仍为本冻结757项。不能把141项再与其中46项或PMU7项累加。

[normal原始boot](../target/diagnostics/phase16-normal/boot-1796292837635767200.json)为QEMU exit33、125.547秒，原19场景及denied/boundary/cancel/shortwrite齐备，但`/bin/diag-check events`报`production_failure_kind=8 stage=7 detail=-5`及`diag error=5`，严格normal仍失败。源码与observed_source相等；stage7表示有限扫描后未匹配，不是底层读取API错误。独立审计在原normal-log介质中找到同session的真实CPU0/vector32记录，但其完整身份属于正在运行的Shell，不能匹配处于sleep窗口的检查主体，原身份门正确拒绝。采样工作负载完成不替代完整normal验收，后续独立采样结果和根因修复另记，原失败不覆盖。

### phase16 收口结果与失败范围

该轮源仍限定为757项、SHA256 55901755af7514cef09144c8285f55d4db1ff70bcab50d61b335907a433fcd74。[root回执](../target/diagnostics/root/checks-1796292534090882500/receipt.json)严格Clippy通过；库测试为 **1782 passed、0 failed、4 ignored**，测试段1076.11秒，不是1786项通过。回执SHA256 787071d85feddc27b1af9980aad19c55a088dc4644d5b812e79dddb34d496cdd。合并后的 [8种crash/restart回执](../target/diagnostics/phase16-crash-all.json)为passed，8项均verified，独立原boot/身份/往返/clear门无问题；SHA256 6df19828e827d664ab4ce9de0b4016c82ab94b2a7d0562875e6b3222d676ad9d。这些结论不重绑新版源码。

[设备4次启动](../target/diagnostics/phase16-device/receipt.json)及独立验证通过：max首启84.063秒、重启58.781秒，qemu64首启90.938秒、重启110.719秒；全部exit33并保留20项业务、真实异步IRQ/DMA、SDK_RESTART_OK、DATA_CREATED/RETAINED。它与普通normal生产事件/采样不是同一覆盖项。

normal的IRQ身份失败保留，不缩小身份门；独立采样自身通过：6样本、4个精确ELF解析、2个未知build明确unavailable，其中2条命中diagnostics_sampling_work，分别来自tid103/105，停止/双CPU冻结/join/reclaim门齐。normal-log writer真实exit33、82.641秒，已落盘并由Ring3读回disk_sequence22；工具把UserLog build误比为内核build而拒绝，**未完成第二boot**，不认领正常日志重启成功。新版绑定identity manifest中的实际diag装载镜像、精确ELF和符号manifest；旧原始字节回放证明正确producer可接受、内核producer被拒绝，回放不是新版VM验收。

[同fixture空间对照](../target/diagnostics/phase16-footprint-1796293809709984300.json)的ELF allocated-memory/file-backed差额均为109008B；该轮静态reserved_bytes为25588B，diag16040B、diag-check15272B。仅说明phase16空间，不证明新版空间、延迟或独立Runtime大小。

### phase17 必选缺口补齐，待新冻结正式验收

覆盖复审发现持久日志clear、指定任务trace入口、IRQ双CPU嵌套/缺失状态、snapshot机器一致性字段仍有必选缺口。本轮补生产路径，当前不宣称全模块完成：

- [normal_log.rs](../src/diagnostics/normal_log.rs)以sectors2/3双ledger实现逻辑清空，各512B。ELDCLR01/version1保存device instance+generation、clear generation、floor、high-water、commit及覆盖前508B的CRC32，保留区必须为零。代际/floor/high-water不可回退；非零损坏、未知版本或不确定读取使正常后端fail-closed，不回退旧floor泄露已清记录，crash仍独立。双零为legacy gen0/floor1。clear写1sector并normal flush确认后发布，保留并发后续append，序号不重用；不是物理安全擦除。Ledger宿主size_of104B，最终静态成本待新ELF读回；新增占盘1024B、boot多读2sector，逻辑请求/尝试/确认/flush分账。
- syscall50仍为128B v1，新增HISTORY_CLEAR=20；SYSTEM|CLEAR在copy-in之前检查。w2为预期clear generation、w3为through，成功返回新正代际。原IoShaper预留512B，成功完成512B，Busy/Io/Stale完成0，无新Runtime。HISTORY bounds type11追加w5=floor、w6=clear generation；w2 earliest=max(latest-127,floor)、w3 latest、w4=128。floor是首条保留序号，空时earliest=latest+1；旧游标Stale，clear不追逐并发新尾部。
- 独立真实Ring3 [admin.c](../src/user_runtime/apps/diagnostics/admin.c)提供 diag-admin trace start --task NS SLOT GEN PID TID，以及 diag-admin history clear [--generation N --through N]。TARGET flag8仅TRACE_START使用且与OWN互斥；w2..5传完整身份，Runtime核对真实live thread及全部TaskKey/Pid/Tid，跨namespace Permission、旧代际Stale，选他人另需SYSTEM。controller仍归Shell，OWN也指Shell；目标退出单次CAS只关闭所观察session generation，不能停止替换会话。TRACE_SHOW w15 enabled、w16..20为目标完整身份。clear显式参数须成对，默认只读一次CRC bounds快照，重试不刷新代际或扩大through。
- [irq.rs](../src/diagnostics/irq.rs)固定每CPU独立TSC domain与有限16深度token栈，无分配/无无限重试，token绑定实例且不可复制。统计inclusive handler耗时，嵌套外层包括内层，CPU域不合并。时钟缺失/换域/倒退、乱序、深度溢出、争门和计数耗尽均有typed错误或missing flags；争门时missing仅下界。OP_STATS metric4由请求CPU选择分布，w26..30为depth/max-depth/nested/missing/flags；IRQ values为真实vector/CPL/depth/flags，Sample四寄存器不变，vector240不冒充PIT32。
- SNAPSHOT summary w2/w15为begin/end，w16一致性、w17缺失位；thread w21/w20为begin/end，w22一致性、w23缺失位。flags3表示Runtime内单行串行、跨行非原子；summary缺失bits1/2/4为外部设备总账未纳入/权限隐藏/调度行stale；thread bits4/8为执行/阻塞预算不可用。device_inflight仅为Runtime deferred，不能外推全设备总账。
- 离线kind=log-disk保留整份有界盘字节及ledger，先验证floor再筛记录，重导入复核全部语义；旧kind=logs只表示裸环，不宣称尊重clear元数据。混合ELDE与Gap/End/Scan控制帧已补严格解码及原CLI拼帧往返；真实Ring3 target/clear/restart仍待新冻结验收。最终module-regression强制核对network、normal-log-restart、device IRQ/DMA和target/clear/restart四份原始证据；旧phase16通过项仅作历史。

当前局部实测：Runtime诊断25项严格编译/运行通过，core162项通过；normal policy11项与4个严格编译后命中业务失败的反例、decoder24项及98304B整盘往返通过。混合流[回执](../target/diagnostics/phase17-mixed-preflight-1796297147522651600/receipt.json)含真实生产CLI的events/trace与两种首帧组合，4份1280B输出经解码CLI导出/重导入逐字节相等；摘控制派发、游标、CRC门分别命中4个errors、6个failures、1个failure，均为解析/业务反例，不是VM证明。report34项、sampling10项、ABI4项通过。所有用户镜像维持16384B原容量门，未改Windows配置，未合入main。

### phase17 冻结后的真实通过与夹具失败

[冻结](../target/diagnostics/phase17-source.json)共767个输入，SHA256为17a6e8e445c9ca0bd432ce25cfb3936919f8a5f85e1e3aca073acfcd094b7824，reader build为2ad5424497ec438c1d57a4a058b727c4ea1e7f5d13b91de158a0cb54cec2908d。[默认normal原始boot](../target/diagnostics/phase17-reader/boot-1796298420958895100.json)的Python严格验收exit0，QEMU exit33、102.360秒，原19场景、11类真实生产事件、四项Ring3守卫与sampling proof均通过；IRQ kind8主体匹配已在真实整数work窗口成立。status静态保留为26364B，diag16216B、admin10632B、admin-check13816B，均未扩大16KiB门。该成功只绑定本冻结。

[正式core](../target/diagnostics/core/acceptance-1796297300001252300/receipt.json)通过162 core及TLB4/ATA3正向，共169项；14 core及2硬件协议摘门先严格编译0，再命中指定业务失败101。独立进程重核50文件manifest、39条命令及产物，回执SHA256为cb81e58d9195ad85d85b6985c25f48082e34b5cfd900b8014a678b422fdcd491。后续仅在这些精确输入保持不变时可复用该局部门证据。

[admin真实两boot失败](../target/diagnostics/phase17-admin/failure.json)保留：两次VM均exit33、80.859/91.985秒、原19场景全过，真实target生命周期、IRQ/snapshot元数据和768=256+512计费成立；整体严格失败于stage38。writer夹具固定窗口latest224，实际marker随后排出到sequence232，restart已完整读取同256B。旧sequence104已被同slot的232按128容量自然覆盖，不能要求旧物理字节永久留存。后续修正须使用有界原Runtime等待和显式retained/overwritten证据，不删除CRC、身份、floor或代际门。原失败不覆写、不升级。

因上述夹具修复需要新冻结，[本次自有root长回归取消记录](../target/diagnostics/phase17-root-cancelled.json)明确为cancelled；其严格Clippy已经exit0，但全库未完成，不认领为通过。仅取消经父子进程链和本worktree测试路径核验的本任务进程，没有结束其他会话的测试或VM。新版仍须完整root、双核故障集合、正常日志/admin重启、设备回归及独占九启动性能验收。

### phase18 同源通过与两项真实夹具失败

[phase18冻结](../target/diagnostics/phase18-source.json)仍为767项，SHA256为`76e5b4e078b1d129838a806a5c59863c0328c652e4e2f1308c38ed0a44c42ad0`。[reader正常验收](../target/diagnostics/phase18-reader/identity.json)的build为`c2c97a97f1da71589c39ba69675c1fa72738633c4ce71d83b3808a3592716b1c`；真实QEMU exit33、97.188秒，原19场景、11类真实事件、四项Ring3失败路径及严格采样通过，静态诊断保留26364B。[root完整回执](../target/diagnostics/root/checks-1796299437397378100/receipt.json)独立核对source与observed_source均精确匹配phase18；Clippy exit0，全库1808 passed、0 failed、4 ignored，测试932.45秒，回执SHA256为`1d8291656213462caf305a789ef0eeea760290f9d68a2e8d16e54d9e74582c3f`。它是phase18完整通过证据，不能重绑随后phase19修改。

[admin两boot失败](../target/diagnostics/phase18-admin/failure.json)保留：writer/restart均exit33、100.281/166.547秒，原19场景通过，但writer的stage35 errno5导致未提交after marker，restart的stage38 errno110随之超时。writer/final盘各自CRC、clear ledger及完整导出再导入通过，floor203、generation2，latest分别224/446；两盘均无after marker。原费用判据错误地用全Runtime累计测调用者费用，BSP后台drain也向相同全局账本结算。原失败未打印两份局部费用frame，不能倒推出具体delta，后端generation2也不是该调用返回值的证据。

[normal-log失败](../target/diagnostics/phase18-normal-log/failure.json)只完成writer：exit33、75.203秒、原19场景通过；真实`diag log`后另启Shell sleep和history，没有找到marker，因此未启动restart。严格盘解码只有sequence1..60、floor1/generation0，无损坏且无marker字节，不是128槽盘环自然覆盖。Recorder每CPU32槽、BSP idle有界排出使退出及另spawn窗口可能丢失或延迟记录；现有现场不能区分这两种原因，不将候选机制写成确定因果。

### phase19 最小修复、冻结及同源验收进展

I/O累计仍复用原IoShaper的Client：新增完整TaskKey校验的client_totals，admission/completion先完成全部checked_add再提交；延迟完成以LiveClient/RetiredClient显式区分，退休owner仅结算全局，不污染同slot新代。STATUS selector2新增ELDS type12：w2..4是原admit使用的进程I/O owner p.task，w5 caller PID、w6当前执行TID、w7/8为caller authorized/completed，w9..30保留零；它不是当前线程TaskKey，也不接受foreign identity或过滤字段。原STATUS全局语义不变。真实admin checker改读这两份frame，先打印完整现场再断言两项精确768=256+512，proof还绑定实际marker owner；未放宽计费、CRC或身份门。

正常日志writer改为同一真实Ring3 `diag-admin-check history-write MARKER TICKS`内log后sleep，再沿原Runtime有界history读取；restart用history-read并核对同一完整256B。支持初始floor1/generation0，不扩Recorder/盘容量、不改生产日志协议。producer固定diag-admin-check，并绑定真实runtime、精确ELF及实际UART命令，旧diag解析的符号身份门保留。

局部实跑：admin CLI29项通过，checker运行映像15976B、admin10632B，仍小于原16384B门；admin proof28项、normal-log14项通过。Runtime严格原harness383项通过，包含caller隔离、sibling共享owner、在途后台结算、退休同slot/跨namespace及overflow不部分更新。摘门必要性和新冻结的真实两boot、完整root/core/crash/设备/性能集合仍待收齐，不先宣称模块验收完成。

[phase19冻结](../target/diagnostics/phase19-source.json)为767项，SHA256为`d3903d8b6d0ee9c36010e990b18684268dbbf32bd84d0a26fce5f32c4c001593`。reader build为`f91d92db005ad059dab599729b0c25a9765d7ed9b3991a395e048b4e7e29ebd0`，严格build/Clippy/objcopy及37个artifact逐项回读通过。[per-client必要性回执](../target/diagnostics/per-client-native-1796301107087/receipt-1796301767178619300.json)SHA256为`41d6b0804e2ef1d2239dccc9c41969d1ebc41f397598984022a115ea7a020d09`，包含原harness383项、no_std及8项先严格编译exit0、再命中原业务断言exit101的摘门对照；该383项不与全库中重复项相加。

[正常日志两次真实启动](../target/diagnostics/phase19-normal-log/proof.json)正式通过：writer/restart均exit33，89.062/68.546秒，原19场景各通过；boot1到2，restart初始high-water51，同sequence40的完整256B逐字节相同，事件SHA256为`d380f96a338803fd0356bfc542d92b515e29767c243ada95258bd720c1d93d45`。[独立复核](../target/diagnostics/phase19-normal-log/independent-verification.json)重查767源码、37artifact、runtime/ELF、两原始boot及两1MiB盘；CRC/身份/序号与production verifier通过，源码未变。proof SHA256为`b954952f70071a6b6b339e974b632ad7c92fc4800eb7d590f0afcec400c3152b`。

[admin首轮失败](../target/diagnostics/phase19-admin/failure.json)不改判：writer exit33/80.281秒，target、768/768计费及after marker181通过；restart exit33/84.406秒，但生产ATA Data读取在110ms越过原100ms门，返回Io，checker stage38 errno5。[原件独立审计](../target/diagnostics/phase19-admin/audit-1796302486768703500/audit.json)确认两盘floor142/generation2、latest237/260，marker181仍完整可见，严格ledger/CRC及整盘JSON往返通过；不是丢失marker。复验使用同冻结的新clone与fresh盘，不能覆盖本次失败；host负载仅是待验证影响因素，现有现场不能证明超时根因。

[同fixture空间回读](../target/diagnostics/phase19-footprint.json)核对原10888B fixture SHA256 `8cd7e0cdfc656fef277b89475b8878b7070ba66937c894de7d63ac22dea5836c`完全一致；相对起点allocated-memory及file-backed均增加122328B。diag16216B、diag-check15624B、admin10632B、admin-check15976B、sample-workload5056B，均未放宽16384B门。这不是独立Runtime堆占用或性能延迟证明，静态reserved仍须真实normal回读。

[admin同冻结单VM复验](../target/diagnostics/phase19-admin-r2/failure.json)仍为failed：writer/restart均exit33，109.547/90.359秒；严格768/768、clear及after marker sequence78均成功，两个boot的after完整256B相同。但before marker没有Ring3 persisted export，正式工具拒绝`expected exactly one matching Ring3 persisted log record`，不能用after成功替代before必要证明。[独立审计](../target/diagnostics/phase19-admin-r2-review/receipt.json)确认六份原件hash不变、两盘完整JSON往返及767源码的phase19精确绑定；该次失败不升级。

[phase19 root取消记录](../target/diagnostics/phase19-root-cancelled.json)保留原incomplete回执及来源：Clippy exit0/158.454秒，全库cargo test在619.078秒返回4294967295，未完成。取消前仅核验并停止本任务测试进程，没有取消其他会话；操作观察与回执直接可验证事实在记录中分级。它不是root通过证明；后续冻结仍须重新跑完整root。

### phase20 准备：before夹具与同步服务耗时缺口

admin before夹具已从旧`diag log`、另spawn sleep、history三命令改成同一`diag-admin-check history-write BEFORE TICKS`，并绑定checker的实际runtime/ELF。原权限、双CPU IRQ、snapshot、clear、精确768/768、after/restart及盘CRC/身份门保持。`python -B -u -X utf8 tests/diagnostics/admin_acceptance_test.py`实跑31项通过；[三项摘门回执](../target/diagnostics/admin-before-gates-1796303026212073400/receipt.json)保留先命中指定业务失败的控制。该工具修复尚无新冻结真实两boot验收，不重绑phase19失败。

覆盖复审发现syscall次数与错误虽来自真实生产路径，但原Runtime包围`syscall::execute`的`self.now()`为scheduler tick，统一内核同步处理期间不会推进；phase18真实metric2/3的count分别4362/981，而total/min/max全部为0。原event verifier只要求count和分布自洽，不能证明实际处理耗时。因此本项明确未完成，正在补同CPU本地TSC独立分布及真实Ring3证据。计量范围限定获取原Runtime Guard后的同步服务段，不包括Guard前排队或阻塞之后的等待；coarse Runtime tick原统计保留，不能混入硬件TSC域。新实现稳定、严格编译、正反对照及新冻结QEMU通过之前，不宣称该缺口闭合。

syscall生产薄接线、安全核心及Runtime桥接现已实现：实际同步`Runtime::syscall`前后读取本CPU TSC，结束重新读取CPU/domain；原coarse统计单列，错误与all账本共用单次try gate并先预检两者容量。无效、零delta、时域变化和倒退均报告缺失，不写有效零耗时。[局部正式core](../target/diagnostics/core/acceptance-1796304276065755300/receipt.json)实跑172项core、TLB4/ATA3正向，19项core及2项硬件门先严格编译0，再命中指定业务失败101；49条命令通过独立回读，精确范围为51个core输入。回执SHA256为`8a6a3ff3e3da52d35399f620f01555aeb76ec2f28a083ba6b7184bdbe1459854`。

[Runtime局部回执](../target/diagnostics/syscall-native-v1/receipt-1796304833038841700.json)通过391项测试、no_std严格编译及5项桥接摘门必要性；415个Rust输入无漂移，回执SHA256为`64005d50e060177f56ee453013da89bbe4fb4d990248c3084461e36261c0aaa4`。首版nocapture名字解析误判及其失败原件保留，后续独立复核记录修订溯源，不把解析错误当业务失败。硬件`diagnostics-interactive`、`device-async`两组合的release build与Clippy均exit0；[非冻结回执](../target/diagnostics/syscall-timing-preflight/receipt.json)不能替代真实启动。`diag`新增missing/flags后strict C实编运行映像16312B，仍受16384B原门限制。双CPU真实正耗时、错误子集、完整root及最终同源集合仍待新冻结验收。

随后沿同一根因复审，同步read/write在原Runtime Guard内以两次scheduler now作差，包含UART轮询的成功同步传输也结构上恒零；这是源码证明，不冒充新实测。异步IoComplete保存跨调用的开始tick并在同ticket终态观测，IoQueue为阻塞到获准提交的tick，Wait跨调用保存，不能将同步缺口外推到它们。Runtime逐running task/CPU每tick累计1是占用记账，内存三项0值样本是次数记录，均不冒充连续服务片段耗时。

当前三个子agent并行统一平台typed service stamp、无分配安全计量及真实Ring3验收：同步服务单列追加metric12，原metric6仅保留异步完成tick，硬件复用真实`0x200+CPU`本地TSC但业务ledger独立，不混合两种来源。phase20已经冻结768个输入，source为dcd35cd5e68a0e1b901394fee843b66d2c627f17283ae860cc8a82ec9656f2f0；新版normal实际启动但未通过，具体失败与后续减载复验见下一节。`diag stats`已扫描13项并显示同步I/O的missing/flags；strict C运行映像16344/16384B。`python -B -u -X utf8 tests/diagnostics/cli_retry_test.py`本轮实跑30项通过，包括原生产CLI十三帧text/binary、短写与摘回旧十二项扫描后确实缺失同步I/O行的编译对照。它是本地ABI边界夹具，不是来宾计时证明。

### phase21 在验：保留phase20失败并缩减重复负载

phase20的[normal原始失败](../target/diagnostics/phase20-reader/boot-1796307222122460100.json)记录exit1、182.453秒，原180秒watchdog未放宽。11类生产事件已输出，随后父子各1024轮、共8192次显式syscall及2048次yield负载执行到1585次单字节写；最终双CPU并集和六帧统计尚未到达。无逐行时间戳，因此不能据此排除后段停滞，也不能把宿主负载、串口字节线速或TCG当作已证根因。原boot、媒体、身份及前序失败均保留，不重绑新源码。

phase21将验收夹具中任意重复量缩为父子各64轮，双CPU并集必须3、真实fork/wait/reap、六帧CPU/domain/来源/CRC、正count/total/min/max及错误子集门全部保留。[实际boot](../target/diagnostics/phase21-reader/boot-1796307903891223800.json)在88.953秒exit33，原19场景、四项Ring3守卫和采样通过，parent=3/child=3、六帧原始正耗时均已输出；但正式event验收失败，因为原Shell原子foreground=96换行提示插在checker多次write组成的身份行中。该合法并发输出推翻了工具的整行原子假设；本次失败仍保留，不用exit33或重试升级整体验收。下一冻结修正严格控制帧局部解复用，保留原始stdout及全部身份/CRC语义门；有真实self/workload身份时再绑定同PID，不把历史事件subject误当成exporter。

本轮同步服务安全核心的[core正式回执](../target/diagnostics/core/acceptance-1796306320382183700/receipt.json)实跑174项core、TLB4/ATA3，23项core及2项硬件摘门均先strict编译0、再指定业务失败101，共57条命令、51个精确输入；[Runtime正式回执](../target/diagnostics/sync-service-native-v1/receipt-1796307277682577500.json)实跑395项、strict/no_std编译0和12项编译成功后指定断言101，共27条命令、415个Rust输入。两者均由独立脚本逐项回读；不把它们等同全源或真实来宾验收。[崩溃摘门原件](../target/diagnostics/crash/negative-1796307069922226000/report.json)另有5正向、5指定业务101，完整源图核对范围为454个Rust输入。

### phase22 在验：共享UART控制帧严格解复用

生产Shell的foreground整帧为有界原子write，子进程多段字段及hex输出不具备整行原子性。公共transport只接受canonical foreground帧、每个原始Shell命令窗口至多一帧，并要求删除该帧后整行fullmatch原完整语法；独立foreground行保留且仍计入唯一性。原LF之前也是真实独立write边界，不能误拒为非法空右片段。raw stdout及其SHA不变，trace记录原始UTF-8字节偏移、完整帧、重建行、窗口及绑定等级。

production self和采样BEGIN/END有真实producer PID，使用same-self-pid或same-workload-pid；历史event、管理controller目标及崩溃capsule主体不等于exporter，明示shell-command-group-only，不声称通用终端认证。事件、采样、normal-log、admin、crash restart均在原CRC/build/boot/身份/序号门后验收；最终汇总从raw独立重算trace，crash额外逐字节比较两份完整4096B。

本轮局部命令已实跑：sampling_test.py 12项、normal_log_test.py 16项、admin_acceptance_test.py 39项；crash_acceptance_test.py及report_test.py共54项均通过，包含停用helper、同窗重复帧、篡改trace及原业务断言对照。它们只证明本地解析与业务门，不将phase21正式失败升级。

phase22的[源码冻结](../target/diagnostics/phase22-source.json)包含769个输入，SHA为674b7fecff6705344cd32ce447ee4491e15bb8cff5c67cdaebbf847dfc653fdd。[完整root回执](../target/diagnostics/root/checks-1796309563345948800/receipt.json)实际Clippy退出0，cargo test为1828 passed、0 failed、4 ignored，850.12秒；原running1832不能计作1832通过。[normal原始boot](../target/diagnostics/phase22-reader/boot-1796309786418268700.json)实际exit33、95.172秒，37份产物逐项核验；原19场景、四项Ring3守卫、11类实际生产事件、父子双CPU并集3及syscall/error/sync I/O六帧正耗时门通过。实际采样6项，5项精确符号化、1项有原因Unavailable；这些证据只绑定phase22。

### phase23 实测：typed结果分级通过，保留IRQ夹具失败

phase22的[admin正式失败](../target/diagnostics/phase22-admin/failure.json)保留原writer/restart媒体和stdout：两次QEMU均exit33，但writer在139.422秒后缺少after marker并报告stage38/errno110，restart在66.953秒报告stage38/errno116。before真实持久化、clear floor80/generation2及caller admitted/actual各768B已通过，不能将这些局部成功升级为admin整体通过。

两盘独立解码、CRC及往返审查显示：writer的128条物理记录中，127条是Shell PID55/TID80的syscall47、返回-EAGAIN(-11)、Warning，另1条Health。Shell原WNOHANG轮询属于正常控制流；生产接线把所有负ABI结果升为Warning，从而绕过默认详细事件过滤。固定容量日志被该控制流占据是实证；终态不能区分after marker先在内存丢失还是曾落盘后被覆盖，不把具体丢失阶段当成已证结论。

本轮修生产syscall结果分级：使用SysResult类型区分真实错误和Again/Interrupted控制结果，正常Switch等负ABI哨兵也不判为错误。真实Io、Permission、BadHandle等仍为Warning；零完成Partial按其typed error分类，已有完成量的Partial维持原Info口径。generic事件语义、syscall次数、错误次数及硬件TSC计量保持原账；不改Shell轮询、32槽内存/128槽持久化容量、ATA deadline或180秒watchdog来掩盖。[限定Runtime回执](../target/diagnostics/typed-syscall-severity-v1/receipt-recovered-1796311563599577100.json)真实398项通过，strict test/no_std/Clippy均0；三个摘门均strict编译0后指定业务101。96次真实WNOHANG仍累计syscall/error各96，基础环不新增且UserLog未被挤出；显式trace保留完整身份与原返回值。原wrapper曾误要求自定义panic含字面assertion，失败原件保留，纠正核收只重读原10条命令和原业务断言，未重跑冒充新测试。

[phase23冻结](../target/diagnostics/phase23-source.json)为769输入、source SHA29a06d75167fc2a52f069b8c89ad522d2310a643db6bdc3c79e16cb2e2b04a9a。fresh reader build/Clippy均0，37产物核验通过；[normal原boot](../target/diagnostics/phase23-reader/boot-1796311439115371200.json)实际80.5秒exit33，原19场景和四项Ring3守卫通过，但整体正式验收失败于production_kind8/stage7：没有找到满足原门的timerIRQ。尚未启动本冻结完整root，不将QEMU退出码当成normal通过。

原盘[IRQ取证与往返回执](../target/diagnostics/phase23-irq-audit-1796311971223581000/receipt.json)独立解码102条、无CRC损坏或gaps，其中18条session9 IRQ：9条CPU0 vector32都绑定Shell55/80，9条CPU1 vector240绑定checker96/122。前者身份错、后者向量错，完整身份/向量/时域门正确拒绝，不能归因为typed severity吞掉IRQ。原共享tick前进5次仅证明全局时间推进，不保证被测任务在BSP遭遇PIT32；本次具体不匹配已获原盘证明。

### phase24 实测：严格IRQ记录、完整回归与持久化

修复仅限真实Ring3验收工作负载及对应native夹具：所有尝试共享原256个计算block总预算，每block预扣，失败窗口完整解冻/停止原session后yield再开；只有原production_matches真实匹配才能成功。取消、时钟异常、工作负载错误和cleanup失败立即失败，不重试；不新增任意8轮阈值，不扩大原总计算预算，不放宽身份/vector32/CRC/session/时域/depth门。

[正式严格C构建](../target/diagnostics/irq-shared-budget-build-final/receipt-1796312415658294400.json)exit0，runtime16200B，低于原16384B门184B；此前16424B超限失败原件保留。仅给原production_matches加noinline解决尺寸，函数体不变。[独立回读](../target/diagnostics/irq-shared-budget-build-final/independent-verification-recovered.json)逐条核对21个输入、3个Rust文件稳定性及ELF装载段与runtime逐字节相等；首次CRLF/LF误比较的失败与纠正分账，不改源码重跑构建。

[原C函数提取测试汇总](../target/diagnostics/irq-transaction-tests-final-1796312809282164100.json)实跑IRQ两项测试29.344秒、14正向和13摘门、15份严格native编译均0；完整event suite22项42.002秒通过。错身份32/本人240连续两窗口不能通过，第三窗口的本人32才成功；始终错记录时共享256block耗尽并失败，cleanup/取消/倒钟/scan错误立即退出。每个必要性反例先严格编译，再由指定业务断言失败，不把编译失败算有效反例。

[phase24冻结](../target/diagnostics/phase24-source.json)为769输入、source SHA256 `db3d1295391d88be19eecdbecb08dccde102c9b81ca4623945b8e03a3ac9c7fe`。reader严格build/Clippy均exit0。[normal原boot](../target/diagnostics/phase24-reader/boot-1796313163416027100.json)实际129.89秒exit33，原19场景、denied/boundary/cancel/shortwrite及11类真实生产事件通过；[独立review](../target/diagnostics/phase24-reader/independent-verification.json)从原stdout及全部37个产物重新核门后exit0，不仅凭QEMU退出码判定。

本次IRQ命中CPU0/vector32/session10，flags96且身份有效位未置，身份全零是明确不可得，不能声称checker本人遭PIT打断；原matcher允许这种内核IRQ并继续拒绝带错误有效身份的32及本人240，此门函数体未改。双CPU六帧metric2/3/12均取得正TSC耗时；CPU1同步I/O另有1条missing并保留flags131076，不把缺失解释为零耗时。6条真实timer样本中4条精确解析、2条明确unavailable；3条命中本次workload纯计算函数，仅tid103有已解析的计算位置，cpus=3表示工作负载整体在双CPU运行，不代表两个线程均取得已解析样本，IRQ栈仍不可用。

[同fixture空间回读](../target/diagnostics/phase24-footprint.json)确认fixture仍10888B、SHA256 `8cd7e0cdfc656fef277b89475b8878b7070ba66937c894de7d63ac22dea5836c`，allocated memory/file相对原基线各增128080B；normal status实报静态诊断保留28020B。用户映像diag16344B、diag-check16200B、diag-admin10632B、diag-admin-check15976B、diag-sample-workload5056B，均低于原16384B门。同源完整root、admin/log重启、八种crash和device已取得下列原件，旧冻结保持原范围不重绑。

[完整root原回执](../target/diagnostics/root/checks-1796312900729219000/receipt.json)严格Clippy及cargo test均exit0，原始测试summary为1831 passed、0 failed、4 ignored、828.43秒；cargo test外层957.531秒包括编译等过程，不混成测试执行时间。相对phase22恰新增3项typed syscall测试，旧通过项无缺失，4个ignored身份未变且不算通过。[独立核验](../target/diagnostics/root/checks-1796312900729219000/independent-verification.json)确认receipt source/observed_source和实时769输入逐项等于冻结，原stdout保留，未重绑历史root。

[admin两次真实启动](../target/diagnostics/phase24-admin/receipt.json)writer52.515秒、restart34.188秒，均exit33且原19场景完整；target child身份/生命周期、双CPU IRQ、snapshot一致性、caller-TaskKey的admitted/actual各768=256+512、through76后floor77/generation2、旧序列ESTALE116、新sequence109完整256B重启恢复全部通过。[独立原件审计](../target/diagnostics/phase24-admin-audit/independent-verification.json)核813个唯一引用及8份JSON往返、两盘完整导出再导入；物理旧槽保留，secure_erasure=false，不声称安全擦除。这是typed severity修复后的新实测，不改判phase22洪泛失败。

[normal-log两次真实启动](../target/diagnostics/phase24-normal-log/proof.json)writer24.265秒、restart23.937秒，均exit33、boot1到2，diag-admin-check在原Runtime内写后等待并读取、独立重启再次读取；sequence64及事件完整256字节一致。root使用原verify_proof重新验证原stdout、实际命令、精确用户镜像、两盘身份/CRC/恢复内容通过。最终整体验收另由八角色汇总及独立verify判定。

[八项crash合并回执](../target/diagnostics/phase24-crash-all.json)status=passed、unverified为空，SHA256 `7d476fd8eb27be45854f0bf32876003ec0ff7c4ee9037fc4c5cf7d08fecab9ca`；两个lane各自仍为原4/8 partial，不升级或覆盖原件。父agent原check_receipt(crash)和独立合并审查均从8个唯一stage、16份原boot及88个产物重新核验。下表秒数为各自真实QEMU进程墙钟，不是fatal整个流程的硬实时deadline：

| Probe | crash退出/秒 | restart退出/秒 | 实际结果 |
| --- | --- | --- | --- |
| panic | 35 / 2.360 | 33 / 63.859 | Persisted，4096B恢复后持久clear |
| page-fault | 35 / 3.078 | 33 / 68.140 | 真实PF14、精确ELF符号，Persisted |
| peer-missing | 35 / 2.688 | 33 / 49.203 | CPU1缺失保持Partial，Persisted |
| simultaneous | 35 / 2.969 | 33 / 66.265 | 两CPU真实PF14，单主采集，Persisted |
| secondary | 35 / 2.360 | 33 / 46.938 | 首次记录保留，二次故障进入reentrant fail-stop |
| serial-unavailable | 35 / 1.422 | 33 / 59.016 | serial Capacity且无帧，ATA仍Persisted并恢复 |
| storage-busy | 35 / 2.578 | 33 / 62.984 | SerialOnly/Busy，attempted_bytes=0，磁盘empty |
| storage-absent | 35 / 2.719 | 33 / 72.641 | SerialOnly/Unprepared，attempted_bytes=0，磁盘empty |

[laneA独立审计](../target/diagnostics/phase24-crash-a-final-audit-1796314966456891100.json)和[laneB独立审计](../target/diagnostics/phase24-crash-b-run-readback-1796314770296379200.json)分别核原stage与原boot、完整769输入、实际serial/ATA/JSON/Ring3逐字节及符号/clear。六项确认落盘，两项只确认串口降级，不能把后两项写成跨重启持久化成功。每次restart均重过原19场景。原180秒watchdog、ATA单阶段deadline及身份/CRC/向量/容量门均保留。

[原设备四boot回执](../target/diagnostics/phase24-device/receipt.json)已passed：max首启45.063秒、重启35.593秒，qemu64首启41.875秒、重启44.766秒，均exit33。真实原VirtIO异步IRQ完成两请求，保留原Shell业务及DATA_CREATED/RETAINED；其范围是原device-async，不能用normal的UART事件替代，也不外推所有硬件/MSI-X/VT-d认证。[最终独立审计](../target/diagnostics/phase24-device-audit/independent-verification-final.json)为149778B、SHA256 `880a44bbf2081d3218859fd7d79595793b222faf17e279dc4ad577bec50be0bc`，写前/写后重核828原件并完成JSON往返；另一路只读复核一致。两次审计脚本自身的envelope/tuple往返错误原件均保留，前者不改业务回执，后者exit1不计作最终审计通过。

[模块回归原回执](../target/diagnostics/phase24-module/receipt.json)为passed、unverified为空；实际network_runtime测试83 passed、0 failed、0 ignored，测试4.40秒，外层包括独立target依赖编译。原module verifier重新核验769输入、99产物、4项能力通过：代表性network_runtime、normal-log重启、原device-async四boot、admin目标追踪/历史clear重启。网络范围仍是宿主原库代表性路径，不外推来宾外网和协议内部完整追踪。

### phase24 三档九启动性能

[正式原生性能回执](../target/diagnostics/performance/paired-1796316777939685300/receipt.json)为3137071B、SHA256 `d287e522038fe395aa04d7b41bceda4f13c3fecc01c61ec664d98f14a7ba5e66`，生产CLI实际exit0。[独立重算审计](../target/diagnostics/phase24-performance-independent-1796317331783398100.json)从769精确源路径及hash、9原boot、1205个唯一路径引用重新核对；ORDER/feature/contracts、原19场景和UART、guest计数、同fixture、n=3统计、配对ratio及两侧ELF空间全部相等，JSON往返通过。

| 模式 | n | 最小秒 | 最大秒 | 平均秒 | 中位秒 | 样本标准差/秒 |
| --- | ---: | ---: | ---: | ---: | ---: | ---: |
| disabled | 3 | 19.844 | 28.672 | 23.109667 | 20.813 | 4.841426 |
| base | 3 | 17.485 | 41.922 | 28.063000 | 24.782 | 12.544539 |
| heavy | 3 | 19.969 | 25.734 | 23.416667 | 24.547 | 3.044182 |

三轮次序分别为disabled/base/heavy、base/heavy/disabled、heavy/disabled/base；base/disabled配对墙钟比为1.462123、1.248841、0.840100，heavy/disabled为0.897531、1.236999、0.959448。9次均exit33、free=1183且原19业务场景通过。disabled只在初始化及Boot事件后关闭记录，代码和保留缓冲仍在镜像；base基础记录开启、trace/profile关闭；heavy两者开启、每CPU timer stride10。以上是双核20MiB QEMU TCG的同工作负载环境证据，波动不支持稳定提升、负开销、固定硬件延迟或硬实时结论。allocated-memory相对原基线增128080B，和前述footprint一致。

第一轮[原incomplete回执](../target/diagnostics/performance/incomplete-1796316617463056000.json)保留：九boot各exit33后，汇总report.row因相对root参数触发ValueError，整条CLI为exit1。没有恢复拼接或升级该结果；第二轮用绝对root参数在新目录完整重跑。首轮九boot只留失败溯源，不计入正式三档n=3。当前生产工具的--root-receipt须传绝对路径，准确的成功命令为：

```powershell
python -B -u -X utf8 tools/diagnostics/performance.py --root-receipt C:/Users/Administrator/.codex/worktrees/system-diagnostics/elara_os/target/diagnostics/root/checks-1796312900729219000/receipt.json --normal phase24-reader
```

### phase24 正式汇总未通过：stale-CAS 反例定位器

[phase24原正式汇总](../target/diagnostics/phase24-final.json)实际exit1、status=incomplete，26187930B、SHA256 `36ac7f3216c409183a8a2ce21f5dbc211d26d9123643555301a840f41cd46743`。八个业务角色各自verified，但16套离线测试只有15套exit0；target_trace_test.py在第十个stale-CAS反例的源码定位阶段失败，不能据前述业务原件宣布整个模块完成。

[失败native原件](../target/diagnostics/target-trace-native-1796318129140152900/receipt.json)为22344B、SHA256 `ea008ff0e31b1fd18752c1f98c4e7ff5d04a8eb9777dfdd1a724c6f09c8c2fd4`。其25条原命令包括正向strict编译0与六个原业务正例0，以及namespace/slot/generation/pid/tid/live/thread-exit/target-revoke/system-right九个mutant各strict编译0后命中指定业务断言101。第十个stale-CAS尚未编译和运行；finally固定打印necessary_controls=10是计划值，不是实际完成数，原receipt没有completed且status=failed。

生产revoke_target仍以它先前观察到的generation执行CAS，成功内存序AcqRel、失败Acquire；实际表达式没有最后参数后的逗号，测试旧定位字面式却强求该逗号。后续仅修测试定位器：在限定方法中唯一匹配generation/0/AcqRel/Acquire四参数，允许等价空白和末逗号，只替换expected参数；正例与每个指定101反例完成后分别计数，planned与completed分开。三个定位器正反测试已exit0。该测试文件属于769输入，后续必须新冻结并重新生成全部full-source角色，不能把phase24旧原件改绑新源码；上述失败保持原判。

### phase25 新冻结与完整重验

[phase25冻结](../target/diagnostics/phase25-source.json)仍为769输入，source SHA256 `a43a56fd6399afa011e1b3b5d05ed92bfc83203775fa6209d33eaf3f6418ce41`；[逐项差异](../target/diagnostics/phase25-source-delta.json)确认相对phase24恰有target_trace_test.py一处变化，其余768输入（含全部生产与工具）原字节一致。不是将旧回执重新绑定到新source；root、normal、admin/log、device、八crash、module与性能的full-source证据均须新生成。baseline保留其原历史范围；[适用门复核](../target/diagnostics/phase25-reused-scope-check.json)按原report.check_receipt校验core的51输入/57命令及crash-controls的2输入/20命令均无变化与问题。通用verify.py不接受这两个窄范围原schema，不能以错误入口的拒绝代替逐角色校验。

修复后的[完整target-trace原件](../target/diagnostics/target-trace-native-1796318943192635200/receipt.json)实际exit0，4个unittest、314.850秒，六正例及十个必要性对照全执行；最后stale-CAS另有strict编译0及指定竞态断言101，不能与phase24未执行的计划数混算。[normal新原boot](../target/diagnostics/phase25-reader/boot-1796319147296128500.json)实际79.859秒exit33、原19场景/四守卫/11类事件/六帧耗时通过；六真实timer样本为五解析、一Unavailable，cpus=3不外推每线程均已解析。随后健康接线复审发现必选缺口，phase25停止正式汇总，已有原件只证明其历史源码；完整回归、VM与最终离线清单转由下节phase26重新验收。

### phase26 健康缺口根修与新冻结

[phase26 冻结](../target/diagnostics/phase26-source.json)有774输入，source SHA256 `19c35640cdb0827ffea32de2616b9e60d490df99a1718c599e51f7f6b61982c2`。phase25不再继续正式汇总：健康缺口改变了生产源码，其root、normal、设备、持久化和崩溃等完整源码回执只保留历史。新增健康工具同时加入module第五项 real-idle-device-stall-health，原16套offline保留并增加health_acceptance_test.py。

[真实健康首轮原回执](../target/diagnostics/phase26-health-preflight/receipt.json)为incomplete。首启20场景及原UART完整通过，exit33、156.687秒；设备age102、pending2、flags8、idle=true时日志确认增量17408B，随后两项原IRQ完成及回收通过。重启boot2恢复log_sequence178并再次通过健康关键门，后续UART收尾触发原180秒watchdog，实际181.750秒、exit1。不得将关键门通过或首启成功改判为两启动专项通过；编译竞争只是当时的环境观察，尚无独立因果证据，保留原件后同源轻载复验，不修改期限。

[轻载复验原回执](../target/diagnostics/phase26-health-quiet/receipt.json)同样为incomplete，不能以两次健康关键门代替完整业务验收。首启20场景和原UART全部通过，exit33、141.171秒；重启恢复log_sequence137，age102/pending2/flags8、日志确认增量16896B及原IRQ7/资源回收均通过，但原Shell作业控制在180.140秒触发watchdog、exit1。首启的原stdout是foreground=77先于JOB_WAIT_READY，重启顺序相反；原UART驱动只等READY即注入Ctrl-Z，存在应核查的输入早于前台移交窗口。首轮preflight重启停在PROGRAM_FINI_1后，尚未到sleep/Ctrl-Z，不将两次超时合并根因，也不归因为已证明的宿主负载问题。

[正常日志核心最终局部回执](../target/diagnostics/health-progress-final/receipt.json)为158正例及5个strict编译成功后指定断言101；[真实Deferred年龄局部回执](../target/diagnostics/phase26-health-controls-1796321161484610000/receipt.json)为7项新定向测试和3个有效必要性反例。它们不是完整冻结或真实VM总验收。baseline及crash-controls各自仍由[原角色适用门](../target/diagnostics/phase26-reused-scope-check-r2.json)重新核验；core因输入变化完整重跑，不沿用旧scope证明。

新冻结的[完整core原回执](../target/diagnostics/phase26-core/acceptance-1796322537598610300/receipt.json)通过187项正例，no_std严格编译通过，23项核心及2项协议必要性对照均先严格编译成功，再由原指定业务断言以101拒绝；7项协议正例包括TLB4项与ATA3项。[独立原件核查](../target/diagnostics/phase26-core/acceptance-1796322537598610300/independent-verification.json)复核JSON往返、产物hash、23份变体只修改指定位置及原断言未变。其53个输入逐项属于同一774输入冻结；这些是核心及协议模型/编译证据，不是QEMU硬件验收。

新冻结的[完整root原回执](../target/diagnostics/root/checks-1796322551317250600/receipt.json)记录strict Clippy exit0（241.313秒），完整`cargo test --lib -- --test-threads=1`为1841 passed、0 failed、4 ignored（命令1028.218秒，测试段752.17秒）。[独立root角色审计](../target/diagnostics/phase26-root-independent-1796323998326516100.json)沿原report.check_receipt核对完整774输入及前后同源，并从原stdout重建1845个唯一测试身份：1841成功、4显式忽略。6项junction输出及1项子进程输出使ok落到下一行，审计按测试起点分段而非只数单行；不把正常测试输出误作缺失或额外测试。此结果包含宿主原日志、文件系统、Runtime等库回归，不代替后续真实内核、IRQ/DMA、崩溃和持久化专项。

### phase27 UART 双标记门与新冻结

[phase27 冻结](../target/diagnostics/phase27-source.json)仍为774输入，source SHA256 `075d2bd61ea90918061aebf137e388ae86968b808d522000fc37045f24e85a67`。[逐项差异](../target/diagnostics/phase27-source-delta.json)相对phase26仅有tools/user_runtime/acceptance.py、tools/user_runtime/completion.py与tests/diagnostics/device_regression_test.py三份Python文件变化；其余771输入及全部Rust生产源码原字节不变。当前phase27仍为开发中，完整源码角色须按新冻结生成，不能将phase26的旧VM或root回执改绑；窄范围角色是否适用须另核其实际输入。

[四份原始启动独立审计](../target/diagnostics/phase26-uart-independent-audit.json)逐份核对原命令JSON与receipt绑定，成功首启的命令及控制键数组也与确定性重放一致。quiet的失败重启在同一sleep命令窗口先见JOB_WAIT_READY、后见foreground=77；原驱动只等READY，存在前台移交前发送Ctrl-Z的窗口，随后原stdout没有stopped。shell的foreground标记在tcsetpgrp和SIGCONT之后，修复要求同一命令窗口的READY与foreground两个标记均已观察，允许两种先后顺序，每次发送新命令清空窗口且控制键只发一次。fg保留原foreground单标记Ctrl-C，恢复中的sleep不要求重复打印READY；platform_resume的空payload定向探针也保留原边界。

两次phase26失败继续分开保留：quiet重启到达上述作业控制窗口；preflight重启停在completion的PROGRAM_FINI_1之后、status=79及下一prompt之前，尚未发送sleep或Ctrl-Z，其exit/off-CPU/reap收尾未由这次驱动修复证明。失败回执没有保留逐次socket发送或来宾接收时刻，故独立审计的控制键判断是原冻结源码加原stdout的确定性重放，不冒充现场收包证明，也不把两次watchdog合并成已证实的同一根因。

[新驱动原函数回放](../target/diagnostics/phase27-uart-evidence.json)运行完整device_regression_test.py，实际22项测试全部通过、exit0；测试执行真实capture_vm和completion wrapper，仅socket、进程与timer使用替身，未启动VM、未编译Rust。两项内存摘门对照分别去掉双标记屏障、去掉命令窗口复位，各自exit1：前者命中UART_CTRL_Z_BEFORE_HANDOFF，后者由“窗口泄漏使原job control keys not consumed拒绝消失”的断言判红；不改测试阈值或原业务门。watchdog/socket仍180秒，accept仍30秒。此局部回放不证明新冻结的真实两启动、IRQ/DMA、日志持久化、性能或最终17套离线总验收已经完成。

[phase27 全库原回执](../target/diagnostics/root/checks-1796325384202334600/receipt.json)为strict Clippy exit0（9.203秒），完整cargo test --lib -- --test-threads=1 exit0（1077.047秒），实际1841 passed、0 failed、4 ignored。[新冻结独立审计](../target/diagnostics/phase27-root-independent.json)调用原report.check_receipt、核对完整774输入和前后同源，再按原stdout测试起点分段重建1845个唯一身份，保留4项显式ignored理由，不把跨行输出或忽略项算为成功。

[phase27 真实idle健康回执](../target/diagnostics/phase27-health/receipt.json)的原--verify另进程exit0，max首启和重启各通过20场景。两次均在全员idle且2个真实请求仍发布时，以Runtime domain1年龄109/102tick检测到HEALTH_STALLED，随后原IRQ完成2请求并回收资源；该窗口日志确认进展分别17920/17408B，故不能把该警报归为日志排出停止。独立诊断盘boot1→2、正常日志sequence79恢复并继续至123；没有修改原告警阈值或180秒watchdog。

[phase27 真实设备回执](../target/diagnostics/phase27-device/receipt.json)完整通过max及qemu64各首启、重启，共4次VM均exit33，实际耗时分别为51.157、64.078、41.438、44.297秒。另进程运行原device_regression.py --verify exit0，返回passed、vm_starts=4；source及observed_source与774项冻结相同。原IRQ请求、唤醒、共同Runtime预算、DMA停止/回收及完整Shell场景门保留；max重启实际先观察JOB_WAIT_READY再foreground=79，随后stopped，覆盖新双标记门的一种真实顺序。此设备回执不能替代独立正常日志和模块总验收。

[phase27 正常日志失败原件](../target/diagnostics/phase27-normal-log/failure.json)保留首boot在181.750秒触发原180秒watchdog、未进入重启的结果。[独立原件审计](../target/diagnostics/phase27-normal-log-original-audit.json)逐项绑定原boot、failure、独占raw和reader identity，重新核对774输入及JSON往返。saved uart_commands只有/bin/diag-admin-check history-write及该次随机marker、96tick参数，最后stdout为shell>和foreground=57，尚未发送exec、completion或作业控制命令。原盘43条有效记录、latest=43、floor=1、clear_generation=0，85空槽、0损坏、0缺口，目标marker未落盘。disk_sequence=40的spawn事件精确绑定该reader的diag-admin-check镜像SHA、pid58/tid83；可证明producer已创建，不能由盘中marker缺失推断它没有emit，也不能从排出子集推断现场Runtime当前tick或具体阻塞位置。

原history_transfer在bounds、写log、sleep96及共享4096tick/4096call预算的history_wait后才输出成功行或失败行；bounds的Busy重试和sleep也可能先消耗时间。因此当前失败仍未定位根因，不合并到先前Ctrl-Z窗口。[r2观察器准备记录](../target/diagnostics/phase27-normal-log-r2-observer/prepared.json)只在target建立同源新reader副本，37个artifact逐项bytes/SHA等原件，准备阶段0VM。观察器调用原normal_log run及原命令，在原180秒watchdog下仅额外暴露localhost只读QMP，并计划在120/160秒读取状态、CPU寄存器与独占raw快照；live文件快照明确不保证原子一致，不请求来宾flush。准备记录不是成功两启动证据。

[正常日志r2实跑proof](../target/diagnostics/phase27-normal-log-r2/proof.json)随后完成首启exit33/82.703秒与重启exit33/59.281秒；另进程调用原verify_proof exit0，确认同一diag-admin-check生产ELF、完整774输入、boot1→2、同盘disk_sequence=64及完整256B事件逐字节相同。两次均在120秒前结束，因此观察器实际没有进行QMP状态/寄存器查询，也没有live原盘checkpoint；只有新增localhost端点，未对来宾发送控制操作。首轮timeout没有复现，原失败及根因未定位的结论保留。

### phase27 真实必要性反例、八项崩溃及模块回归

[健康必要性原件](../target/h27n-observed/receipt.json)的idle和oldest两个隔离变体各先通过strict Clippy及编译，随后真实双核max VM分别在4.594/3.735秒exit35，watchdog均未触发。[独立原件审计](../target/diagnostics/phase27-necessity-independent-1796341373894690100.json)核27条原命令、每变体52份产物、变体输入及原stdout：两者唯一观察均为age=212、bound=211、pending=2；哨兵仅在原age > bound成立后输出，原assert仍保留。各变体仅改main的指定健康门和probe失败分支观测，没有调阈值。此证据证明这两个受控负载中的idle检查与最老请求年龄选择确有必要；不外推任意负载或硬件。原expected33健康专项回执及先前无哨兵尝试仍为incomplete，不升级旧判。

[八项崩溃独立审计](../target/diagnostics/phase27-crash-independent-1796341481160972600.json)从两个原4/8 shard的16次真实启动、88份产物重核全部774输入、胶囊CRC/身份/向量、串口、ATA、精确ELF符号、Ring3读取/导出及clear。原shard各仍为partial，不覆盖；以下秒数为对应QEMU进程墙钟：

| probe | fatal exit / 秒 | restart exit / 秒 | 独立重核结果 |
| --- | --- | --- | --- |
| panic | 35 / 4.407 | 33 / 119.453 | 原盘recovered、两份Ring3导出、clear后empty |
| page-fault | 35 / 2.360 | 33 / 65.688 | 原盘recovered、两份Ring3导出、精确双CPU符号 |
| peer-missing | 35 / 2.140 | 33 / 64.031 | 明确partial_cpu，仍恢复/导出/清空 |
| simultaneous | 35 / 2.094 | 33 / 38.234 | 单一协调结果、恢复/导出/清空 |
| secondary | 35 / 1.329 | 33 / 20.953 | 首记录保留，恢复/导出/清空 |
| serial-unavailable | 35 / 1.000 | 33 / 19.656 | 串口不可用仍经ATA恢复/导出/清空 |
| storage-busy | 35 / 1.343 | 33 / 17.719 | 明确存储退化；原盘empty、无Ring3胶囊导出 |
| storage-absent | 35 / 1.312 | 33 / 31.500 | 明确存储退化；原盘empty、无Ring3胶囊导出 |

六项确认持久化恢复，storage-busy及storage-absent只确认typed降级与原串口胶囊，不能报告ATA写入或跨重启胶囊恢复成功。peer-missing保留缺peer状态，不填伪上下文。各restart仍须通过其原业务门，以上不是整个fatal流程的统一硬实时期限。

[phase27模块原回执](../target/diagnostics/phase27-module/receipt.json)实际exit0、status=passed、unverified=[]。network_runtime::库测试83 passed、0 failed、0 ignored，测试段3.80秒，包含依赖编译的命令320.828秒；它与正常日志r2跨重启、device-async四启动、admin定向TRACE及逻辑clear重启、真实idle设备停滞及恢复共五门全部passed。随后另进程实际运行`python -B -u -X utf8 tools/diagnostics/verify.py target/diagnostics/phase27-module/receipt.json --root C:/Users/Administrator/.codex/worktrees/system-diagnostics/elara_os`，exit0，返回source_files=774、artifact_files=156、command_count=1、capability_count=5、unverified=[]。网络范围仍是宿主代表性库路径，不能外推来宾外网或网络协议内部完整追踪。

[交付独立只读回执](../target/diagnostics/phase27-doc-readback.json)实际exit0：调用原normal角色门重新验证19场景/四守卫/11类事件及6条真实timer样本，核交互原boot的6命令及资源回收，重新解析基线/当前ELF节并重导入page-fault原JSON、重算双CPU精确符号，均一致。该检查没有新build、测试或VM；完整八角色正式汇总随后由phase27-final及独立总审计收口。

### phase27 三档九启动性能

[性能生产CLI原回执](../target/diagnostics/performance/paired-1796342148988832400/receipt.json)实际exit0、status=passed，为3157966B、SHA256 `236569d9b606270e02797f46a0905a2c349d7f291bd1d93bf70e1ef7b9d49b90`。[独立重算审计](../target/diagnostics/phase27-performance-independent-1796342489886697200.json)为389313B、SHA256 `8efaec39abc9aa3d62aa649ac93dbb1e6de4381b3a3e7e1e17296a995d372708`，重新核774精确输入、9份原boot、1211个唯一路径引用、原场景/UART/guest计数、feature/顺序/fixture与两侧ELF，逐模式统计和配对ratio均一致。本路另进程实际调用原report.check_receipt(performance)返回issues=[]，绑定本轮root，重读summary/pairs及九原boot一致。

| 模式 | n | 最小秒 | 最大秒 | 平均秒 | 中位秒 | 样本标准差/秒 |
| --- | ---: | ---: | ---: | ---: | ---: | ---: |
| disabled | 3 | 17.812 | 19.609 | 18.473667 | 18.000 | 0.987711 |
| base | 3 | 18.703 | 22.094 | 20.270667 | 20.015 | 1.709896 |
| heavy | 3 | 16.969 | 18.968 | 18.297000 | 18.954 | 1.150103 |

三轮顺序为disabled/base/heavy、base/heavy/disabled、heavy/disabled/base；base/disabled墙钟比分别0.953797、1.111944、1.240400，heavy/disabled分别0.966597、0.942722、1.064900。9次全部exit33、原19场景通过且free=1182，原guest tick/切换/缺页/迁移及两CPU IRQ计数完整保存在原件。disabled在初始化后关闭记录，诊断代码和保留buffer仍占镜像；base基础记录开启、trace/profile关闭，heavy两者开启且每CPU timer stride10。当前allocated memory增132200B与同fixture回读一致。此为双核20MiB QEMU TCG、每档n=3的环境实测，不能由heavy偶尔更快推导零开销、稳定提升、原生硬件延迟或硬实时保证。

phase24第一轮ValueError的原incomplete及其九boot继续保留，独立审计明确included_in_final_statistics=false；不拼接到phase27新九次或借此扩大样本量。当前复现命令使用本轮root的绝对路径：

```powershell
python -B -u -X utf8 tools/diagnostics/performance.py --root-receipt C:/Users/Administrator/.codex/worktrees/system-diagnostics/elara_os/target/diagnostics/root/checks-1796325384202334600/receipt.json --normal phase27-reader
```

[phase27正式总回执](../target/diagnostics/phase27-final.json)记录774项同源输入、8个业务角色、9项能力矩阵、374份产物和144条命令，status=passed、unverified=[]；其中root实际1841 passed、0 failed、4 ignored，17套离线脚本及其原生27命令均exit0。[独立总审计](../target/diagnostics/phase27-final-independent-1796343323389811300.json)为199691B、SHA256 `ef4a2e2e29119099870457ae703ba17c177f054eb0427a5ad41c6b82e67edf70`，重核8个角色、17套离线测试、性能独立审计和target-trace native的6正例/10必要性对照；其status=passed，未改变任何生产输入。[需求覆盖快照](../target/diagnostics/phase27-requirements-coverage-1796344335147360900.json)在该审计生成时确认15项范围验证已覆盖、无必选实现缺口；phase27 final已passed，但文档/引用与开发分支提交仍待闭合。该快照保留审计当时状态，不能替代本账本或正式总回执。

## 修订记录

- 2026-12-02：核实 main 及其他工作区边界，建立初始覆盖矩阵，取得 297 项代表性策略基线。用户随后明确授权 3 个子 agent 并发；各自按文件职责分工，主 agent 集成。
- 2026-12-03：记录核心、ABI、负向门、全库和 Runtime harness 的实际验证边界；明确先前真实 QEMU trap 崩溃仍未通过同源复验，不把离线崩溃存储读回计作 Ring3 跨重启验收。
- 2026-12-03：补齐模块入口、ABI/授权、格式/时域、并发和退化、资源/复杂度、CLI及验收入口；补phase9实盘和Ring3读取进展，并就地将早期“未进Shell”限定为历史，保留phase9 clear/TLB失败与正式回执未通过结论。panic入口固定输出有129项核心测试局部证据，不能替代完整内核验收。
- 2026-12-03：就地改判Trace/Profile竞争Busy清退缺口为已补代际CAS门，记录134项严格测试、no_std编译和3组编译成功后的业务失败对照；明确独立start/revoke的线性化边界和仍待正式同源集成验收范围。phase9历史失败及其旧镜像成本保持原绑定，不因本次局部修复升级。
- 2026-12-03：补 phase10 来宾 GDB 对 mailbox 的实际越界写、同一 ELF 的 55,624B 等待链与嵌套 IRQ 成本，定位共享 PIC 提前放行和重复大帧；记录薄 wrapper/BSP mask 保存修复的待验收状态及 fatal 深栈边界。将 1,770 项 root 结果明确限定为修复前历史同源范围。
- 2026-12-03：补原设备异步 IRQ/DMA 的真实入口、feature、启动 fixture 和首启/重启门；区分普通 normal 与设备 feature 的覆盖范围，保留工具路径适配、产物隔离及当前同源回归待验状态。
- 2026-12-03：补 phase12 panic 完整 4096B 读取/导出/清空及真实 Boot 字节门成功，同时明确默认 normal 新增 Exception/精确符号采样失败；保留两类失败原回执。重新观察本地 main 为 c22432d，公共同文件交叉由三处增加为五处。
- 2026-12-03：独立重读 phase12 的 symbols-diag.json、diag runtime 与 ELF 后，就地推翻本节短暂记录的“sample build 不在精确镜像集”说法；实际为 build 匹配但入口汇编无有界函数符号，严格解析失败结论不变。
- 2026-12-03：补phase13同源core和panic完整往返、normal的18场景/轮转/取消失败；区分固定终点tail窗口与无条件快照，记录受权边界查询、输出缓冲及严格Rust局部门的证据范围，后续新版QEMU仍待验收。
- 2026-12-03：补phase14原19场景、四项Ring3守卫和11类真实事件通过，同时保留精确CPU循环零命中的严格采样失败；panic闭环仍只认领该冻结的一种probe。
- 2026-12-03：补phase15同源normal首次SDK阶段超时与单VM复跑严格采样成功，记录真实计算函数三条命中、未知build如实unavailable和panic闭环；SDK可达活锁由原Runtime实证，但首轮故障未获现场证明，不能合并归因。
- 2026-12-03：补phase16的SDK有界尝试与回收、受限PMU实现及141项core验收；就地修正“PMU只读CPUID”旧说法，保留真实Available硬件未验限制。保留本轮normal的IRQ主体不匹配失败，不以QEMU exit33或原19场景通过改判整体验收。
- 2026-12-03：记录phase18完整root通过、phase19正常日志两boot通过与admin两次不同失败；补caller I/O计费、同进程history夹具及root取消证据。覆盖复审将syscall实际耗时从次数/粗tick统计中单独列为待补缺口，不将旧全零耗时分布认作完成。

- 2026-12-03：补同步服务174core/395Runtime及必要性对照，保留phase20在2048次单字节写负载中触发180秒watchdog的原boot；下一版仅缩任意重复量，双CPU与六帧实际耗时硬门继续待真实复验。
- 2026-12-04：保留phase24八角色业务通过但正式final因stale-CAS第十反例定位失败而incomplete的原件；就地澄清finally计划数不等于实际完成数，测试修复后启动新冻结完整重验。重新核对原需求第30行仍要求开发分支里程碑提交，先前摘要中的不commit没有用户来源；不合main、不推远端main、不建PR及不改Windows配置的边界继续生效。
- 2026-12-04：将当前状态更新为phase27开发中，记录UART同命令窗口双标记/复位修复的22项测试与两项摘门对照；保留phase26两次incomplete及completion收尾和Ctrl-Z时序两种不同失败位置，不把模型回放升级为真实启动验收。
- 2026-12-04：记录phase27设备max/qemu64四boot及独立verify通过；保留正常日志首boot在foreground=57后超时、原盘43条无marker的范围，区分已创建producer与尚无持久marker，不把原盘子集当成现场运行状态；r2只读观察器准备阶段仍为0VM。
- 2026-12-04：补phase27全库1841通过/4忽略独立审计、真实idle设备停滞及恢复双启动、正常日志r2完整256B跨boot读回；明确r2两次均未到120秒观察点，首轮timeout仍无现场根因证明。
- 2026-12-04：按phase27新原件更新正常采样、28148B静态保留、132200B ELF增量、158.719秒真实交互与4096B导出/导入闭环；补健康两项真实必要性反例、八crash/16boot独立审计及module五门/83项网络库回归。当前main只读观察更新到772d159，七个共同文件hash仍全不同；历史phase24和两项存储退化原判保留，性能及正式汇总未到齐前仍为开发中。
- 2026-12-04：补phase27新九启动生产CLI及1211引用独立重算，按原件列出三档n=3统计和配对比；phase24失败首轮仍excluded，不把更快的TCG观测说成零开销。当前性能角色已验，正式八角色与十七套离线汇总继续待终态。
- 2026-12-04：phase27正式总回执及独立总审计均通过：774项同源输入、8个业务角色、9项能力矩阵、374份产物、144条命令、17套离线脚本、root 1841/0/4，unverified=[]。顶部矩阵和收口段改为本轮范围已通过；保留正常日志首轮timeout未知根因、storage-busy/absent typed降级、IRQ栈Unavailable、PMU Unsupported及外部分支未接边界。
- 2026-12-07：用户追加授权合入最新main并发布双远端。在独立集成分支保留网络、entropy50、大型ELF和服务ABI63，诊断调整为51；修复Config初始化及configure函数边界、同Stamp取证资源快照复用。首轮全库/离线/服务失败、const-only失败及r2服务wait失败全部保留，StartTimeout仅认领追加max对照现场。r3冻结1168项输入，12道命令门通过：全库2287/0/4、large-exec下357+21、17套离线、11boot。新增正式ELF预算及语义独立复审，保留65024B深链仅余512B、六crash probe未重跑及历史性能/设备范围；发布不改Windows配置，不修改其他工作区源码。

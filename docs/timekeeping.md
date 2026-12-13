# 时间与日期管理 V1

本文件是本模块唯一能力和验收账本。正式状态以 [2026-12-01 回执](timekeeping-acceptance-2026-12-01.json) 的 receipt.status、scope 及各检查原始退出码为准；模块验收与全库既存失败分账，不能据模块 passed 宣称全库全绿。

## 2026-12-13：固定公钥认证时间增量（网络正式验收）

在原 TimeService 内新增 authenticated 模块和独立 no_std Roughtime crate；严格双层 Ed25519、nonce/Merkle、委托区间、半径及单调往返上限通过后，暂存并原子发布UTC与有期TLS授权。ClockControl仅在可信组合方；ABI53/54复用原句柄、用户页校验/pin和预算，失败同样计费。普通ClockQuality继续ExternalUnverified，TLS信任独立；认证profile不读写RTC、不使用operator fixture批准。纠正UTC仍按原契约撤销旧TLS授权。

正式能力与原始命令以[网络唯一账本](network.md)2026-12-13节和[权威回执r2](network-authenticated-time-acceptance-2026-12-13-r2.json)为准：1273冻结输入，7次认证profile启动（4次百度/Chinaz公网HTTPS及3次拒绝）、6次原回归、1398共享Rust、6协议、16 timekeeping、4共享no_std和authenticated-time no_std/strict Clippy；12必要性摘门、10篡改拒绝、238 ClientHello截断以及1629成员导出再导入复验通过。原导出命令最后JSON tuple/数组比较退出1的原件保留；补充finalize_r6.py重新完整审计并规范化JSON语义后退出0，r2记载修订，不将原回执当作权威通过。

边界是单固定公钥、有界Draft08/11子集及批准熵/1000ppm漂移假设，不是多源共识或完整Roughtime合规。当前最大半径5秒、含量化/慢钟漂移RTT上限10秒、60000 PIT tick授权；真实半径3秒，但尚未强制draft-11的最小3秒。nonce只防相邻重复，历史新鲜性依赖批准熵。未实现常驻自动刷新、NTP/SNTP、闰秒或发行默认联网策略。资料溯源见[固定官方来源](network-authenticated-time-sources-2026-12-13.json)；原V1模块范围与历史结果仍如下保留。

## 时间V1交付快照（2026-12-01，9293583）

V1 在本账本列明的独立模块范围内完成，正式回执为 passed、phase=all、scope=timekeeping_v1_affected；628 文件源码清单在 all 及同源 Clippy 补验前后保持一致。

| 检查 | 实际结果 | 判定 |
| --- | --- | --- |
| 时间专项 | 库内 4 项及集成 16 项，全部通过 | 20/0 |
| 独立命令进程 | 16 个场景，含权限、无效输入、硬件故障夹具及批输入边界 | 全部通过 |
| QEMU | 跨年、闰日、显式 RTC 写入后同一进程 system_reset 保持 | 三次 exit 33 |
| 单调隔离 | 每次大幅跳变均保持预算 stop=3、睡眠 wake=12、计时器 5/8/12 | 三组硬件场景通过 |
| 必要性摘门 | 六组先成功编译，再命中指定原断言、exit 101 | 全部通过 |
| 默认构建 | cargo build --locked | exit 0 |
| 最终严格 Clippy | 全目标 -D warnings，实际参数核对、无警告 | exit 0 |
| 全库回归 | 1466 通过、1 失败、4 忽略 | Shell 既存失败已隔离复现，不算全库通过 |
| 旧 task_runtime 集成 | 5 通过、1 失败 | stderr 既存失败已隔离复现，不算该组通过 |

上表及原JSON封存时间V1交付时的真实结果。上述两项宿主回归已另行修复，原运行时空stderr断言保留；后续验证和当前状态统一见[Shell改进账本](shell-improvements.md)的宿主回归修复节，不回写原回执为全绿。

严格 Clippy 首轮 exit 0，但 rustc 报 Windows 增量缓存目录无法完成；保留全部原始诊断。两次 build.incremental=false 命令行补验未关闭实际 Clippy 编译进程的增量缓存，不能作为零警告证据。最终仅对子进程设置 CARGO_INCREMENTAL=0，使用独立 clippy-env0-target，再执行 cargo clippy --locked --all-targets --verbose -- -D warnings；核对真实编译参数不含 incremental=，且完整输出没有 warning:，退出 0。最终命令、环境和结果绑定 host.strict_clippy_final，失败补验记录在 post_acceptance_attempts，均封存在同一正式回执；补验没有更改源码或宿主系统配置。

## 入口与范围

- 基线 main：61a975a06b9e230768ccf18517926eaa9035fa84；开发分支 codex/timekeeping。
- 独立工作区：C:/Users/Administrator/.codex/worktrees/timekeeping/elara_os。未复制其他工作区的未提交代码。
- 安全时间核心：[src/timekeeping/mod.rs](../src/timekeeping/mod.rs)，日历 calendar.rs、时钟 clock.rs、能力 service.rs、格式 format.rs、RTC 编解码 rtc.rs、命令 command.rs。
- RTC 设备协议：[src/device/rtc.rs](../src/device/rtc.rs)；端口 unsafe：[独立 CMOS 后端](../src/device/baremetal/rtc.rs)，只由独立裸机 crate 引用。
- 硬件运行入口：[独立裸机内核](../src/timekeeping/baremetal/main.rs)。复用原任务策略、PIT/IRQ、上下文切换与链接脚本；不改这些共享实现。
- 测试集中在 [tests/timekeeping](../tests/timekeeping)，[宿主命令工具](../tools/timekeeping/main.rs) 与 [统一验收脚本](../tools/timekeeping/acceptance.py) 位于 tools/timekeeping。
- 本轮不接系统 Shell、Ring3 syscall 或服务启动路径，不实现 NTP/SNTP、时间守护进程、IANA 时区数据库、闰秒或渐进校时。

## 时钟域与精度

| 类型/字段 | 单位与契约 |
| --- | --- |
| UtcTimestamp | 有符号 Unix 整秒，0001-01-01T00:00:00Z 至 9999-12-31T23:59:59Z，即 -62135596800 至 253402300799；不计闰秒 |
| Seconds | 有符号持续秒，checked_add / checked_multiply 防溢出；时间戳加减只接收此类型 |
| UtcDateTime | 公历字段；new 和所有转时间戳入口均重新校验，秒只支持 0–59 |
| ClockDomain / MonotonicSample | 私有实例 ID、u64 tick、明确的 u32/u32 有理频率；采样器属于可信组合方 |
| TickRate | 每秒 numerator/denominator 次 tick，两者必须非零；不是默认毫秒 |
| ClockReading.nanosecond | 对 floor(Unix 秒) 的非负纳秒余数，0–999999999；负时间同样如此 |
| resolution_ns | 单调采样一个 tick 对应的纳秒数向上取整；不代表绝对准确度 |
| source_resolution_ns | 初始化源或最近设置值的表示分辨率，独立于来源可信度 |
| offset | 显式固定分钟偏移，-840 至 +840；只影响显示，不更改 UTC、RTC 或调度源 |

墙钟固定锚定一份完整的单调采样和 UTC；每次用“当前 tick 减锚点 tick”的总差换算，u128 保留分数后再取纳秒，不以反复截断的增量推进。最大 u64/u32 输入的中间乘积可容纳，最终日历范围、i64/i128 转换和序号仍显式检查。拒绝跨实例、跨频率和相对最近成功采样的倒退；失败读写不发布半份新锚点。达到日历上界后的读取返回范围错误，V1 不自动换元或绕回。

TimeService 用独占 &mut self 更新，返回按值快照；跨线程集成方必须以同一把锁保护整个对象，不能逐字段上锁。最近校正只保留一条有界记录，包含序号、旧/新秒与纳秒、原/新来源及单调采样；未初始化是明确错误，不用 1970 年或编译时间替代。

来源和质量分别标明 Rtc/RtcUnverified、Manual/ManuallySet、External/ExternalUnverified。RTC 可读和调用外部设置接口均不代表网络同步或已知绝对误差。UTC/local 命令按整秒显示；unix 输出秒和纳秒两个字段，避免把负秒与正余数拼成错误的小数。

## 原单调路径与隔离验收

- Scheduler::now 是从零开始的 u64 调度 tick；advance_tick 使用 checked_add，溢出报 ClockExhausted；计时轮拒绝倒退。
- 原 machine::initialize_interrupts 使用 PIT 输入 1193182 Hz、divisor 11932，实际频率约 99.99849 Hz。本模块只复用入口，不重编程成另一个频率。
- 宿主 Runtime 的 Instant/Duration 与设备 io::now 的 TSC 校准毫秒均是另外的时钟域，不与上述 tick 或 Unix 时间戳混用。
- 裸机验收完成 RTC 初始化后建立测量 epoch，用原 Scheduler/TimerWheel 运行任务。第 1/2 tick 分别大幅前跳/后跳，断言此时计算任务仍 Ready 且剩余预算为 2/1；第 4 tick 再改 UTC 和显示偏移。
- 判据不放宽：预算必须在相对 tick 3 停止，睡眠必须在 12 唤醒，计时器必须且仅按 5、8、12 顺序触发。输出同时记录相对 tick 与原绝对 epoch。
- 控制任务本身使用真实 EDF 预约并调用 complete_period；不以普通优先级冒充 EDF，也不越过其预约期限睡眠。仅验收控制任务在有界操作间屏蔽 IRQ；等待时由原硬件上下文运行并接收实际 PIT IRQ。

## RTC 契约

设备适配必须明确提供 CenturyPolicy。本轮 QEMU pc 配置使用已核实的 0x32 世纪寄存器；不能据此声称所有真实 PC 都相同。Pivot(p) 是调用方显式指定的 100 年窗口 [p-50,p+49]，p 取 51–9949，只能读取，不能写回；不猜宿主当前世纪。

每次读取至多 8 轮，每轮两份快照，检查读前/读后 UIP 和字段一致性；支持 BCD/二进制、12/24 小时、PM、Status D 有效位以及世纪与完整公历校验。不稳定、UIP 耗尽、I/O 耗尽、无效电池、非法编码/日期/策略均为类型化失败。没有可靠通用“设备存在”探测时不会伪称已识别不存在，更不会回退为宿主时间。

CMOS 后端单核独占 0x70/0x71，原子锁不等待；整个有界事务屏蔽本核 IRQ 与 NMI，NMI 处理器不得访问 CMOS。0x70 不当作可读状态寄存器猜测保存；该独立平台明确约定事务外为 NMI enabled、selector D，Drop 恢复该选择状态及进入时 IRQ 标志。此约定不适用于未审计的共享 CMOS/SMP 平台。

设置墙钟与 RTC 写回是独立操作：

1. set 只改 TimeService，不访问 RTC；offset 只改显示配置。
2. rtc-write 要单独的 RtcWritePermit；先校验实例、日期、世纪策略和原 RTC，再置 SET，写入全部日历字段及星期，保留原数字模式/中断控制位。
3. 所有已开始写入的路径尝试恢复原 Status B。数据写入失败为 PartialWrite；控制状态不能确认恢复为 ControlRestoreFailed，均不能声称没有副作用。
4. 恢复后重新按稳定读取协议核对，接受目标秒或紧邻的下一秒；失败仍如实报告 PartialWrite。不会开机无条件覆盖 RTC。
5. 真实写入验证仅作用于启动参数明确给定日期的测试 QEMU，不改宿主时间、时区或物理 RTC。

## 命令和授权

内核组合方调用 TimeService::bootstrap 获得服务及私有字段能力；ClockControl 和 RtcWritePermit 均绑定服务实例，其他实例能力无效。创建隔离服务不获得另一服务或全局 RTC 的权限；内核组合方负责保管能力及唯一设备所有权，不把用户名或命令参数当系统授权。

| 命令 | 所需能力 | 结果 |
| --- | --- | --- |
| utc / local / unix / status | ReadOnly | UTC、配置偏移显示、机器字段或来源/分辨率/最近校正 |
| rtc-read | ReadOnly | 实际设备读取或类型化失败 |
| set YYYY-MM-DDTHH:MM:SSZ | ClockControl | 明确跳变，返回旧/新值和来源，不写 RTC |
| offset MINUTES | ClockControl | 只修改显示偏移 |
| rtc-write YYYY-MM-DDTHH:MM:SSZ | RtcWritePermit | 独立写入并验证，返回旧/新 RTC 日期 |

命令输入只接受 ASCII、最多 96 字节；输出固定 1024 字节。日期解析拒绝超长、非法日期、溢出、缺少时区、闰秒和小数秒；固定偏移不超过 14 小时，拒绝含糊的 -00:00。set/rtc-write 只接受 Z。工具退出码：0 成功、2 语法/输入界限、3 授权、4 时钟、5 RTC、6 输出失败。

以下从本工作区根目录运行，均不操作宿主时钟：

~~~powershell
python -u -X utf8 tools/timekeeping/acceptance.py --receipt docs/timekeeping-acceptance-2026-12-01.json
~~~

脚本也支持 --phase host、--phase hardware、--phase mutations 供定位；局部回执不能替代 all 正式回执。构建、QEMU、摘门副本与中间回执只在本 worktree 的 target；沿用的全库测试夹具可能使用 target/test-data。

~~~powershell
.\target\timekeeping\timekeeping-cli.exe utc
.\target\timekeeping\timekeeping-cli.exe status
.\target\timekeeping\timekeeping-cli.exe --fixture-control set 2030-01-01T00:00:00Z
.\target\timekeeping\timekeeping-cli.exe --fixture-rtc-write rtc-write 2042-12-31T23:59:58Z
~~~

CLI 的 --fixture-* 参数只创建/使用进程内测试能力，--rtc-unavailable 模拟 I/O 失败；它明确输出 ADAPTER=in_memory_fixture，不连接真实 CMOS，不是系统授权入口。--batch 保持同一服务状态，通过 fixture-tick 显式注入单调采样，最多 128 行。实际裸机入口使用同一生产命令解析和 RTC 协议，经串口打印结果。二者均不等于正式系统 Shell 或 Ring3 ABI 已接通。

## 验收证据及复现边界

正式回执含全部命令、工作目录、输入、原始 stdout/stderr、退出码、源码逐文件 SHA-256、ELF/raw/CLI/工具摘要、QMP 交互和测试身份。执行前后逐项核对源码清单。源码清单中的无 NUL UTF-8 文本先将 CRLF 规范为 LF 后摘要，其他文件按原字节摘要；ELF/raw/CLI/工具及官方缓存一律按原字节摘要。README、本派生账本及回执本身不参与可执行源码摘要，以避免文档派生记录循环；验收脚本和所有实际源码参与。JSON 导出后重新导入，核对完整对象及规范对象 SHA-256；另输出文件 SHA-256。

候选与基线的 Cargo 产物分别位于 target/timekeeping/candidate-target 和 baseline-target，避免同包名测试程序相互覆盖后被 Cargo 误判为 fresh。候选全库必须实际列出 1471 个测试、且四个 timekeeping 单元测试逐项通过；时间集成必须为 16/0/0，否则验收拒绝。早期共用 host-target 的证据不能作为正式同源验收。

日历独立参考逐日覆盖全部 3652059 个日期，另有单位/分数、范围/溢出、失败原子性、能力隔离、RTC 全时制与每个写入失败位置、跨秒/UIP/I/O 耗尽和命令权限测试。6 组必要性对照仅修改 target 副本：时钟实例、纳秒分数、墙钟能力、RTC 能力、UIP、控制恢复；必须先编译成功，再精确运行原断言，exit 101 且命中期望断言才算成功，编译失败或超时不算。

真实 QEMU 使用 pc/TCG、单核、-rtc base=<显式日期>,clock=vm、无网卡：1999 年末跨入 2000；2000-02-28 跨入闰日；2041 初始机显式写入 2042-12-31 后，同一个 QEMU 进程通过 QMP system_reset，重启再读回。RTC 保持方式是该进程内 CMOS 状态保留；没有证明 QEMU 退出重开、断电、磁盘持久化或真实硬件电池保持。

全库首次扫描另发现 Shell 的 cat_prints_file_contents_and_reports_limits 仍要求 65536-byte display limit 提示。该全库观察不得写成通过：脚本仅在完全相同的 Shell/Script 源码、且不含时间模块的基线副本成功编译后精确复现相同断言时，将其单列 known_baseline_failure；否则整次验收失败。

旧 task_runtime 集成用例 executable_reports_live_qos_and_join_returns_worker_budget 另在 result.stderr.is_empty() 失败。脚本先核对全部既有 Rust 源码及集成测试一致（仅剥离两行新增模块声明），再在不含时间模块的同一基线成功编译并复现原始断言；候选和基线都用原用例生成的配置再次运行真实子进程，确认退出 0、worker 回收以及相同 stderr 字面值 Error: execution cancelled。此项单列 repository_runtime_regression=known_baseline_failure，不算集成测试通过。

时间V1原验收对以上既存失败均不修改原断言、阈值或共享实现，也不替其他会话宣布修复。时间专项、默认构建和严格 Clippy 仍须全部成功；任一未知失败、对照编译失败或错误内容变化都会使整次验收失败；后续宿主修复不改变该历史判据。

## 官方资料与版本

2026-12-01 核验的 QEMU 原始材料保存在本工作区 target/timekeeping/specs，摘要进入正式回执：

- [QEMU invocation：-rtc 的 base 与 clock 配置](https://www.qemu.org/docs/master/system/invocation.html)。本地原文 SHA-256：7a1a9daa9ac7a69b531db39184037bf10a952af24a3a41c82388ce38a350ba3b。
- [QEMU MC146818 实现](https://qemu.googlesource.com/qemu/+/refs/heads/master/hw/rtc/mc146818rtc.c)。本地源码 SHA-256：4558a1d79ae092c4c231d487b5e803ab5cbfec0ff82ceeb472d465aea3ea2b2f。
- [QEMU 寄存器定义](https://qemu.googlesource.com/qemu/+/refs/heads/master/include/hw/rtc/mc146818rtc_regs.h)。本地源码 SHA-256：a388a08b5f45c7e65ae245e881a84c8199735ec327f8292dc575a96ac01f9255。

实际工具版本由回执原始输出绑定；本机已核对 QEMU 11.1.0 (v11.1.0-12130-ge470268ff4)、Zig 0.14.1、rustc/cargo 1.92.0。资料 master 链接可变，精确证据以已缓存字节及摘要为准，不宣称它们等同于模拟器每一行源码。外部复现可用 ELARA_TIMEKEEPING_QEMU / ELARA_TIMEKEEPING_ZIG 指定工具路径；必须自行检查新回执版本与结果。

## 后续接入和修订

网络模块将完成认证和策略后的 UTC 值，通过组合方持有的 ClockControl 调用显式 set(..., ClockSource::External, ...)，保持 ExternalUnverified；不能直接提供任意实例 ID 或改调度 tick。服务模块以独占所有权或整体锁持有 TimeService，所有 deadline/重试仍调用原 Runtime；不得用 utc 计算单调期限。系统 Shell/Ring3 接口需以后另行设计真实凭据到能力的映射，不依赖 fixture 参数或测试代码。

本轮修订：撤回旧会话递归 rustfmt 产生的 78 个纯格式文件差异；修正旧 RTC 测试的 service 名称遮蔽和命令验收旧别名；负时间戳分秒字段分离；补齐失败/边界/摘门与有界批命令。修正验收摘要 tuple 导致 JSON 往返失真的问题，候选/基线构建目录改为彻底隔离并增加测试身份检查；共用产物导致仅运行 1467 项基线测试的一轮已主动终止，不作验收证据。早期 QEMU 快照不能证明新增命令入口；早期绝对 tick 启动假设、EDF/周期误用的失败保留在 target 定位回执，最终只采用正式 all 回执。未运行 Linux、SMP、真实主板，不外推这些平台。

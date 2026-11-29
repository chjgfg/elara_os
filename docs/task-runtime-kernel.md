# 任务运行时与资源调度：单核内核后端

接续：多线程exec由原Runtime冻结旧上下文，再在dispatch完成全部CPU切离后提交，保留调用TaskKey/Tid与原execution_owner；不复活停止owner，不重置实时deadline/C/B预算。本增量已通过[十阶段同源验收](user-runtime-multithread-exec-acceptance-2026-11-29.json)，范围跟随[用户运行账本](user-runtime.md)。本文件保留旧整数任务镜像的范围与历史证据。[用户程序运行模块](user-runtime.md)已另验双核Ring3/IRQ/IPI与单核Bochs真实#XM/#AC；内核线程增量已通过[九阶段同源验收](user-runtime-kernel-threads-acceptance-2026-11-29.json)，继续复用共享策略。spawn_member保留唯一execution_owner/admission，成员在双CPU消耗同一C预算，继承阻塞消耗B；初始上下文退出后reservation仍存续。context_stopped仅证明单上下文off-CPU，不授物理回收权；stopped还证明全组停止，owner在成员reap之前不能复用。本内核后端旧回执不背书新源码，不外推生产硬实时认证。

本轮六项已完成单核内核后端实现与冻结验收。宿主合作式入口仍由[任务生命周期账本](task-lifecycle.md)说明；本页负责独立内核后端的能力、成本和证据，不将两个执行环境混称。完整、可再导入的逐项证据见[正式验收回执](task-runtime-kernel-acceptance-2026-11-29.json)。

## 入口与复现

所有实现仍在一个模块目录：[共享策略](../src/task_runtime/policy/mod.rs)、[裸机入口](../src/task_runtime/baremetal/main.rs)、[硬件适配](../src/task_runtime/baremetal/machine.rs)、[启动与上下文切换](../src/task_runtime/baremetal/boot.S)。宿主根库继续禁止 unsafe；硬件访问仅在独立的裸机 crate 中。

[验收入口](../tools/task_runtime/acceptance.py)只把构建产物、虚拟磁盘和 VM 夹具写入现有 target 目录。以下命令从仓库根执行；既有平台工具的准备规则见[Linux 验收工具](../tools/linux_acceptance.py)，不修改系统服务、启动项或全局 Rust 默认工具链。

~~~text
python -B -X utf8 -u tools/task_runtime/acceptance.py policy
python -B -X utf8 -u tools/task_runtime/acceptance.py windows
python -B -X utf8 -u tools/task_runtime/acceptance.py build-kernel
python -B -X utf8 -u tools/task_runtime/acceptance.py baremetal
python -B -X utf8 -u tools/task_runtime/acceptance.py negative
python -B -X utf8 -u tools/task_runtime/acceptance.py linux-check
python -B -X utf8 -u tools/task_runtime/acceptance.py linux-build
python -B -X utf8 -u tools/task_runtime/acceptance.py linux
python -B -X utf8 -u tools/task_runtime/report.py
~~~

## 执行环境与声明边界

- 独立 x86-64 内核、单 CPU、可信内核任务，固定最多 16 个任务和 8 个捐赠锁。Multiboot 启动进入长模式，PIT/PIC 硬件 IRQ 保存和恢复整数寄存器及 iret 上下文。忙循环不调用 yield；IRQ 仍能切走它。
- 这是整数内核任务后端，没有用户态地址空间、SMP、FPU/SIMD 上下文和完整设备生态。宿主 Shell 尚未移植到该内核入口，默认 cargo run 仍运行宿主原型。
- 实时契约使用整数硬件 tick：预算、周期、声明的锁阻塞量；周期等于相对截止期，准入向上取整，总预留不超过 80%，保留 20% 系统余量。预算耗尽和截止期违约会停止任务。QEMU 虚拟 tick 验收不是生产硬件的 WCET、SMI 或中断最坏延迟认证。
- 物理页只能来自 boot mmap 核验的可用 RAM。受管域为 256 个 4KiB 页；内核映像、页表、启动栈、固定任务栈和域外 RAM 作为内核保留，不冒充可分配空闲页。没有通用堆或虚拟内存换页。
- ATA PIO 适配用于独立验收盘的 LBA 8..31，不访问宿主原始磁盘。I/O 授权在设备传输前取得，失败仍保留全部授权费用；端口传输进度与持久化成功是两个概念。

## 六项能力与成本

| 项目 | 实际接线 | 有界成本与故障行为 |
|---|---|---|
| 抢占与实时机制 | PIT IRQ 推进一个 tick、计费、处理事件，再 dispatch 一次；整数上下文在任务栈间切换 | 同优先级轮转；RT 采用 EDF，执行 C 与继承阻塞 B 分账，按 (C+B)/T 向上取 ppm 准入。超额停止为 BudgetExceeded、BlockingExceeded 或 DeadlineMiss；不是降级成普通任务继续运行 |
| 硬件时钟与统一计时轮 | sleep、I/O 等待、显式信号共用 IRQ 时钟和一个 TimerWheel | 32 桶、64 条，固定数组；长跳跃两次有界扫描，不逐 tick 追赶。取消及复用核验实例与序号；RT release/deadline 对 16 条任务表有界扫描，共用同一时钟 |
| 优先级捐赠 | 实际阻塞锁维护 owner/waiter；优先级和 EDF 截止期沿锁链传递 | 最多 16 次传播；解锁移交、取消/停止后撤销；递归、非 owner 解锁和锁环先拒绝。继承执行消耗 donor 的 B，不吞掉自身 C |
| 物理预算与 Jetsam | Kernel 持有唯一 FramePool；每次 spawn 登记配额、分配并清零任务 workspace；换出后回收停止任务的全部页与 I/O 登记 | 256 页受管池、2 页保护保留；按优先级及占页选择可杀的低优先级任务，受保护任务不作 victim。分配结果明确区分 Allocated/Evict/Denied；失败不凭空增加可用页 |
| 内核 I/O 带宽整形 | 实际 ATA PIO 驱动锁和传输之前同时扣全局及每任务 token；不足经统一轮休眠，唤醒后重新准入 | 每次 512 字节；全局 512/5 tick、每任务 512/7 tick，burst 各 512。分数余量不丢，时钟倒退/溢出拒绝，失败及部分传输全额收费，不免费自动重放 |
| Linux/VM | 相同共享策略及宿主任务、Shell/作业/管道/应用执行回归在 Linux ELF 中原生执行 | 独立来宾、loopback SSH、无宿主目录共享；传入后在来宾重新计算 ELF SHA-256，再核对测试名、完整 summary、退出码和 boot_id |

物理页句柄校验实例、owner 和 generation；停止证明绑定调度器实例，来自另一调度器的相同 slot 无效。I/O permit 不可 Clone，携带 shaper 实例与序号；计时器也不能跨轮取消同序号事件。凭证撤销保护资源总账，地址本身仍是可信内核任务可访问的 identity map，不宣称已有用户态 MMU 隔离。

任务 slot 复用时必须重置该代的资源回收状态。生命周期场景会实际 reap 旧任务、在相同 slot 启动新 generation、让新任务退出，再检查页和 I/O 登记都已退休；只检查第一次退出不足以认领资源生命周期完整。

任务初始 workspace 至少占一页，额外分配复用同一预算池。固定内核栈总计 524288 字节，已包含在启动时排除的内核映像/BSS 保留区；不把它重复报告为 FramePool 空闲。真实运行中 Jetsam 场景确认 victim 先运行、随后停止且不再进展，页回到全局池；高优先级任务正常退出后仅剩 supervisor 和 idle 两页，free=254。简单原语试验另验 8 页池的 reserve=2、quota=3、6 页回收及复用清零。

实时契约还要求调用者给出可成立的 WCET 和最大阻塞值；锁内不能无限睡眠或运行未界定成本的驱动。B 计的是继承执行 tick，整个未完成周期仍受绝对截止期约束。当前后端实现并强制执行契约、拒绝或停止违约任务；没有通过测试推导生产硬件的必达截止期证明。

## 验收记录

策略单测验证确定性状态机；裸机 QEMU 验证真实 IRQ、非让出任务、实际物理页和设备端口；Linux 来宾验证宿主运行时及相同共享策略的原生执行。三者分别报告，不把交叉编译当作来宾执行，不把任意编译失败或超时当作必要性反例。

裸机 10 个场景已全部通过：preemption、realtime、inheritance、wheel、memory、io、io_global、memory_lifecycle、realtime_inheritance、io_failure。磁盘验收另在宿主逐字节回读：正常写入仅影响指定扇区；blkdebug 的 pwritev 注入确实使设备报错，端口进度与授权费用均为 512 字节、失败磁盘保持全零、即时免费重试被拒绝。

21 个必要性负对照均先成功编译，再命中指定业务断言：15 个硬件接线反例和 6 个策略反例。覆盖 IRQ 切换、实时预算、捐赠、计时轮、物理配额/保留/停止证明/清零/生命周期/槽位复用、任务及全局 I/O 预算、失败传输进度，以及四种跨实例凭证和 C/B 分账及阻塞停止门；编译失败和超时均不计通过。

2026-11-29 最终冻结验收：

| 验收入口 | 实测终态 |
|---|---|
| 共享策略独立单测 | 37 通过、0 失败、0 忽略 |
| Windows 受影响范围回归 | 13 组、153 个唯一测试身份，153/0/0；严格全目标 Clippy、默认构建均 exit0 |
| Linux 原生 VM 回归 | 相同 13 组及 153 个测试身份，153/0/0；Linux 全目标严格 Clippy 和六份 ELF 构建通过 |
| 裸机 QEMU | 10/10 场景通过，均为预期 exit33 |
| 必要性负对照 | 21/21；15 个硬件接线反例 exit35、6 个策略反例 exit101，均先成功编译再命中业务断言 |

源码冻结 SHA-256：1101d597a9dfbe886118b0758ef81e7f54f2b0324fbc3ed1ae6ec5b876027dd0（290 份文件）。

正式回执绑定 290 份源码的原始字节摘要，并附逐文件 LF 摘要以核对 Git blob；回执经过重新导入和序列化往返验证。两平台的 153 个测试身份完全相同，不把跨平台执行或策略专项重复相加成不同测试覆盖。Linux 来宾内重新核验六份 ELF 摘要，整批只有一个 boot_id；关机 exit0、基础镜像未变。最后 CLI 组来宾实跑 848.84 秒、含 SSH 851.203 秒。

Linux 复验修订：前一完整回合曾在嵌套作业/管道/FD 取消用例的 30 秒 ready 会合处超时。保留夹具显示 ready 文件后来实际出现；原用例在原 30 秒断言下单独复验 1/0/0（来宾 16.29 秒），随后本轮标准完整回归 153/0/0。未更改源码或超时门；该观察不能单独证明超时完全由环境引起，也不将单例通过替代整批结果。

本次完成范围是上述单核后端及两平台受影响回归；用户态隔离、SMP、FPU/SIMD、完整 Shell 内核移植及生产硬实时认证仍受本页声明边界约束。最终证据以本页和[正式回执](task-runtime-kernel-acceptance-2026-11-29.json)为准。

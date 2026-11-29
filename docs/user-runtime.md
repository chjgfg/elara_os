# 用户程序运行与系统调用能力账本

## 状态与归属

2026-11-29，扩展基线 fc19bf71c65461adac96a9209669f1aefeecc7d3，分支 codex/user-runtime-complete。用户授权直接落盘、一个模块一个目录，验收后合 main 并同步双远端。本文件为能力单一账本，入口 [mod.rs](../src/user_runtime/mod.rs)；unsafe 仅在独立 baremetal crate，根库保持 forbid(unsafe_code)。

本轮为有界 x86-64 Elara 用户环境 V2，八阶段最终同源验收已完成；[V2正式回执](user-runtime-extensions-acceptance-2026-11-29.json)写后重导入逐值等价。[旧V1回执](user-runtime-acceptance-2026-11-29.json)原样保留，只证明旧 BSP 静态快照。“系统调用 ABI 与程序装载”是本模块的子范围；本模块还负责进程生命周期、上下文、异常隔离和资源权限，不另建重复模块。

| 能力 | 实际实现与入口 |
|---|---|
| 统一权威 | [process.rs](../src/user_runtime/process.rs)：同一 Runtime/Scheduler/MemoryManager/PhysicalMemory/IoShaper，无旁路运行时或页池 |
| ELF/动态链接 | [elf.rs](../src/user_runtime/elf.rs)、[dynamic.rs](../src/user_runtime/dynamic.rs)、[linker.rs](../src/user_runtime/linker.rs)：ET_EXEC/ET_DYN、四库传递依赖 BFS、SysV hash/RELA、强弱/local/hidden/internal/protected；完整重定位先验再分配；RW装入后封 W^X/RELRO |
| TLS | Variant II 静态 TLS、模块 DTV、FS.base；fork/COW隔离、exec重置；heap不能破坏装载器TLS |
| 进程与exec | [program.rs](../src/user_runtime/program.rs)：完整copy-in、明确继承spawn、COW fork、父子wait/孤儿回收；exec完整staging→停止staging→切离CR3→全核非活动/pin门→交换owner→stopped proof销毁旧镜像；保留PID/TaskKey/预算/父子关系、只关cloexec |
| 文件服务 | [services.rs](../src/user_runtime/services.rs)、[file_calls.rs](../src/user_runtime/file_calls.rs)：不可Clone的ServiceKey绑定实例；owned capability/dup共享offset，退出延迟释放，原服务才可清理 |
| 宿主接线 | [host.rs](../src/user_runtime/host.rs)：复用DataRoot::open_file_as/load_executable_as/OpenFile和Account，真实授权读写，拒绝setid，不回退ambient路径，不将ELF当宿主进程执行 |
| 裸机磁盘 | [archive.rs](../src/user_runtime/archive.rs)：ATA磁盘1MiB..2MiB只读USTAR，与盘头swap不重叠；检查checksum/路径/type/extent/重复/setid，拒绝链接；接open/read/seek/length和executable_set |
| SMP上下文 | [context.S](../src/user_runtime/baremetal/context.S)、[cpu.rs](../src/user_runtime/baremetal/cpu.rs)：双核真实Ring3，逐CPU GDT/TSS.rsp0/trap/idle栈、IRQ/IPI迁移；15GPR/RIP/RSP/RFLAGS、x87/SSE及能力分支AVX/YMM |
| 回收与OOM | stop→全CPU detach→CR3非活动/TLB ACK→StoppedTask→destroy；Active/Busy/Pinned延后；FaultAction显式区分Resolved/RetryAfterStop/Rejected，平台reschedule后重试fault指令 |
| 拷贝与预算 | [syscall.rs](../src/user_runtime/syscall.rs)：整个地址/VMA预检、fault/pin后I/O、结束unpin；同一全局/任务桶，失败/短写保留完整授权成本和外部进度 |
| SDK/Shell | [elara.h](../src/user_runtime/sdk/elara.h)、[runtime.c](../src/user_runtime/sdk/runtime.c)、[shell.c](../src/user_runtime/apps/shell.c)：C启动、22个int80 wrapper、短写/TLS运行库；Ring3 help/echo/cat/run/exec/exit、有界引号转义，明确继承UART能力 |

共享策略最多16 CPU current slot，本轮硬件实测2 CPU/2 NUMA/64MiB，不把容量当规模验收。Runtime同一锁串行，TLB IPI无需该锁。trap栈按CPU分配，避免迁移后两个CPU重叠使用旧任务栈；内核trap不可抢占，无生产WCET/硬实时延迟认证。

## ABI v2

int0x80：rax调用号，rdi/rsi/rdx参数，rax返回；负值仅errno。IF=1、IOPL=0，FS.base独立保存，内核Rust使用FS.base=0与清洁FPU。CPUID/XCR0显式分支x87/SSE或AVX，其他扩展禁用。正常入口为ELF entry与初始栈。

| 号 | 调用 | 契约 |
|---|---|---|
| 0/1 | read/write | capability、用户地址、长度0..256；实际字节/EOF/errno，短传输保留进度 |
| 2 | exit | i32状态位模式，停止切换 |
| 3 | wait | 直接子PID，阻塞至可完成回收，一次消费tagged status |
| 4 | ticks | 单调PIT tick（约100Hz），非UTC |
| 5 | map | 对齐heap地址、1..256页，匿名RW |
| 6/7 | unmap/protect | heap VMA起址，撤整个VMA或0=R/1=RW，不授执行权 |
| 8/9/10 | close/yield/getpid | 本进程能力失效/主动切换/当前PID |
| 11 | open | 路径地址、字节数、flags，返回capability |
| 12 | seek | capability、i64 offset、0=Start/1=Current/2=End，共享新位置 |
| 13/14/15 | length/truncate/sync | capability；truncate另传长度且须可写；不支持操作显式错误 |
| 16 | dup | capability、cloexec=0/1、0，新token共享offset |
| 17/18 | spawn/exec | 64字节请求地址、64、0；spawn返回子PID，exec成功替换不返回旧程序 |
| 19 | fork | 父返回子PID，子返回0；复制中断后GPR/FPU |
| 20/21 | set_tls/getcpu | 0清空或用户可读映射的FS.base / 当前CPU索引 |

spawn/exec请求是八个LE u64：path ptr/len、argv ptr/count、env ptr/count、handles ptr/count；字符串向量项为ptr/len。全部copy-in后才有外部效果。argv+env≤32、内容≤3072字节（单页初始栈的指针/auxv/终止符仍可能先到上限），句柄≤8且无重复。spawn只继承显式能力、fork全部继承、exec只关cloexec，exec请求handles count须为0。

open flags：READ1/WRITE2/CREATE4/EXCLUSIVE8/TRUNCATE16/APPEND32/CLOEXEC64；拒绝未知位、无读写、无WRITE却修改、EXCLUSIVE无CREATE及TRUNCATE+APPEND。路径为长度<256的绝对UTF-8，拒绝NUL、反斜杠、控制字符、空分量及 .、..。

wait高32位tag0=exit原i32位模式，tag1=fault vector，tag2=stop（0Exited/1Cancelled/2BudgetExceeded/3BlockingExceeded/4DeadlineMiss/5OutOfMemory）。exit(-10)不冒充NoChild=-10；Rust Exit另保留故障地址/error，errno数值以syscall.rs枚举为准。

## 容量与边界

- 最多16进程，每进程8能力；每ELF≤32程序头/8非空LOAD。装载/继承失败回滚页/空间/调度/I/O/服务引用。
- 用户窗口0x40000000..0x40800000，镜像低于0x40600000；ET_DYN主bias=0x40000000，依赖按1MiB递增且仍校验重叠。4页栈及下guard；初始栈顶部一页含argc/argv/envp/AT_PAGESZ/AT_ENTRY/AT_NULL。
- 路径装载每映像≤16KiB、四库、整组≤81920字节；读取前从同一桶预留整组上限，失败不退授权额度。默认全局每tick/burst=1048576字节、每进程81920字节；元数据收费，超限Again。
- SysV符号≤256、每类RELA≤256，支持NONE/64/PC32/GLOB_DAT/JUMP_SLOT/RELATIVE/32/32S/DTPMOD64/DTPOFF64/TPOFF64。TLS模板合计≤一页、align≤一页，TCB/DTV另占一页。
- 未支持PT_INTERP、GNU-only hash、版本符号、IFUNC、构造析构、lazy/dlopen，遇到即拒绝；不是Linux/POSIX兼容。
- HostFiles接可写DataRoot；裸机USTAR只读，拒绝写/截断，不冒充通用可写裸机VFS/驱动。宿主Shell独立；Ring3 Shell没有pipeline/重定向/job-control。
- OOM stop/offcpu/CR3 ACK/retry有确定性共享守卫，尚无Ring3真实耗尽物理内存的端到端硬件证明。IPC/信号/通用驱动属相邻模块。
- #XM(mode13)/#AC(mode15)入口已安装，当前TCG未真实投递，保留UNVERIFIED、不计通过；其他已验异常核对真实vector/error。

## 冻结验收

2026-11-29，八阶段绑定同一份361文件快照，SHA-256：`811036360631fb55efa0b198303f9433250e88a053f958c740c79e2204bb6b38`。全部测试0失败、0忽略；两项未投递异常明确列为UNVERIFIED，不计通过。

| 实跑入口/范围 | 冻结结果 |
|---|---|
| policy / no_std | 142项通过；独立no_std编译及-D warnings通过 |
| windows三组lib | 用户运行56 + 内存58 + 调度51 = 165项通过；全目标严格Clippy及默认build通过 |
| Windows宿主集成 | fd_cli 5 + execution_cli 26 + task_runtime 6 = 37项通过，不混算为Linux证据 |
| linux-build / linux | Linux严格全目标Clippy、交叉构建与来宾ELF哈希一致；165项逐项同身份同序，单boot_id、正常关机exit0、基础镜像未变 |
| baremetal / AVX | 13场景、exit33；115 ticks、110 switches、18 faults、free12597；双核IRQs [30,29]、迁移3 |
| baremetal-sse / SSE回退 | 13场景、exit33；120 ticks、116 switches、18 faults、free12597；双核IRQs [32,30]、迁移3 |
| negative | 29项：23共享策略 + 6真实硬件；每个副本先编译成功，再命中指定断言 |

29项摘门只改target副本，编译错误、意外unwrap、超时、漏测不计通过。AVX与SSE显式能力分支均实跑；两次只读启动卷内容不变。Linux boot_id为`f3f40810-ccd3-4be5-8fb8-b1b333a42795`，回执保留命令、输出、ELF/镜像摘要和完整文件清单。

[V2正式JSON](user-runtime-extensions-acceptance-2026-11-29.json)：875937字节，SHA-256 `3077e790b0aa55d61f0a4416d37e3b42814ddf94eb5f2c3e74ceb680f7506c18`。旧V1回执不修改、不用于新快照背书。

## 复现与修订

[验收入口](../tools/user_runtime/acceptance.py)，中间产物只在target/user-runtime；复用target/platform-tools的QEMU/Zig/Linux VM kit。Linux核对来宾ELF、单boot_id、正常关机和基础镜像不变。

~~~powershell
python -X utf8 -u tools/user_runtime/acceptance.py policy
python -X utf8 -u tools/user_runtime/acceptance.py windows
python -X utf8 -u tools/user_runtime/acceptance.py build-kernel
python -X utf8 -u tools/user_runtime/acceptance.py baremetal
python -X utf8 -u tools/user_runtime/acceptance.py baremetal-sse
python -X utf8 -u tools/user_runtime/acceptance.py linux-build
python -X utf8 -u tools/user_runtime/acceptance.py linux
python -X utf8 -u tools/user_runtime/acceptance.py negative
python -X utf8 -u tools/user_runtime/acceptance.py report
~~~

UART使用127.0.0.1临时TCP字符设备，观察提示符后发命令并核对hello shell/磁盘正文/NotFound/子状态47。退出连接reset仍须完整场景和QEMU exit33，不单独计通过。

修订：旧V1“仅BSP/无动态链接TLS/open/exec”由本轮取代，旧回执仅作历史。迁移竞态改逐CPU trap栈；protected外部导出先隔离复现失败再补hidden/internal对照；服务身份反例初误中夹具unwrap，改两个实例同object ID后直接断言。OOM夹具原把映射自有pin当外部DMA pin，读destroy契约后改用remote-active CR3/ACK门，未改阈值。旧快照不为新代码背书。旧VM种子未挂载问题沿用已修正virtio只读cidata/hostname门，失败痕迹留target，不计本轮通过。

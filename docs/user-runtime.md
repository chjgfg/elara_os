# 用户程序运行与系统调用能力账本

2026-12-07 服务监督集成验收：真实 Ring3 init 经受保护适配层复用本 Runtime 的进程、文件、信号、IPC、计时及停止回收门；服务配置、依赖、实例代际、重启、后代清退、资源成本和本轮验收状态统一见[服务管理唯一账本](service-manager.md)。本页历史回执不自动背书该扩展；Windows、Linux、SSE、AVX 的实际覆盖及未覆盖场景以服务管理账本和同源正式回执为准。

设备平台扩展（2026-11-30，32阶段同源验收通过）：新增[异步设备完成](../src/user_runtime/async_io.rs)，复用原Runtime/TaskKey/IoShaper/地址空间与能力门；真实IRQ后唤醒，取消/退出保留设备DMA归属，完成时重新授权和短期pin copyout。INTx/MSI-X/VT-d及AVX/SSE证据由[设备账本](device-model.md#当前平台扩展状态2026-11-30)及[本轮正式回执](device-platform-acceptance-2026-11-30.json)统一管理；本页历史九阶段不自动背书该新源码。

网络共享I/O与DMA增量（2026-11-30）：[io_service.rs](../src/user_runtime/io_service.rs)以原Pid/主TaskKey标识可信接口worker，直接复用原IoShaper/Scheduler；dma_memory只借出同一MemoryManager的sealed受限门。独立BSP的真实VirtIO共6页pin、ARP/UDP、额度拒绝、退出/取消保留及reset后归还已接线。能力与费用唯一权威为[网络账本](network.md#原-runtime-内存池中的真实-nicdma)和[DMA正式回执](network-dma-acceptance-2026-11-30.json)；本轮515项含原接线12和DMA5，37次启动含原31次和新增2正例/4硬件摘门。[435/12/9的共享I/O历史回执](network-runtime-acceptance-2026-11-30.json)保持冻结。该DMA历史增量不涵盖用户socket ABI、每socket权限/归属、统一协议睡眠/唤醒、退出协议队列清退或网络SMP；统一用户IRQ基础另见下段，本页历史用户回执不自动背书扩展。

统一网络IRQ基础（2026-11-30）：实际35..47和96..103向量进入原上下文保护，PIC掩码覆盖所有来源并保留timer，消息确认按确切slot。原双核用户内核完整场景与原始Ethernet/块设备共存、AVX/SSE、首启/重启和DMA回收见[网络唯一账本](network.md#统一用户内核的多来源-irq-与原始帧共存)与[本轮回执](network-unified-irq-acceptance-2026-11-30.json)；该IRQ历史只覆盖原始帧，后续connected UDP4 ABI见下段，不把Socketpair当外部网络。

Ring3网络能力增量（2026-11-30）：Elara syscall 49提供固定peer的connected UDP4，沿用原能力表、用户拷贝/pin、TaskKey共享I/O、阻塞/interrupt/restart、dup/fork/spawn/exec及退出清退。真实双端程序包含fork→exec、CLOEXEC和最后引用回收，原统一IRQ/块设备/Shell链保留。实现、容量、费用与正式入口统一见[网络唯一账本](network.md#ring3-connected-udp4-能力与原-runtime-生命周期)及[Socket回执](network-socket-acceptance-2026-11-30.json)；TCP/UDP6、每wire Socket归属和公平服务仍待补，不外推为完整网络或Linux Socket兼容。

TCP4与监听增量（2026-12-01）：TCP4 connect、单被动流及shutdown已接入同一syscall49和原Network能力服务；本轮继续加入独立listener能力、共享端口、1..=4 backlog、accept FIFO和peer copyout。两条accepted stream在最后listener引用关闭后继续独立收发，准入仍经过原能力/用户写权限/pin/TaskKey预算及interrupt/restart身份门。实现、明确边界与当前正式验收状态统一见[网络唯一账本](network.md#tcp4-ring3-与共享监听端口2026-12-01)；旧UDP4段落和回执对应历史快照，该历史轮未交付TCP6/UDP6、wire费用归属与公平调度、外网连通和完整用户态NET；新增外网基础见下一段。

用户态NET基础增量（2026-12-02）：sdk/net/按DNS/HTTP/连接拆分，只走原syscall49。实际来宾百度收到200/2814字节、YouTube收到301及HTTPS Location；正式同源证据以网络账本链接的本轮JSON为准。实现、验收状态与剩余工作统一见[网络唯一账本](network.md#ring3-实际外网与用户态-net-基础2026-12-02)。TLS/HTTPS、完整NSS/配置服务及完整用户态NET仍未完成，本页历史complete仅指原既定范围。

## 状态与归属

2026-11-30，六项剩余能力已完成并通过九阶段同源验收，整个模块在本账本列明的Elara ABI、硬件规模与容量范围内为 **complete**。本轮开发分支为codex/user-runtime-completion，基线be67e55771ef1a0cfbbc233fc015c854ab22159c。内核线程、多线程exec、ELF版本符号与PT_INTERP的历史回执原样保留，只背书各自快照。用户授权直接落盘、一个模块一个目录，完成验收的里程碑按项目约定交付。本文件为能力单一账本，入口 [mod.rs](../src/user_runtime/mod.rs)；unsafe 仅在独立 baremetal crate，根库保持 forbid(unsafe_code)。

历史有界 x86-64 Elara 用户环境已完成 V3 能力及异常投递补验：可取消阻塞 I/O、显式重启、基础内存运行库、M:1 用户线程、可写持久数据卷、真实 Ring3 物理耗尽后的回收重试，以及 Bochs 上实际 #XM/#AC 的隔离与回收。默认双核与单核异常专项是同源、分别记录的两种启动模式；当前 TCG 未投递不能再等同于整个模块这两项均未验。下方补充回执记录新源码，历史 V3 九阶段及[旧V2回执](user-runtime-extensions-acceptance-2026-11-29.json)、[旧V1回执](user-runtime-acceptance-2026-11-29.json)原样保留，只证明各自快照。“系统调用 ABI 与程序装载”是本模块子范围；进程生命周期、上下文、异常隔离和资源权限仍归本模块，不另建重复模块，也不外推为完整 Linux/POSIX 环境。

本轮交付清单：IFUNC、构造/析构、dlopen/dlsym/dlclose、Ring3 Shell管道/重定向/作业控制、通用进程信号与流式IPC，以及cwd/目录/文件命名空间。实现继续留在本模块，共用原Runtime、页池、IoShaper与文件系统授权；当前状态以本页“六项收口”章节为准。Elara自有ABI与明确容量边界不等同于Linux/glibc/POSIX全兼容。

| 能力 | 实际实现与入口 |
|---|---|
| 统一权威 | [process.rs](../src/user_runtime/process.rs)：同一 Runtime/Scheduler/MemoryManager/PhysicalMemory/IoShaper，无旁路运行时或页池 |
| ELF/动态链接 | [elf.rs](../src/user_runtime/elf.rs)、[dynamic.rs](../src/user_runtime/dynamic.rs)、[linker.rs](../src/user_runtime/linker.rs)：ET_EXEC/ET_DYN、四库传递依赖 BFS、SysV hash/RELA、强弱/local/hidden/internal/protected；完整重定位先验再分配；RW装入后封 W^X/RELRO |
| TLS | Variant II 静态 TLS、模块 DTV、FS.base；fork/COW隔离、exec重置；heap不能破坏装载器TLS |
| 解释器启动 | PT_INTERP/PHDR/auxv、真实入口交接；自包含ET_DYN/ET_EXEC、独立符号作用域；原actor/16KiB/80KiB门；见本页九阶段验收与[解释器守卫](../src/user_runtime/interpreter_tests.rs) |
| 版本符号 | [versions.rs](../src/user_runtime/versions.rs)：DT_VERSYM/VERDEF/VERNEED，名称与ELF hash精确匹配、默认/隐藏版本、指定依赖的强版本预检；[version_tests.rs](../src/user_runtime/version_tests.rs)覆盖格式/容量/弱引用/TLS/回滚；已通过本页九阶段同源验收 |
| 进程与exec | [program.rs](../src/user_runtime/program.rs)负责请求完整copy-in与明确继承spawn；[exec.rs](../src/user_runtime/exec.rs)负责替换：先装载/preflight，再冻结兄弟→全部current切离→全核CR3非活动/pin门→交换owner并销毁旧镜像；保留PID、调用TaskKey/Tid、原预算/父子关系，只关cloexec。fork复用COW，wait/孤儿回收由原生命周期处理 |
| 文件服务 | [services.rs](../src/user_runtime/services.rs)、[file_calls.rs](../src/user_runtime/file_calls.rs)：不可Clone的ServiceKey绑定实例；owned capability/dup共享offset，退出延迟释放，原服务才可清理 |
| 宿主接线 | [host.rs](../src/user_runtime/host.rs)：复用DataRoot::open_file_as/load_executable_as/OpenFile和Account，真实授权读写，拒绝setid，不回退ambient路径，不将ELF当宿主进程执行 |
| 裸机磁盘 | [archive.rs](../src/user_runtime/archive.rs)、[journal.rs](../src/user_runtime/journal.rs)：1MiB..2MiB只读USTAR与2MiB起的独立/data双快照，均与盘头swap不重叠；启动文件检查checksum/路径/type/extent/重复/setid；数据卷支持create/read/write/seek/length/truncate/sync，禁止执行 |
| SMP上下文 | [context.S](../src/user_runtime/baremetal/context.S)、[cpu.rs](../src/user_runtime/baremetal/cpu.rs)：双核真实Ring3，逐CPU GDT/TSS.rsp0/trap/idle栈、IRQ/IPI迁移；15GPR/RIP/RSP/RFLAGS、x87/SSE及能力分支AVX/YMM |
| 回收与OOM | stop→全CPU detach→CR3非活动/TLB ACK→StoppedTask→destroy；Active/Busy/Pinned延后；FaultAction显式区分Resolved/RetryAfterStop/Rejected，平台reschedule后重试fault指令 |
| 拷贝与预算 | [syscall.rs](../src/user_runtime/syscall.rs)：整个地址/VMA预检、fault/pin后I/O、结束unpin；同一全局/任务桶，失败/短写保留完整授权成本和外部进度 |
| 等待与重启 | [blocking.rs](../src/user_runtime/blocking.rs)：无进度Again才阻塞，每tick至多重试一次，等待不保留用户pin；直接父进程取消；restart消费内核保存的原请求并重新校验权限/句柄/地址，部分完成不重放 |
| SDK/Shell | [elara.h](../src/user_runtime/sdk/elara.h)、[runtime.c](../src/user_runtime/sdk/runtime.c)、[shell_pipeline.c](../src/user_runtime/apps/shell_pipeline.c)：C启动、49个int80调用、内存运行库；真实子进程管道/重定向/前后台作业、UART控制字符与目录命令 |
| 生命周期/动态装载 | [lifecycle.rs](../src/user_runtime/lifecycle.rs)、[dload.rs](../src/user_runtime/dload.rs)：Ring3 IFUNC、依赖后序构造/逆序析构、延后RELRO；有界独立RTLD_LOCAL组、dlsym、引用计数与卸载、TLS重开清零 |
| 信号/IPC | [signals.rs](../src/user_runtime/signals.rs)、[ipc.rs](../src/user_runtime/ipc.rs)：1..31进程信号、mask/pending/可信sigreturn、进程组/前台终端、waitpid停止/继续事件；pipe/socketpair、EOF/背压/SIGPIPE、能力继承 |
| 用户文件环境 | [environment.rs](../src/user_runtime/environment.rs)：cwd继承与规范路径，stat/readdir/mkdir/unlink/rmdir/rename；HostFiles复用DataRoot，裸机/data支持持久目录及原子子树rename |
| M:1用户线程 | [threads.c](../src/user_runtime/sdk/threads.c)、[thread.S](../src/user_runtime/sdk/thread.S)：M:1合作式create/join/cancel/yield，独立栈/TLS、x87/SSE和显式能力分支AVX；代际单调ID、容量门和join依赖环检测；fork子进程仅保留调用线程 |

内核线程实现位于 [threads.rs](../src/user_runtime/threads.rs)，测试位于 [thread_tests.rs](../src/user_runtime/thread_tests.rs)，真实夹具为 [kthreads.c](../src/user_runtime/apps/kthreads.c)。独立 TaskKey/Tid、寄存器/栈/TLS、阻塞与恢复状态；同进程共享地址空间、能力表、页额度与原 I/O 桶。原上下文退出后，唯一 EDF reservation 仍有效，双 CPU 的实际执行均扣同一 C 预算，继承阻塞仍扣 B；StoppedTask 回收凭证必须覆盖所有成员。跨核停止后迟到的非 IRQ trap 通过 TrapDisposition::Reschedule 只切离，不再处理用户 I/O/缺页或改写已发布的退出状态。

共享策略最多16 CPU current slot，本轮硬件实测2 CPU/2 NUMA/20MiB，不把容量当规模验收。Runtime同一锁串行，TLB IPI无需该锁。trap栈按CPU分配，避免迁移后两个CPU重叠使用旧任务栈；内核trap不可抢占，无生产WCET/硬实时延迟认证。

## 六项收口（2026-11-30）

九阶段同源最终验收已全部通过。[正式JSON回执](user-runtime-completion-acceptance-2026-11-30.json)为1207768字节，SHA-256 62e91094ecc5b6f5a8fbaa88b27ea703b55fc51d3e2415168c4e36ab411d93fa；绑定404份源码/测试/构建/工具，原始字节摘要为 9f321a3ef25fdcb2eb57c115bf53ddc4e48d68914f2ead0391a3621629ace073。JSON重新导入及完整对象往返相等，九阶段逐项比对同一源码清单。

| 阶段/命令 | 本轮实测结果 |
|---|---|
| policy | 229 passed / 0 failed / 0 ignored；独立no_std编译通过 |
| windows | user_runtime 140、memory 58、task_runtime 56，共254/0/0；严格全目标Clippy及默认build通过 |
| Windows宿主集成 | fd_cli 5、execution_cli 26、task_runtime 6，共37/0/0，独立于双平台库测试计数 |
| build-kernel / toolchain | 内核及夹具严格编译/Clippy通过；真实GNU_IFUNC、INIT/FINI_ARRAY、TLS初始化+BSS及RELRO门通过 |
| baremetal / baremetal-sse | 同一内核镜像，AVX和SSE各初启、持久盘重启，每次19场景；2 CPU / 2 NUMA / 20MiB；每次均消费Ctrl-Z和Ctrl-C |
| linux-build / linux | 严格全目标Clippy、真实Linux ELF构建；140+58+56=254/0/0，254个测试身份与Windows同名同序；单boot_id、正常关机exit0、基础盘不变 |
| negative | 11项策略摘门均编译成功，精确命中单个业务断言；1项真实Ring3信号SIMD恢复摘门初启及重启均status=115，合计12项 |

正向四次硬件运行均包含IFUNC_CONSTRUCTOR_RING3_OK、两次DLCLOSE_FINI_RING3_OK、DLOPEN_DLSYM_TLS_REOPEN_RING3_OK、SIGNAL_MASK_HANDLER_SIGRETURN_RING3_OK、SOCKETPAIR_BIDIRECTIONAL_EOF_RING3_OK和逆序PROGRAM_FINI_2/PROGRAM_FINI_1，completion退出79；Shell实际跑通三段管道、输入/覆盖/追加重定向、目录rename和停止/后台继续/前台中断。SIMD摘门副本保留GPR/FS而不恢复FPU，必须缺失信号成功标记且退出115；QEMU退出33本身不作为业务通过依据。

验收修订：最终冻结前先真实复现并修复dlclose部分卸载未保存进度，以及SDK同入口无法恢复最终提交的两条失败通道；两条必要性对照各自钉住。本轮早期源码变化后的Windows结果按source changed拒绝，未挪入当前回执。8份历史JSON原始bytes保持不变；旧#XM/#AC、ATA-delay和此前负对照仍仅背书各自快照，不混算为本轮重跑。

复现入口为[completion.py](../tools/user_runtime/completion.py)：python -X utf8 -B -u tools/user_runtime/completion.py PHASE。依次运行policy、windows、build-kernel、toolchain、baremetal、baremetal-sse、linux-build、linux、negative，最后report。所有编译副本、磁盘与中间JSON均在target/user-runtime-completion/；report只有全部同源阶段通过后才生成正式JSON，已有相同回执只核验、不重写。

### IFUNC、构造析构与动态组

GNU_IFUNC与R_X86_64_IRELATIVE生成内核可信Fixup游标；SDK返回Ring3调用resolver，再将结果交回内核。结果须落在可执行映射，目标及addend预检仍走原重定位门；所有IFUNC提交后才封RELRO。回调地址来自原已授权ELF；不在内核锁内执行用户函数。依赖构造按后序，主程序PREINIT最先，INIT先于INIT_ARRAY；FINI_ARRAY逆序、FINI随后，依赖析构逆构造次序。每阶段游标一次消费；强制退出/信号终止不承诺正常析构。

dlopen只支持每进程一个独立RTLD_NOW|RTLD_LOCAL组，包含一个DSO及最多四个传递依赖；不从主程序或其他组隐式补符号，不提供RTLD_GLOBAL、lazy或任意组间依赖。相同规范路径再次打开增加引用，最后关闭先执行用户析构再卸载，逐段保存成功卸载进度；若pin导致Busy，解除pin后可从同一SDK关闭入口继续提交，不重跑析构；析构尚未完成的递归关闭仍返回Busy。DSO ID跨Runtime/卸载重用均拒绝；dlsym按强弱/visibility/默认版本及TLS规则查询，IFUNC返回需对应发起线程请求。用户须停止使用已关闭对象中的函数/数据，不能依赖卸载后指针有效。

组窗口0x40620000..0x40720000。装载前确认无任何既有映射，失败不会误删调用者匿名页；组存活时map/unmap/protect不能修改该窗口。SDK推荐堆入口至少0x40720000。dlopen/dlclose要求一个内核执行上下文，组存活时拒绝新增内核线程；SDK还拒绝存在其他M:1活跃线程；构造/析构期间不支持递归装卸。初始六个TLS模块保留，动态组使用7..11号DTV；总TLS模板仍限一页，重开清零BSS，M:1线程复制全部11个模块，dlsym按当前FS.base返回私有TLS地址。

真实夹具[life_library.c](../src/user_runtime/apps/life_library.c)、[plugin.c](../src/user_runtime/apps/plugin.c)及[completion.c](../src/user_runtime/apps/completion.c)验证依赖构造先于主构造、GNU_IFUNC实际调用、两轮打开/引用/关闭/重开、TLS初始化/BSS清零/M:1隔离及逆序析构。ELF检查要求真实INIT/FINI_ARRAY与GNU_IFUNC；life_state使用volatile防止优化器把构造过程折叠为静态初值。

### 进程信号、IPC与Ring3 Shell

1..31信号按进程合并待决位；SIGKILL/SIGSTOP不可捕获或屏蔽，同会话检查先于投递。支持默认/忽略/可执行用户handler、mask/pending、STOP/CONT与SIGCHLD。每进程最多一个活跃handler，内核按TaskKey+SpaceId保存全部GPR、FS和FXSAVE/XSAVE状态；sigreturn只恢复可信上下文，不能提交用户伪造ucontext。活跃handler期间fork返回Busy，避免把不可复制的可信返回帧继承到子进程。处理函数会中断阻塞请求，调用者可显式restart；不是实时信号队列或完整POSIX信号线程模型。信号致死走原整组停止和off-CPU回收。

pipe和全双工socketpair各方向512字节，全Runtime共八对；读空有writer则Again，无writer则EOF；写满背压，短请求原子写入，断读端返回BrokenPipe并按SIGPIPE disposition处理。端点保存在原能力表，dup/fork/exec/退出共同计引用，不转发内部ID到外部设备服务。传输及元数据走原I/O预算；没有网络、共享内存或System V IPC冒充此流式实现。

Shell原生支持三段并发管道、<、>、>>、末尾&、引号/转义、jobs/fg/bg/wait/kill。前台组接Ctrl-C/Ctrl-Z，后台读终端触发SIGTTIN；waitpid只有所有CPU切离后报告停止，停止/继续事件各消费一次。每Shell八作业、每段16参数、命令载荷511字节（终止缓冲512字节）；状态性cd与目录命令在Shell执行，管道/重定向中的命令在子进程执行。没有变量展开、通配符、命令替换或完整POSIX语法。

2026-11-30的Shell分支将原生C词法/解析替换为[共享无分配Rust parser](../src/script/contract/mod.rs)，宿主common-v1也直接使用其AST。默认ring3-v1保留原生能力；原Shell中 `run /bin/shell --common` 进入共同子集，新增true/false/status及0..255退出状态、保留管道末阶段实际状态。共同子集之外的美元展开、FD/heredoc/分组等整体拒绝，不悄悄按字面参数执行。入口、双端fixture及最新实测统一见[Shell账本](shell-improvements.md)，不改写下方历史硬件回执。内核新增最多16层LIFO终端归还票据，交出前台的原调用者只能按序取回自己的原组；后台/跨会话抢占仍拒绝，owner覆盖与退出失效规则受测试约束。

Ring3的ELARA_STDERR继承显式授权句柄，缺省沿用初始stdout；stdout重定向保留原stderr，不等于完整POSIX描述符ABI。[基础编辑器](../src/user_runtime/apps/shell_editor.h)支持4条内存历史、UTF-8边界移动/删除、Home/End、Ctrl-A/E/U/K及唯一内建命令Tab补全；敏感词过滤不保证识别所有秘密，不持久化历史。串口不自动重绘回显，不等于完整终端UI。native在511字节总量内续读不完整语法，common仍限制单物理命令；EOF与exit都取消并join当前Shell作业。此轮不外推为任意宿主脚本等价。

### 用户文件与持久目录

SDK先经namespace规范化绝对/相对UTF-8路径，支持点与父目录且不越过根；内核open/launch仍只接受规范绝对路径。cwd随fork/spawn继承、exec保留；rename成功后原子更新所有受影响cwd，活进程cwd及其祖先不得rmdir。stat输出24字节，readdir输出272字节；所有copyout预检并pin后才进入外部文件服务，失败解pin。

宿主namespace复用DataRoot按Account授权的目录/文件接口，不创建另一套权限。裸机USTAR仍只读，/data总共八个条目（文件和目录合计），每文件最多4096字节；目录为空才能删除，子树rename一个双bank事务提交。ELARAD04支持目录，接受ELARAD03旧文件卷并在下一次提交升级，拒绝旧格式目录标记。保留payload→flush→header→flush、失败隔离与Previous恢复类型，两个150处故障矩阵分别验证文件写入与子树rename只能恢复完整旧/新状态。不是通用磁盘VFS、多用户持久ACL或符号链接实现。

## PT_INTERP解释器启动（2026-11-29，complete）

实现集中在[elf.rs](../src/user_runtime/elf.rs)、[linker.rs](../src/user_runtime/linker.rs)及原HostFiles/BootArchive服务。PT_INTERP必须唯一、先于LOAD，路径为末尾单NUL的绝对UTF-8命名空间路径。PHDR从真实file-backed LOAD的文件偏移推导；显式PT_PHDR必须与真实表一致。只给解释器启动要求已映射主程序头，不向旧直接启动ELF强加该要求。

CPU实际先进入解释器入口。初始栈保留原argc/argv/envp及16字节对齐，提供AT_PHDR=3、AT_PHENT=4（56字节）、AT_PHNUM=5、AT_PAGESZ=6、AT_BASE=7、AT_ENTRY=9（主程序入口），以AT_NULL终止。AT_BASE是解释器load bias：ET_DYN固定偏移0x40500000，合法且无冲突的ET_EXEC为0。PT_INTERP/PT_PHDR结构与顺序参考本轮实际取得正文的[gABI程序头规范](https://gabi.xinuos.com/elf/07-pheader.html)；禁止嵌套解释器及解释器DT_NEEDED是Elara的有界策略。

这是Elara自有ABI的内核eager链接与解释器协作启动。内核仍预先解析/重定位主程序及最多四库，建立静态TLS，再封W^X/RELRO；解释器自包含，符号作用域与应用隔离，不能互相满足缺失导出。不能运行Linux/glibc ld.so，不支持解释器自行扩展依赖或lazy绑定；该历史里程碑尚无dlopen，本轮独立动态组见六项收口。AT_ELARA_LINKER=0x60000001是自有协作字段，内核初值1表示已eager链接，夹具解释器核对PHDR后写2；内核不以用户可写的确认值授予权限。

主程序、库、解释器均由原服务按同一actor授权加载；缺失或路径不匹配、未声明快照、setid、无执行权、重叠、额度不足或后端失败均拒绝，失败回滚原资源。每镜像16 KiB、四库及整组80 KiB上限不变，解释器也扣同一总限。spawn_path在读取前仍向原IoShaper预留整组上限；默认单镜像服务不能凭空取得解释器查找权限。原始显式spawn_set同样校验镜像/总字节门。

主程序、四库和解释器最多六个独立TLS模块。SDK的[elara.h](../src/user_runtime/sdk/elara.h)、[runtime.c](../src/user_runtime/sdk/runtime.c)、[threads.c](../src/user_runtime/sdk/threads.c)在该历史里程碑同步使用EL_TLS_MODULES=6，动态TLS查找与M:1线程DTV复制都覆盖第六项；本轮已统一扩展到11项以纳入动态组。真实[interpreter.c](../src/user_runtime/apps/interpreter.c)/[interpreter.S](../src/user_runtime/apps/interpreter.S)先检查启动表、自己的TLS/重定位，再恢复原RSP交接主程序；[extra.c](../src/user_runtime/apps/extra.c)生成两个真实TLS库，使解释器确为第六模块。[linked.c](../src/user_runtime/apps/linked.c)的专用编译模式验证第六TLS的线程私有复制、fork、再次exec重新进解释器及RELRO故障，普通linked模式仍保留原测试。

复现入口为[interpreter.py](../tools/user_runtime/interpreter.py)：python -X utf8 -B -u tools/user_runtime/interpreter.py <phase>。依次执行policy、windows、build-kernel、baremetal、baremetal-sse、linux-build、linux、negative，最后report；build-kernel另生成独立toolchain阶段。构建与实验中间产物仅保存在target/user-runtime-interpreter/，正式回执位于docs/。Zig freestanding驱动实际没有传入dynamic-linker，夹具因此由Zig生成对象、已安装Rust LLD直接链接并独立读取真实PT_INTERP，不修改成品ELF伪造解释器头。直接LLD一次无诊断堆错误后使用--threads=1，未修改机器配置；不将该观察外推为已定位LLVM根因。

本里程碑已通过九阶段同源验收，[正式JSON回执](user-runtime-interpreter-acceptance-2026-11-29.json)绑定389份源码/测试/工具，原始源码摘要为63cef4a1e3b696b752f369d937a9d3beb05cf8add90c9f01aea51268e44d7df9。本次Windows工作区原始回执1000094字节，SHA-256为85f8c6d57d594830a77bac73b0c6f05e8e2799e9214d3ab96379e95ddf45e0fc；重新导入与完整对象往返相等，Git交付另外按仅CRLF转LF的规范内容核验。此前四模块夹具、旧快照Windows回合、历史宿主CLI/异常专项/ATA-delay及旧反例均不冒充本增量重跑。

| 验收项 | 本轮实际结果 |
|---|---|
| policy/no_std | 210 passed、0 failed、0 ignored；独立no_std编译成功 |
| Windows | user_runtime120 + memory58 + task_runtime56 = 234/0/0；全目标严格Clippy通过 |
| kernel-build | x86_64-unknown-none构建及严格Clippy通过 |
| toolchain | 真PT_INTERP；六ELF分别14656/4224/3904/2136/2720/2744字节；四库、独立TLS/RELRO |
| AVX硬件 | 双CPU/双NUMA/20MiB，初启与重启各19场景、exit33，解释器标记完整 |
| SSE硬件 | 同一内核的显式SSE能力路径，初启与重启各19场景、exit33 |
| Linux-build | 严格全目标Clippy及真实Linux ELF构建通过 |
| Linux VM | 234/0/0，与Windows测试身份同名同序；来宾ELF摘要匹配、单boot_id、正常关机exit0、基础镜像不变 |
| 必要性对照 | 7项策略严格编译后各0/1/0、exit101；3项硬件严格编译后exit35，分别命中第六TLS查询Fault、漏复制Code(86)、跳解释器Code(89) |

## ELF版本符号（2026-11-29，complete）

本轮入口为[versions.rs](../src/user_runtime/versions.rs)，通过既有[dynamic.rs](../src/user_runtime/dynamic.rs)与[linker.rs](../src/user_runtime/linker.rs)装载。每镜像最多32个定义/需求索引、64个辅助记录；链条偏移必须前进、对齐，记录计数与末项终止必须一致；解析时校验所有实际头/aux/versym占用span不重叠，支持LLD将多个头集中排列、辅助记录另放的合法布局，不强求每组占用连续区间。所有元数据须落在已有file-backed LOAD。拒绝缺半个动态标签对、重复索引、未知版本结构/flags、无对应记录的索引、定义/需求所有权不符、坏hash及越界。索引0只在本镜像使用，索引1为未版本化；高位隐藏版本仅供显式版本请求。

强版本需求即使没有重定位也要在分配进程前校验指定DT_NEEDED库的定义，库快照仍来自原已授权服务和同一I/O预算。弱版本允许缺失，但不把强符号变成弱符号；未定义弱符号仍可归零。显式版本必须同时匹配名称和ELF hash，且保持原强弱/可见性/TLS规则；不回退到未版本化库，不把继承版本名当作精确版本定义。

真实夹具[library.c](../src/user_runtime/apps/library.c)用.symver分别导出library_step@ELARA_1与library_step@@ELARA_2，两者代码地址不同；[library-versions.ld](../src/user_runtime/apps/library-versions.ld)与[second-versions.ld](../src/user_runtime/apps/second-versions.ld)由工具链生成实际版本表。Ring3 [linked.c](../src/user_runtime/apps/linked.c)同时调用旧版/默认新版，并使用版本化数据、TLS与传递库；继续验证fork/IRQ/TLS和RELRO。

复现入口：[symbol_versions.py](../tools/user_runtime/symbol_versions.py)；命令为python -X utf8 -B -u tools/user_runtime/symbol_versions.py <phase>，phase依次为policy、windows、build-kernel、baremetal、baremetal-sse、linux-build、linux、negative，最后report。build-kernel另以独立文件偏移解析器核验真实ELF定义/需求/隐藏位及两个函数地址，生成独立toolchain阶段；所有临时构建/副本/VM保存在target/user-runtime-symbol-versions/。report拒绝覆盖已有正式回执，重跑阶段不会改写历史JSON。

本里程碑已通过九阶段同源验收，[正式JSON回执](user-runtime-symbol-versions-acceptance-2026-11-29.json)绑定384份源码/测试/工具，原始字节SHA-256为09b8de1e59752a4dee48ae19613d3364f4129f5aca89148f843158ceb21f3475。回执964187字节，SHA-256为e62e7213aad08be667f1da69cc5a8c0602f9cf6d8d3c16e258bc83d0f4eb1e05；写后重新导入并核对完整JSON对象往返相等。

| 验收项 | 本轮实际结果 |
|---|---|
| 共享策略 | 196 passed / 0 failed / 0 ignored；rustc -D warnings测试构建及独立no_std通过，含15项新增版本测试 |
| Windows | user_runtime 105、memory 58、task_runtime 56，共219/0/0；严格全目标Clippy通过 |
| Linux VM | 同三组219/0/0，测试身份及顺序与Windows逐项相同；严格全目标Clippy 51.562s通过，来宾ELF摘要核对一致 |
| 真实工具链 | 主镜像13920 B、两库3904 B/2136 B，均低于原16 KiB门；独立解析实际版本表、hidden/default、不同函数地址、数据/TLS及传递需求 |
| 默认双核AVX | 2 CPU/2 NUMA/20 MiB；初启37.047s、同盘重启32.453s，各18场景/exit33/free1262，新版本标记各一次 |
| 默认双核SSE | 相同配置；初启25.203s、同盘重启23.531s，各18场景/exit33/free1262，新版本标记各一次 |
| 必要性对照 | 8策略及1硬件，共9项；均先严格编译成功再命中指定断言；错误硬件版本选择以Code(92)而非期望47触发exit35 |

Linux boot_id为362a218f-5ba1-411a-b0bd-0c016bc6ad85，VM正常关机exit0，基础镜像不变。九项摘门分别覆盖精确版本、默认/隐藏、指定provider强需求、hash碰撞、DT_NEEDED授权、链终止、索引重复、记录重叠和真实机器版本选择；反例仅改target副本，超时或编译失败不计通过。本轮没有重跑Bochs异常专项、宿主CLI37项或全部旧摘门，旧回执仅背书各自原快照。

修订记录：首候选因新增诊断误用print宏而编译失败，改用既有machine::print；第二候选在真实LLD布局返回Bounds，改为实际span而非整组连续区间校验，并新增合法分离布局与alias摘门。最终同源码首次硬件曾在既有SMP迁移断言失败一次，未降低判据、未计通过；随后完整初启/重启四次均通过并观测到真实迁移，不宣称首遍全绿。

结构及指定provider版本检查参考2026-11-29实际读取的[glibc上游dl-version.c](https://github.com/bminor/glibc/blob/master/elf/dl-version.c)；Elara为有界自有ABI，明确拒绝glibc允许的未版本化兼容回退。LSB在线页返回挑战页，未作为已读规范引用。

## 多线程exec验收（2026-11-29，complete）

实现入口为[exec.rs](../src/user_runtime/exec.rs)，策略回归为[exec_tests.rs](../src/user_runtime/exec_tests.rs)，Ring3夹具为[exec_threads.c](../src/user_runtime/apps/exec_threads.c)，复现入口为[multithread_exec.py](../tools/user_runtime/multithread_exec.py)。先完成原ABI请求copy-in、执行授权、真实I/O扣费和新镜像装载，quota/pin预检失败不停止旧线程。超过一个未回收上下文时返回ExecOutcome::Pending；正在执行的调用者sleep，兄弟stop，迟到trap只能切离，不能重复提交或执行I/O。

Runtime锁内不等待远端CPU。dispatch在本CPU进入kernel CR3并detach后，检查所有current与真实后端CR3，再重复quota/pin检查并交换镜像；晚到pin或尚未切离的CR3继续延后。提交保留PID、父子关系、调用线程TaskKey/Tid与原调度/页/I/O归属，只关闭cloexec；其他描述符/offset继续共享。旧owner若已退休则保留唯一预算身份，不能复活旧StoppedTask所指上下文。硬件按TaskKey和SpaceId一起辨别新镜像，重新初始化RIP/RSP/FS/FPU。

暂存镜像始终计入原PhysicalMemory，需要可用调度/地址空间槽和同时容纳旧/新镜像的全局物理空间；其临时进程服务身份及I/O桶在冻结前退休，余下私有暂存页由事务持有。OOM若选中隐藏暂存TaskKey，先回溯发起进程再停止整组；整组退出或deadline中止清理暂存一次，旧空间仍等远端切离。冻结后不恢复兄弟程序；外部pin可延后提交，调用者不能以exec重置实时deadline或I/O桶，Again应在后续tick重试。

本exec里程碑已通过十阶段同源验收。[正式JSON回执](user-runtime-multithread-exec-acceptance-2026-11-29.json)绑定379份源码/测试/工具，原始字节SHA-256为 057b49ce64cd4c71f114096d634cbf76fc95335e14992dfe4587493d2d34aa2f；所有阶段逐项比对同一文件清单。内存管理只增加纯预检，正式交换仍重复校验并守全CPU活动门。该历史里程碑交付时整个用户运行模块仍未完成；当前总状态见顶部及六项收口。

| 入口/环境 | 实测结果 |
|---|---|
| 共享策略/no_std | 181通过、0失败、0忽略；独立rustc -D warnings与无std库构建成功 |
| Windows / Linux库 | 各90用户运行+58内存+56任务运行时=204通过、0失败、0忽略；204项测试名同身份同序；两平台全目标严格Clippy成功 |
| Linux VM | 单boot_id 0e4912d9-22a3-4843-8059-511138174132；来宾ELF SHA复核、NoCloud /dev/vdb及hostname确认，正常关机exit0，基础镜像不变 |
| 默认硬件 | 2CPU/2NUMA/20MiB；AVX首次19.671s/同盘重启20.266s，SSE首次17.313s/重启15.313s；四次各18场景exit33/free1265 |
| exec真实链 | 主线程与非leader替换、原PID/Tid、TLS清零/MXCSR重置、cloexec、非leader二次exec及重新创建7线程满容量与join、父子状态；五条MEXEC标记齐全 |
| 必要性对照 | 既有线程12项+新exec8项=20项，17策略均严格编译后精确0通过/1失败exit101；3硬件均严格构建/Clippy后命中指定断言exit35，非超时或无关panic |
| 异常回归 | 同源Bochs单核SSE/AVX两正例及四反例；真实#XM19/0、#AC17/0及精确RIP/opcode、后继正常进程、free4619；不外推双核Bochs |

正式回执1285685字节，SHA-256为 16454299d89e7f67cc228c7940f64b52eb4bad41d88803b40e7102993e007c4e，写后重新导入及完整对象往返相等。五份历史正式回执原样保留，只证明各自旧快照；本轮未运行宿主CLI37项或ATA-delay专项，不以旧回执充当前源码实测。

复现：python -X utf8 -B -u tools/user_runtime/multithread_exec.py <phase>；依次运行policy、windows、build-kernel、baremetal、baremetal-sse、linux-build、linux、thread-negative、negative、exceptions，最后report。所有暂存构建和VM均在target/。

验收器修订：旧d3aac709候选因正常MEXEC_FAILED_LOAD标记被全串FAIL判据误拒绝而撤回；首次/重启及其他硬件消费者已统一识别行首FAIL协议，并分别验证正常标记不报错与真实panic必须报错。以上十阶段全部在最终057b49ce快照重新实跑，不混用旧输出。

## 内核调度用户线程验收（2026-11-29）

本线程里程碑已通过九阶段同源验收；当时整个用户运行模块仍为 **in_progress**，当前总状态见顶部及六项收口。[正式 JSON 回执](user-runtime-kernel-threads-acceptance-2026-11-29.json)绑定375份源码/测试/工具，原始字节快照 SHA-256 为 `afba278942c319e0c528e7de9825efd7168573a07dc037410670b553723d885d`；历史回执仅背书各自快照。

| 入口/环境 | 实测结果 |
|---|---|
| 共享策略与no_std | 174通过、0失败、0忽略；独立rustc -D warnings成功 |
| Windows / Linux库 | 各83用户运行+58内存+56任务运行时=197通过、0失败、0忽略；测试名逐项同身份同序；两平台全目标严格Clippy成功 |
| Linux VM | 单boot_id `42fb86f1-a7ac-4a89-beb1-2c2cdc473b4e`；NoCloud种子/dev/vdb及hostname确认，正常关机exit0，基础镜像不变 |
| 默认硬件矩阵 | 2CPU/2NUMA/20MiB；AVX首次16.688s/同盘重启19.625s，SSE首次13.859s/重启12.828s；四次各17场景、exit33 |
| 线程与共同预算 | CPU/TLS/FPU隔离、独立睡眠、容量/cancel/join、整组退出四个标记齐全；Ring3真实OOM为1 victim/2 survivors/1 retry，completed=0x7、free1267 |
| 必要性对照 | 10策略+2硬件=12项，均严格编译后命中指定断言；TLS清零与移除IRQ轮转均命中kernel scheduled thread probe、exit35，未用超时或其他panic充数 |
| 异常回归 | 同源Bochs单核SSE/AVX两正例及四反例；实际#XM19/0、#AC17/0，核对RIP/opcode、后继正常进程及free4620；不外推双核Bochs |

正式回执1169442字节，SHA-256为 `dc475bb97d5649c16b6064ef58aba269b9aa77eab82b4b1b80a2a9ee8bb77a94`，写后重新导入并核对完整对象。此轮未运行宿主CLI的37项，不借历史结果冒充当前证据。

复现：`python -X utf8 -u tools/user_runtime/kernel_threads.py <phase>`，依次为 `policy`、`windows`、`build-kernel`、`baremetal`、`baremetal-sse`、`linux-build`、`linux`、`negative`、`exceptions`，最后 `report`。该历史线程快照的多线程exec仍返回Busy；后续exec增量见本页当前状态。旧M:1 SDK与malloc并发限制及后续链接/Shell/IPC/文件工作不因本线程里程碑通过而消失。

## ABI v3

int0x80：rax调用号，rdi/rsi/rdx参数，rax返回；负值仅errno。IF=1、IOPL=0，FS.base独立保存，内核Rust使用FS.base=0与清洁FPU。CPUID/XCR0显式分支x87/SSE或AVX，其他扩展禁用。正常入口为ELF entry与初始栈。

| 号 | 调用 | 契约 |
|---|---|---|
| 0/1 | read/write | capability、用户地址、长度0..256；实际字节/EOF/errno，短传输保留进度 |
| 2 | exit | i32状态位模式，停止整个线程组并切换；资源待全组off-CPU后回收 |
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
| 22/23 | read_wait/write_wait | 参数与read/write相同；仅无外部进度的Again进入阻塞；返回部分完成即结束本次操作 |
| 24 | interrupt | 本进程或其直接子PID，后两参数须0；仅取消已等待请求，返回Interrupted，保留原请求供一次显式重启 |
| 25 | restart | 三参数须0；一次消费被中断请求，重新经过原授权门；sleep保持原绝对期限，wait保持原子PID |
| 26 | sleep_until | 绝对PIT tick，后两参数须0；到期立即完成，否则可取消阻塞 |
| 27 | info | selector 0=heap推荐起址、1=当前TLS、2=ABI版本3、3=当前DSO ID或0；其他selector拒绝，后两参数须0 |
| 28 | kthread_create | 32字节请求地址、32、0；四个LE u64为entry/stack/tls/argument，返回全局不复用Tid |
| 29 | kthread_exit | i32状态、0、0；只退出调用线程，最后线程退出才终止进程 |
| 30 | kthread_join | 同进程Tid、0、0；远端CPU实际切离后一次消费与wait相同的非负tagged status |
| 31 | gettid | 三参数0；当前内核线程Tid |
| 32 | kthread_cancel | 同进程Tid、0、0；目标以exit(-EINTR)退出，仍须join确认可释放其栈/TLS |
| 33 | loader_step | phase0初始化/1析构、上次resolver结果、0；返回下一Ring3回调或0，游标归内核 |
| 34/35 | dlopen/dlsym | 规范路径ptr/len/0；DSO ID、symbol ptr/len；IFUNC结果带bit62，SDK执行resolver再确认 |
| 36/37 | dlclose/dlstep | ID、close阶段0开始/1提交/2退出时收拢引用、0；ID、callback阶段0初始化/1析构/2符号IFUNC确认、结果 |
| 38/39 | pipe/socketpair | 16字节可写pair输出地址、0、0；返回两个原能力token |
| 40/41 | sigaction/kill | 信号号、handler（0默认/1忽略）、可执行restorer；目标PID/组、信号、0单进程/1整组 |
| 42/43/44 | sigmask/pending/return | how0添加/1解除/2替换、mask、0；pending/return三参数0，return只恢复内核可信帧 |
| 45/46 | setpgid/tcsetpgrp | 目标PID（0自己）、组（0目标PID）、0；前台组、0、0 |
| 47 | waitpid | 子PID、flags（1=非阻塞/2=停止/4=继续）、0；tag4=停止+signal，tag5=继续，其余沿用wait |
| 48 | namespace | 64字节请求ptr、64、0；八个LE u64：操作、path ptr/len、second ptr/len、out、capacity、index；操作0cwd/1chdir/2stat/3readdir/4mkdir/5unlink/6rmdir/7rename/8规范化 |

0..32的编号、参数布局和返回约定不变，info仍报告兼容ABI版本3；28..32为既有内核线程扩展，33..48为本轮扩展。errno沿用Interrupted=4、Busy=16，新增BrokenPipe=32、NotDirectory=20、IsDirectory=21、NotEmpty=39。调度器在trap及idle派发前调用poll_io。没有可运行Ring3任务时idle仍恢复PIT，避免所有进程睡眠后永久HLT。旧el_thread_*为M:1合作式API，阻塞会挂起承载它的内核线程；新增el_kthread_*分别阻塞，不会挂起同进程兄弟内核线程。

spawn/exec请求是八个LE u64：path ptr/len、argv ptr/count、env ptr/count、handles ptr/count；字符串向量项为ptr/len。全部copy-in后才有外部效果。argv+env≤32、内容≤3072字节（单页初始栈的指针/auxv/终止符仍可能先到上限），句柄≤8且无重复。spawn只继承显式能力、fork全部继承、exec只关cloexec，exec请求handles count须为0。

open flags：READ1/WRITE2/CREATE4/EXCLUSIVE8/TRUNCATE16/APPEND32/CLOEXEC64；拒绝未知位、无读写、无WRITE却修改、EXCLUSIVE无CREATE及TRUNCATE+APPEND。路径为长度<256的绝对UTF-8，拒绝NUL、反斜杠、控制字符、空分量及 .、..。

wait高32位tag0=exit原i32位模式，tag1=fault vector，tag2=stop（0Exited/1Cancelled/2BudgetExceeded/3BlockingExceeded/4DeadlineMiss/5OutOfMemory）。exit(-10)不冒充NoChild=-10；Rust Exit另保留故障地址/error，errno数值以syscall.rs枚举为准。

## 容量与边界

- 全局最多16调度上下文，每进程最多8线程上下文（含初始线程及未join上下文），每进程8个共享能力；每ELF≤32程序头/8非空LOAD。装载/继承失败回滚页/空间/调度/I/O/服务引用。
- 用户窗口0x40000000..0x40800000，镜像低于0x40600000；ET_DYN主bias=0x40000000，依赖按1MiB递增且仍校验重叠。4页栈及下guard；初始栈顶部一页含argc/argv/envp及auxv；解释器启动另提供PHDR/PHENT/PHNUM/BASE和Elara协作字段。
- 路径装载每映像≤16KiB、四库、整组≤81920字节；读取前从同一桶预留整组上限，失败不退授权额度。默认全局每tick/burst=1048576字节、每进程81920字节；元数据收费，超限Again。
- SysV符号≤256、每类RELA≤256，支持NONE/64/PC32/GLOB_DAT/JUMP_SLOT/RELATIVE/IRELATIVE/32/32S/DTPMOD64/DTPOFF64/TPOFF64。TLS模板合计≤一页、align≤一页，TCB/DTV另占一页。
- PT_INTERP仅支持上文自包含Elara协作解释器；IFUNC/构造析构/独立dlopen组见六项收口。GNU-only hash与lazy绑定仍拒绝，不是Linux/POSIX兼容。
- HostFiles接可写DataRoot；裸机USTAR仍只读，/data为独立有界可写卷，只有显式绑定的服务actor域可访问，域内共享文件；不提供持久多用户UID/ACL，不是通用磁盘VFS/驱动。宿主Shell独立；Ring3 Shell的pipeline/重定向/job-control及进程信号/IPC在本模块实现，驱动与网络另属相邻模块。
- /data最多8个条目，文件/目录合计，每文件4096字节；不可执行。2个各73扇区的全快照，FNV校验payload和header，payload→flush→header→flush后才回报成功；写/flush失败后隔离至重新挂载。Recovery显式区分Empty/Committed/Previous；两份均损坏时失败关闭，不静默格式化。
- 每次数据提交真实写37376字节，该写放大预留同一个IoShaper全局/任务桶；元数据修改也预留保守成本。DiskCost累计尝试的read/write/flush，不把授权成本冒充逻辑业务字节。150个提交前/后故障注入验证只能恢复完整旧/新快照。
- ATA使用PIT channel 2校准的TSC实时时限，普通命令Ready/Data/Complete为5秒、Flush为15秒；不自动重发不确定写入/flush。QMP/blkdebug延迟验证见[ata_delay.py](../tools/user_runtime/ata_delay.py)，正常硬件验收发现ATA_ERROR即失败，不能把swap设备错误降级后的OOM结果计作完整通过；不承诺内核陷阱可抢占或磁盘实时延迟上界。 六秒暂停对照要求正式实现恢复后完成全部16场景；仅把Flush退回五秒的严格编译副本须在5000ms超时并命中指定SDK断言。该反例启动去掉debug-exit设备，以免暂停请求与QEMU退出排空互相等待；观察断言、释放请求后再QMP quit，宿主退出码0不冒充来宾成功。
- Raw内核线程的栈/TLS由调用者提供：entry须可执行，stack须处于用户区、可写且模16等于8，非零TLS须可读；入口以rdi接收argument，必须显式kthread_exit，不能直接返回。成功join前不得unmap栈/TLS。多线程或仍有未join上下文的exec先完整装载及quota/pin预检；失败保留旧线程，成功冻结后由调度入口等待全CPU切离再提交。调用者保留Tid/TaskKey，原owner不复活、不重置C/I/O预算；兄弟上下文及未join状态在提交时回收。fork只保留调用上下文及其TLS。旧M:1 SDK调度器和现有malloc元数据不支持多个内核线程并发使用，不承诺完整pthread/libc。
- 旧M:1 SDK最多主线程加7用户线程，共用进程/调度/物理/I/O预算；栈/TLS分配走原map/unmap，分配元数据不驻留于被释放映射。TLS复制装载模板并重定位TCB/DTV，fork保留调用线程，归一为子进程初始线程，仍可再创建7线程；其entry返回以结果退出子进程，exec重新初始化运行库。
- SDK分配器最多128个活跃分配，单次1..1048576字节，仍受用户窗口、VMA及原进程预算限制；每个分配单独页对齐映射。calloc检查乘法溢出；realloc失败保留原块；free拒绝内部/外来/重复指针，free(NULL)=0。接口为el_前缀的freestanding运行库，不提供完整libc兼容承诺。
- 真Ring3物理耗尽：先运行2个低优先级、再运行1个高优先级进程，各映射并填充506页不可压缩xorshift数据；真实触发RetryAfterStop，停止受害者→切离CPU/CR3→回收→重试故障指令。历史V3实测victims=1、survivors=2、retries=1、completed=0x7、最终free1274页；未用内核保留大块物理内存冒充用户压力。
- #XM(mode13)/#AC(mode15)已在Bochs3.1单核32MiB的FXSAVE/SSE、XSAVE/AVX两个显式能力路径真实投递，分别核对vector/error=19/0、17/0及ELF故障指令地址。复用生产ELF装载、IDT/汇编trap、Runtime、CR3和回收路径；未使用软件int伪造异常。当前TCG仍不投递，在默认双核回归中继续保留UNVERIFIED标记，不能将该标记视为Bochs专项失败，也不能把单核Bochs证据写成双核Bochs通过。WHPX此前初始化失败，未修改宿主Hyper-V或重启配置。

## 异常投递补充验收（2026-11-29）

历史异常补验的371份源码/测试/工具快照SHA-256为 `43136db1d72d86a627a6009cfd5a919fb17abc7a6c781f9e4b7a4de85f302e68`。这是V3之后的独立增量；旧九阶段回执不变，不用于新源码背书。[异常补充正式JSON](user-runtime-exception-acceptance-2026-11-29.json)记录源码清单、构建、模拟器/固件摘要、真实输出和反例，写后重新导入并核对完整对象。

| 入口/范围 | 结果与判据 |
|---|---|
| Bochs Core2 / FXSAVE-SSE | 真实DIVSS #XM=19/0，RIP=0x400013cb；非对齐load #AC=17/0，RIP=0x400013f4 |
| Bochs IvyBridge / XSAVE-AVX | 同样两个真实异常；两种能力路径分别独立启动 |
| 隔离/回收 | 两个异常进程之后第三进程完成USER_OK系统调用链；spaces=0、free恢复4626，读/写各1次；启动/数据盘字节不变 |
| 必要性对照 | 四个副本均先严格编译及Clippy成功：屏蔽SSE异常、取消AC标志、改错XM入口vector、改错AC入口vector，分别命中指定required hardware exception断言；超时/编译错/错断言不计通过 |
| 默认模式回归 | 2CPU/2NUMA/20MiB，AVX/SSE各首次及同盘重启，共四次，每次16场景/exit33；持久数据与真实Ring3 OOM仍通过，无ATA_ERROR |
| 策略/宿主库 | 共享策略156/0/0和独立no_std；Windows相关库70+58+51=179项通过，0失败0忽略；全目标严格Clippy通过 |

专项由 `exception-probes` feature显式启用，默认内核仍要求至少两个CPU。共享xAPIC只抽出BSP初始化，不删除原SMP门；context_keys改按实际TaskKey.slot建立，避免稀疏场景编号误当任务槽。BIOS测试启动器从固件读取E820，再按原Multiboot契约交接；ELF符号处实际操作码须为DIVSS与非对齐load，不能用软件中断替代。

Bochs官方Windows构建的Shutdown端口以fatal UNMAP事件退出宿主进程（exit1），正反例相同。验收要求确切退出事件和完整来宾断言；exit1本身不代表来宾通过，负例也必须缺少EXCEPTION_ACCEPTANCE_OK。UART发送器清空后才关闭，避免末两字节丢失。

复现（在仓库根目录运行，所有生成物留在target/）：

```powershell
python -X utf8 -u tools/user_runtime/exceptions.py --negative
python -X utf8 -u tools/user_runtime/exceptions.py --regression
python -X utf8 -u tools/user_runtime/exceptions.py --report
```

依赖现有Bochs3.1 Windows包、Zig0.14.1、Rust x86_64-unknown-none以及PATH中的MinGW GNU ld/objcopy；模拟器/固件在target/platform-tools/bochs-3.1，工具检查启动器4096字节与55aa签名。旧Linux、宿主CLI、ATA-delay及其余40项反例保留为V3历史证据；本增量没有把它们标为新快照重新执行。M:1、有限eager linker、有界/data及相邻模块边界不变。

补充回执实际844607字节，SHA-256 `07e79866283db7e3478a1f351d433a8749583a886096cbe250968551154aca00`；六阶段source逐项等于上述371文件快照。

## V3冻结验收（2026-11-29）

九阶段绑定同一份369文件快照，SHA-256：`585a4938d9a52934efde239746ea9fcd128696cd8a612c736c7edeaca2942551`。策略及双平台正例均0失败、0忽略；Windows/Linux逐项测试身份及顺序相同。本轮是上述有界Elara用户环境的里程碑，不宣称完整Linux/POSIX兼容或全部通用OS模块完成。

| 实跑入口/范围 | 冻结结果 |
|---|---|
| policy / no_std | 156项通过；独立no_std编译及-D warnings通过 |
| windows三组lib | 用户运行70 + 内存58 + 调度51 = 179项通过；全目标严格Clippy及默认build通过 |
| Windows宿主集成 | fd_cli 5 + execution_cli 26 + task_runtime 6 = 37项通过，独立于Linux证据 |
| linux-build / linux | Linux严格全目标Clippy、交叉构建及来宾ELF摘要核验；179项逐项同身份同序，单boot_id、正常关机exit0、基础镜像未变 |
| baremetal / AVX | 首次启动12.313s、同盘独立重启12.422s；各16场景、exit33，DATA_CREATED→DATA_RETAINED |
| baremetal-sse / SSE回退 | 首次启动9.782s、同盘独立重启9.203s；各16场景、exit33，DATA_CREATED→DATA_RETAINED |
| negative | 40项：30共享策略 + 10真实硬件；副本先编译成功，再命中指定业务断言 |
| ata-delay | 另以blkdebug真实暂停flush六秒；正式十五秒期限恢复后完成16场景/exit33；退回五秒的严格编译副本在5000ms命中指定SDK断言 |

四次标准独立启动均为2 CPU/2 NUMA/20MiB，均无ATA_ERROR；真实Ring3 OOM为victims=1、survivors=2、retries=1、completed=0x7、free1274。延迟正反对照另计，不混入四次标准启动；反例释放请求后QMP quit的退出码0只表示测试器正常收束，不表示来宾测试成功。

Linux boot_id为`f76cfd85-5cd9-40d9-b6a8-0f906142c223`。40项摘门反例与独立flush期限反例均只改target副本；编译失败、超时或错中其他断言不计通过。该历史V3快照当时#XM(mode13)/#AC(mode15)真实异常投递为UNVERIFIED，未计入通过项；当时WHPX未能初始化，Bochs Windows不支持该双核配置，均无成功回执。当前两异常已由上述单核Bochs专项补验关闭，历史JSON不回写。

[V3正式JSON](user-runtime-completion-acceptance-2026-11-29.json)：1039185字节，SHA-256 `f1a63cdbe96e8e291434873224b89d425363b140f44c398304a14dcd97a6d96d`；写入后重新导入及完整对象往返核验相等，包含九阶段原始命令/输出、完整源码清单和旧基线身份。旧V1/V2回执保持原样，不用于本轮源码背书。

## 历史V2冻结验收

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
python -X utf8 -u tools/user_runtime/acceptance.py ata-delay
python -X utf8 -u tools/user_runtime/acceptance.py linux-build
python -X utf8 -u tools/user_runtime/acceptance.py linux
python -X utf8 -u tools/user_runtime/acceptance.py negative
python -X utf8 -u tools/user_runtime/acceptance.py report
~~~

UART使用127.0.0.1临时TCP字符设备，观察提示符后发命令并核对hello shell/磁盘正文/NotFound/子状态47。退出连接reset仍须完整场景和QEMU exit33，不单独计通过。

修订：旧V1“仅BSP/无动态链接TLS/open/exec”由本轮取代，旧回执仅作历史。迁移竞态改逐CPU trap栈；protected外部导出先隔离复现失败再补hidden/internal对照；服务身份反例初误中夹具unwrap，改两个实例同object ID后直接断言。OOM夹具原把映射自有pin当外部DMA pin，读destroy契约后改用remote-active CR3/ACK门，未改阈值。旧快照不为新代码背书。旧VM种子未挂载问题沿用已修正virtio只读cidata/hostname门，失败痕迹留target，不计本轮通过。

本轮修订：SDK线程上下文按CPUID/XCR0选择XSAVE/FXSAVE，覆盖YMM上半部；工作线程fork的子进程归一初始slot并验证仍可再建7线程，entry返回以结果退出。共享COW读pin与写升级门分别用必要性对照钉住。旧“统一五秒ATA等待已足够”被真实0xe7超时推翻，改为独立flush期限并以六秒真实暂停证明；普通验收任何ATA_ERROR都拒绝，避免swap失败后仍达到OOM目标造成假绿。延迟反例的QEMU退出排空死锁单独修复，超时整轮不计通过，保留真实panic与QMP退出的不同含义。

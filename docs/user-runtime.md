# 用户程序运行与系统调用能力账本

## 状态与归属

2026-11-29，基线 fddb09c371de0ab61562860a76ba812006e2c1c8，独立分支 codex/user-runtime。用户授权直接落盘、一个模块一个目录、整模块验收后合 main 并同步 Gitee/GitHub。本模块入口是 [src/user_runtime/mod.rs](../src/user_runtime/mod.rs)，unsafe 只在该目录的独立 baremetal crate；根库继续 forbid(unsafe_code)。本文件是能力单一账本，[正式可往返回执](user-runtime-acceptance-2026-11-29.json)绑定各阶段完整源码摘要与原始输出。

交付范围是有界静态 x86-64 用户进程 V1。七阶段同源冻结验收已通过；以本文件验收记录和正式 JSON 绑定的源码、逐项测试身份及原始输出为准，不借用上一模块的通过数。

| 责任 | 实际实现 | 入口 |
|---|---|---|
| 统一启动 | 一个 Runtime 独占同一 Scheduler、IoShaper、MemoryManager；任务身份、页预算、内核堆共用物理池，没有第二个 FramePool | process.rs、baremetal/main.rs |
| ELF | 无分配 ELF64 little-endian / x86-64 / ET_EXEC；有界程序头、算术/切片、对齐、长度、页重叠、W^X、可执行且 file-backed 入口；拒绝 INTERP/DYNAMIC/TLS 等未支持段 | elf.rs |
| 装载 | 校验全部 ELF/参数后创建；RW 装入、匿名尾部清零、随后按段封为 R/RX/RW；失败撤空间、物理页、调度槽和 I/O 登记 | process.rs::spawn |
| 初始栈 | argc/argv/envp/NULL、AT_PAGESZ/AT_ENTRY/AT_NULL，16 字节对齐、NUL/数量/长度限制，栈下 guard 不映射 | elf.rs::Stack |
| 进程 | 不回绕 PID、调度 TaskKey 实例/代际、父子 wait/阻塞/唤醒、终态与资源释放分离、孤儿由特权 root 收集 | process.rs |
| 回收 | stop→切离 CR3→dispatch 不选旧任务→StoppedTask→destroy；沿用全 CPU 非活动 CR3 与同步 TLB ACK 门 | process.rs::dispatch、memory::Backend |
| 硬件切换 | 真正 Ring3 iretq、逐进程 supervisor 栈/BSP TSS.rsp0、DPL3 int 0x80、PIT IRQ；15 GPR、RIP/RSP/RFLAGS、x87/SSE FXSAVE/FXRSTOR；进入 Rust 前重置 supervisor FPU 环境 | baremetal/context.S |
| 故障 | 用户 PF/GP/UD/DE/DB/BP/MF 只结束对应进程，PF 先走既有 demand fault；XM/AC 入口已安装但投递未获硬件验收 | baremetal/main.rs |
| 用户拷贝 | 地址窗口和整个 VMA 范围预检；最多两个页先 fault/pin 再调用设备，结束逐页 unpin；不直接解引用用户指针 | syscall.rs、memory::check_access |
| 句柄/I/O | 每进程 8 个 capability，token 跨实例/复用不重用，read/write 权限；共享全局及每任务限额，失败/短写扣完整授权额；Partial 保留外部进度 | syscall.rs、IoShaper |

全局 I/O 默认每 tick 65536 字节、burst 65536；每进程默认 16384/16384，可显式配置。超限 Again，由调用者重试；spawn 不能重置全局桶。退出关闭本进程 capability 登记，底层对象归设备层。设备 Trait 受信任，必须准确报告进度且不超过缓冲区；超报 fail-stop。

旧内存/调度验收镜像保留；本轮统一镜像复用真实共享策略、页表、ACPI、SMP IPI、堆及 ATA swap。BSP 执行 Ring3，AP 只服务内存/TLB，不是完整 SMP 用户调度。shootdown 等待短暂开 IF，因此进程 trap 屏蔽 PIT、允许 IPI 而禁止 Runtime 重入；返回用户态前恢复 PIT。内核临界区时间不构成实时最坏延迟认证。

## 冻结验收结果（2026-11-29）

七阶段均绑定 342 份源码/构建/验收工具的同一原始字节快照，SHA-256 为 29ea4a6b384d0235bf1e22b56288f8131080bc0c41a676928db95533d4b5155f。正式 JSON 已生成并重新导入逐值等价；旧内存与调度正式回执保持原样。

| 验收入口 | 本轮实测结果 |
|---|---|
| 共享 no_std 策略 | 117 通过、0 失败、0 忽略；独立无标准库严格编译通过 |
| Windows 相关回归 | 136 通过、0 失败、0 忽略（用户态 27、内存 58、调度 51） |
| Linux 原生 VM | 相同 136 项逐项同身份同序；客体 ELF SHA-256 与构建产物相同 |
| 裸机 Ring3 | 九组全部通过，exit 33；42 ticks、53 次切换、12 次故障；结束后可用页恢复为 12902 |
| 必要性负对照 | 12 项策略及 3 项硬件摘门均先成功编译，再命中指定业务断言，共 15 项 |
| 严格构建 | Windows/Linux 全目标 Clippy、默认 build、用户 ELF 与 baremetal build/Clippy 均通过 |

Linux 本轮只有一个成功 boot_id，正常关机 exit 0、基础镜像摘要未变。8 个新 Rust 文件定点 rustfmt --check、5 个 Python 工具 compile() 与 git diff --check 通过。不同入口中重叠的测试不相加；本轮为用户态及受影响内存/调度范围回归，不外推文件系统整树当前已复验。

两个不计通过的投递探针仍是 #XM（mode 13）和 #AC（mode 15）；不是完整 SMP 用户调度、动态链接或通用 VFS/open/exec 交付。具体边界和复现入口如下。

## ABI v1

int 0x80：rax 调用号，rdi/rsi/rdx 三参数，rax 返回。负值专用于 errno。用户整数、x87/SSE 恢复，rax 按结果改写；IF=1、IOPL=0。未启用 OSXSAVE/AVX。正常入口契约是 ELF entry 与初始栈；夹具 r12..r15 额外参数仅选择场景和传递特权注入的能力，不是 Linux ABI。

| 号 | 调用 | 参数/返回 |
|---|---|---|
| 0 | read | capability、用户地址、长度 0..256；返回实际字节/EOF/errno |
| 1 | write | 同上，允许短传输，失败不抹去外部进度 |
| 2 | exit | i32 状态位模式；停止并切换，不返回 |
| 3 | wait | 直接子 PID；活子进程阻塞，结束后一次消费，返回非负 tagged status |
| 4 | ticks | 调度器单调 PIT tick（约 100 Hz），不是 UTC 或墙钟精度认证 |
| 5 | map | 对齐 heap 地址、页数 1..256；匿名 RW，成功返回地址 |
| 6 | unmap | heap VMA 起址，撤整个 VMA |
| 7 | protect | heap VMA 起址、0=R/1=RW，不授新执行权 |
| 8 | close | 本进程 capability，旧 token 失效 |
| 9 | yield | 主动切换，IRQ 抢占不依赖此调用 |
| 10 | getpid | 当前 PID |

wait status 高 32 位 tag=0 为 exit 的原 i32 位模式，tag=1 为 fault（低位 vector），tag=2 为 scheduler stop（低位 0 Exited/1 Cancelled/2 BudgetExceeded/3 BlockingExceeded/4 DeadlineMiss/5 OutOfMemory）。exit(-10) 不与 NoChild=-10 混淆。Rust Wait/Exit 另保留完整故障地址/硬件错误码。

errno：Io=5、BadHandle=9、NoChild=10、Again=11、NoMemory=12、Permission=13、Fault=14、Invalid=22、NotImplemented=38。未知调用、无权句柄、内核/空/溢出/跨洞缓冲区均拒绝。

## 容量与边界

- 最多 16 进程，每 ELF 最多 32 程序头/8 非空 LOAD；页重叠拒绝，不隐式合并权限。
- 用户窗口 0x40000000..0x40800000，映像低于 0x40600000，heap 到栈下 guard；栈 4 页，初始环境写顶部 1 页。
- argv+env 最多 32 项，字符串需保留至少 1024 字节供指针表/auxv；无动态链接、TLS、解释器、PIE 或 Linux/POSIX 兼容。
- 裸机 32768 物理页槽、2 CPU/2 NUMA/64MiB、128 VMA/对象、1024 映射/缓存、8 压缩槽、16 ATA swap 槽；静态页表/栈/启动数据由物理池保留，64 页内核堆 backing 由同池取得。
- 当前装载内嵌的实际编译 ELF，未接裸机文件路径 open/exec。read 夹具是显式授予的只读 boot byte stream，write 是轮询 UART。通用 VFS/驱动接 syscall、用户 fork/exec/spawn、运行库、IPC、信号、宿主 Shell 接管仍属后续模块。
- fault 无法恢复就结束 faulting process，不新做跨进程自动 Jetsam 编排；既有 typed OOM 与回收门保持有效。实时契约仍要求调用者 WCET，QEMU 不充作生产性能/截止期认证。

## 复现与证据

[验收脚本](../tools/user_runtime/acceptance.py) 的中间产物只在 target/user-runtime，按下面顺序执行。复用 target/platform-tools 已校验的 QEMU、Zig 和 Linux VM kit；Linux 核对 ELF 摘要、单次 boot_id、正常关机与基础镜像不变。

~~~powershell
python -X utf8 -u tools/user_runtime/acceptance.py policy
python -X utf8 -u tools/user_runtime/acceptance.py windows
python -X utf8 -u tools/user_runtime/acceptance.py build-kernel
python -X utf8 -u tools/user_runtime/acceptance.py baremetal
python -X utf8 -u tools/user_runtime/acceptance.py linux-build
python -X utf8 -u tools/user_runtime/acceptance.py linux
python -X utf8 -u tools/user_runtime/acceptance.py negative
python -X utf8 -u tools/user_runtime/acceptance.py report
~~~

正式 JSON 写后导入须逐值等价，各阶段必须同源。摘门实验只改 target 副本，先成功编译，再命中指定业务断言；编译失败、漏测和超时均不计通过。

硬件九组：统一池启动、静态 ELF/初始栈、Ring3 syscall 链、父子 wait/exit、权限/非法指令隔离、IRQ 与 GPR/x87/SSE 隔离、用户拷贝/句柄门、停止切离后全页回收、非规范用户栈隔离。初始 16 个实例装载同一编译 ELF，全部回收后复用进程槽装载第 17 个实例；两个 CPU-bound 进程必须在对方退出前收到 IRQ，不能只靠 yield/syscall/退出轮转。第 17 个实例以非规范 RSP 执行 PUSH，本机 TCG 实测投递 GP13，断言该进程终止且页全部回收；不将此探针外推为 SS12 的真实投递证据。

**两个探针不计通过**：本机 TCG 的 unmasked SSE divide-by-zero 已置 MXCSR 标志、CR4.OSXMMEXCPT=1，却未投递 #XM；CR0.AM=1、用户 RFLAGS.AC=1 的未对齐访问也未投递 #AC。夹具单列 probe 状态 90、串口 UNVERIFIED，正式回执保留，未把不触发改判通过。真实 #XM/#AC 投递与立即隔离仍需其他后端/物理硬件补验；本机 HypervisorPresent=False，未改系统设置。其余异常均断言实际 vector/error。

修订：首次 NUMA 启动缺 SLIT，补齐 QEMU distance；SMP 初始化屏蔽 LINT0，统一镜像显式恢复 BSP ExtINT；shootdown 等待开 IF 的 PIT 重入已由 trap 屏蔽解决。wait 改非负 tagged status，避免负退出码冒充 errno。早期地址摘门被入口校验抢先否决，测试已同步设置有效入口，确保摘地址门真能击中断言。

Linux 夹具修订：首次种子 ISO 内容及公钥正确，客体却采用空 DMI NoCloud 数据源且没有授权公钥。初判 DMI 参数抢占，撤销后全新磁盘仍未加载，故推翻该根因判断。只读提取失败磁盘的 cloud-init.log 后确认：NoCloud 扫描 ISO9660/标签时没有找到种子块设备，没有发生种子挂载；不是用户运行时测试失败。共享 VM 入口现将 cidata ISO 作为 virtio 只读盘提供，复用已能启动根盘的驱动通道，并拒绝空 DMI seed、强校验客体 hostname。失败夹具保留在 target，失败启动不计通过数；正式回执只接受后续单次成功 boot、实际测试、正常关机及基础镜像未变。

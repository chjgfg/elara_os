# 内存管理能力与验收账本

## 状态与范围

模块独立位于 [src/memory](../src/memory/mod.rs)，在 codex/memory-management 分支开发，基线为 0130f73ccfc5c1406611f640d8bbec623e872745。2026-11-29 已完成本账本定义的单核版本并通过全部冻结验收，验收后交付 main。交付结果、测试身份及源文件 Git blob 身份以[正式机器回执](memory-management-acceptance-2026-11-29.json)为准。

交付目标是**有界、单 CPU、4 KiB 页的内存管理模块**：无分配安全策略、真实 x86-64 硬件适配、显式宿主文件授权适配。默认宿主 Shell 继续使用宿主内存；模块 API 不接管 Windows/Linux 进程的页表或分配器。

独立裸机入口会运行真实用户态权限探针，但不是完整用户态程序装载器。它与旧[任务运行时内核验收程序](task-runtime-kernel.md)是两个启动镜像，不能同时持有同一段 RAM。新镜像的任务页、内核堆 backing 和压力测试都由同一个 PhysicalMemory 管理，没有再初始化旧 FramePool。TaskKey、实例/代际与停止凭证直接复用既有共享调度策略。

## 实现清单

| 职责 | 实际实现 | 验收入口 |
|---|---|---|
| 物理内存 | 固件地图、部分页排除、保留区优先、坏页隔离、单页/对齐连续页、保留水位、引用及 pin | physical.rs、策略测试、firmware_map |
| 所有权 | 池/空间/对象实例与代际；非 Clone 页/连续页/pin/堆句柄；溢出拒绝，失败返还拥有句柄 | 跨实例、代际复用、计数耗尽守卫 |
| 堆 | 对齐 first-fit、有界 extent、释放合并、容量/元数据耗尽分型；硬件 GlobalAlloc 真正支持 Box/Vec | heap.rs、kernel_heap |
| 地址空间 | VMA、重叠/范围/canonical 检查、逻辑页配额、READ/WRITE/EXECUTE 与 W^X、整区域 protect/unmap | virtual_memory.rs |
| 页表与缺页 | CR3、4 KiB PTE、U/S/RW/NX、CR0.WP、invlpg；CR2/PF 错误码；按需清零与 COW | demand_zero、cr3_isolation、copy_on_write、Ring 0/3 探针 |
| 共享 | 共享对象/页引用；最后映射撤销后对象仍保留数据，显式 close 才撤销 | shared_alias、对象生命周期守卫 |
| 文件映射 | 授权 OpenFile、统一 cookie/页缓存、共享脏页/私有快照、回写重试、部分 EOF | file_backend.rs、真实文件系统往返 |
| 压力 | 无映射文件缓存回收、私有页有界 RLE 压缩、恢复缺页；pin/共享/不可压缩/槽满分型 | resolve、reclaim_one、硬件压缩 |
| OOM | 先完成回收，再返回 typed victim/拒绝；保护任务不被选中；停止且 off-CPU 与非 active CR3 双门 | pressure_oom、stopped_reclaim |
| 拷贝与统计 | 逐页权限检查、部分进度；committed/resident/compressed/缓存/引用/pin/高水位分列 | TransferError、Usage、VmStats、HeapStats |

源码入口：

- [导出](../src/memory/mod.rs)、[物理页](../src/memory/physical.rs)、[堆](../src/memory/heap.rs)。
- [地址空间与压力](../src/memory/virtual_memory.rs)、[压缩](../src/memory/compression.rs)、[平台契约](../src/memory/backend.rs)。
- [文件授权](../src/memory/file_backend.rs)、[文件往返守卫](../src/memory/file_tests.rs)。
- [裸机程序](../src/memory/baremetal/main.rs)、[启动/异常](../src/memory/baremetal/boot.S)、[硬件边界](../src/memory/baremetal/machine.rs)、[页表](../src/memory/baremetal/paging.rs)、[分配器](../src/memory/baremetal/allocator.rs)。

## 容量、计量与失败语义

策略参数 F/V/M/C 指定物理页数、区域/对象槽、映射/缓存槽和压缩槽，地址空间上限 16。普通分配遵守保留水位，受保护分配与内核 backing 仍扣同一物理池。VMA 登记时按逻辑页计 commitment；共享/fork 在每个空间分别计逻辑预算；PhysicalStats.resident 只按实际帧计算，重叠视图不能相加。

硬件配置：低 32 MiB 共 8192 页、16 空间、32 VMA/32 对象、64 映射/64 缓存槽、8 压缩槽。固件不可用/坏页、启动数据、内核代码/静态元数据/页表/TSS/栈及模块 payload 都排除。64 MiB 测试 RAM 中其余未跟踪 RAM 不进入池。启动输出保留终点和地图项数；窗口容量不能称为整机空闲 RAM。

硬件每空间预留页表，支持 [0x40000000, 0x40200000) 这个 2 MiB 用户虚拟窗口。策略支持更广的 lower-half VMA，但窗口外硬件 prepare 明确返回 Capacity，不发布假映射。表元数据在 BSS，已计入启动保留。内核 identity 页零不映射，text 为 RO+X、rodata 为 RO+NX，其余 identity RAM 为 supervisor RW+NX。

每个压缩槽最多 1024 编码字节，槽/元数据构造前已存在，裸机归启动保留。不可压缩页保持 resident；槽满、pin、多引用拒绝压缩。无映射匿名共享对象不能作为干净文件缓存丢弃。resolve 先真实回收/压缩再重试；PressureCost 保留释放帧、编码字节、完成回写页数，失败返回 ResolveError。没有磁盘 swap 的隐式回退。

COW 旧引用在新页写好并安装/失效 TLB 后释放。fork 的后端准备先于父页降权；锁定页或压缩页返回 Busy，显式 unpin/恢复后再 fork。protect/unmap 以完整 VMA 为单位；pin 阻止在线撤销；任务停止并切离 CR3 后 destroy 可撤销其 pin 和私有页。共享对象不因一个任务退出而丢失。

GlobalAlloc 的 256 KiB arena 通过 kernel_allocate 获得 64 个连续帧，生命周期内持有 PageRun；1024 extent、512 分配记录也是有界保留成本。元数据耗尽与 arena 容量/碎片不足分型，不向宿主或第二个默认池回退。分配、释放、统计都在单 CPU 屏蔽中断的临界区内。

TransferError.completed 是已复制字节数，不能把跨页失败当作整次无效果。SyncError.completed_pages 保留已完成页数；失败页保持 dirty，下次只重试剩余 dirty 页。close_object 不是事务：可能先完成部分回写/释放再失败；对象仍登记，未完成 dirty 页保留，可查询统计再重试。

## 文件系统边界

默认 Cargo feature memory-host 导出 FileBackend，只接受已经授权的 OpenFile，不打开 ambient 路径。登记时拒绝 write-only、append/truncate 模式、空文件、重复 cookie/对象别名；身份不确认也拒绝。read_at/write_at/sync_data 继续经过原租约、权限、配额及实际 I/O 计量门。

授权时冻结文件长度：尾页到 EOF 后填零；回写只写原有效字节，padding 不扩大文件；外部长度变化明确失败。PartialIo.completed 保留已完成字节；writeback 失败保持 dirty，支持整页重试。

同一 VM 域内共享 cookie/页缓存，私有映射从当前缓存取得独立快照。**不保证与域外描述符同时写入、外部同长度修改或宿主 mmap 的缓存一致性**；调用者须持有文件使用权并把映射写入路由到本域。Shell 尚无 mmap/syscall，不能宣称所有文件写入已接管。裸机 Paging 尚未接文件系统/块驱动，load/store 明确 Unsupported；实际文件回写证据来自 Windows/Linux OpenFile 适配，RAM 夹具不冒充裸机磁盘 I/O。

## 复现命令与证据

在仓库根目录、已有 Rust 目标及已校验 QEMU/Zig/Linux 平台 kit 下依次执行：

~~~powershell
python -X utf8 -u tools/memory/acceptance.py policy
python -X utf8 -u tools/memory/acceptance.py windows
python -X utf8 -u tools/memory/acceptance.py build-kernel
python -X utf8 -u tools/memory/acceptance.py baremetal
python -X utf8 -u tools/memory/acceptance.py negative
python -X utf8 -u tools/memory/acceptance.py linux-build
python -X utf8 -u tools/memory/acceptance.py linux
python -X utf8 -u tools/memory/acceptance.py report
~~~

[验收入口](../tools/memory/acceptance.py)、[Linux VM](../tools/memory/linux.py)、[必要性反例](../tools/memory/negative.py)、[正式汇总](../tools/memory/report.py)。构建/夹具/VM/阶段回执都在 target/memory，平台 kit 沿用已有目录；不改宿主系统配置、不建定时任务。

Windows 使用 -X utf8 保证 QEMU 串口及测试输出可打印。GBK 控制台可能因启动日志中的 Unicode 字符使读取线程退出并阻塞虚拟机；这类启动失败不计测试通过，修正调用编码后须重新执行完整 Linux 阶段。

- 策略同时编译 no_std 核心与共享调度策略；调度测试不充作内存专项。
- Windows/Linux 根 crate 内存专项和任务运行时回归逐项比对身份，并非整个文件系统整树复验。
- 硬件必须 debug-exit 33、完整场景名及接受标记；权限探针记录 CR2/PFEC/CPL，不只查 PTE 位。
- 反例只改 target 中的副本：编译成功后必须命中指定业务断言；编译失败/超时不计通过。WP/NX/TLB 摘门同样须启动后命中断言。
- 正式 JSON 只汇总同一源码快照，保存测试身份、完整输出、命令、二进制摘要与源码 Git blob 身份，再导入比较。旧模块回执保持原样，不外推给新源码。

## 冻结验收结果（2026-11-29）

正式回执由七个同源阶段生成，写入后重新导入等价；313 个 Rust/汇编/链接脚本/Cargo/验收工具文件的原始字节快照为 e1491f990458468fc171af5949ae1398f88db9e1f938894e8cf8ae4bec82c7ef。旧模块验收回执未改写，本轮只认以下实测范围：

| 入口 | 实跑结果 | 证据边界 |
|---|---|---|
| policy | 70 通过、0 失败、0 忽略 | 内存专项 33 + 共享调度策略 37；no_std 严格编译通过 |
| windows | 87 通过、0 失败、0 忽略 | 内存专项 36（含 3 项真实文件系统往返）+ 调度回归 51；全目标严格 Clippy 与默认 build 通过 |
| linux-build / linux | 87 通过、0 失败、0 忽略 | 全目标严格 Clippy；实际 ELF 在独立 Linux VM 执行，测试身份及顺序与 Windows 一致 |
| build-kernel / baremetal | 15 组通过、18 次 PF | 独立 no_std crate 严格 Clippy/build；QEMU 单 CPU 实际 CR3/WP/NX/Ring 3/TLB/堆/压力路径，debug-exit 33 |
| negative | 15 个必要性反例通过 | 12 个策略门 + WP/NX/TLB 3 个硬件门；每个先编译成功，再命中指定业务失败断言 |

Linux 成功验收只有一个 boot_id，客体 ELF SHA256 与构建产物一致，正常关机 exit 0、基础镜像摘要未变。首次 GBK 输出线程异常发生在测试前，不计通过；以 UTF-8 调用完整重跑后取得上述成功回执。Windows 与 Linux 的 87 项，以及策略入口的重叠测试，不相加冒充独立测试总数。

本轮新增 15 个 Rust 文件定点 rustfmt --check、4 个 Python 验收文件 compile 检查及 git diff --check 通过。完整输出、逐项测试身份、命令、二进制摘要与源码清单均保存在正式 JSON，不能用一行成功标记替代回执中的范围。

## 平台边界与修订

本轮不实现 SMP/TLB 广播、NUMA、内存热插拔、透明大页、磁盘 swap/休眠、完整 ELF loader/syscall ABI 或宿主透明 mmap。RLE 不宣称生产工作负载压缩比，QEMU 不作为生产硬件性能/实时认证。后续装载/系统调用、I/O/驱动模块须通过本模块 API 接入，不能另建绕过共享预算的池。

- 2026-11-29：建立独立模块/分支与单一能力账本，完成从安全策略到真实 CR3/PF/权限/堆的接线，增加 OpenFile 授权、压缩压力及停止回收；七阶段同源冻结、双平台各 87 项回归、15 组硬件场景与 15 个必要性反例全部通过，正式回执已生成并往返验证。

# 内存管理能力与验收账本

2026-11-30 网络Runtime DMA增量：[DmaMemory](../src/memory/dma_memory.rs)为sealed受限接口，仅原PhysicalMemory及原MemoryManager实现；Runtime::dma_memory不交出VMA/task页令牌或Backend。设备Dma及VirtIO可直接用原池，发布/停止/reset/busmaster门保留。独立BSP supervisor的网卡证据、共享成本及未接统一用户内核/Ring3的边界归[网络唯一账本](network.md#原-runtime-内存池中的真实-nicdma)与[新回执](network-dma-acceptance-2026-11-30.json)；本页历史回执保留。

2026-11-29 exec预检与交换：check_image_replacement只检查身份/quota/pin，不能授权回收；replace_image重复上述校验并额外守所有CPU的CR3活动门。事务晚到pin只延后提交，暂存/旧镜像都计入原PhysicalMemory。全CPU切离、晚到pin、hidden staging OOM及最终回收已通过[exec十阶段验收](user-runtime-multithread-exec-acceptance-2026-11-29.json)，范围见[用户运行账本](user-runtime.md)。

2026-11-29 内核用户线程接线：同进程多个上下文共享原SpaceId和页额度，不新增PhysicalMemory。join只许可调用者在目标off-CPU后释放其自有栈/TLS；共享地址空间仍须整组停止、全CPU切离及CR3非活动才能destroy。具体新验收与剩余范围归[用户运行账本](user-runtime.md)，本页历史内存回执不改。 内核线程共享空间与整组回收已通过[九阶段同源验收](user-runtime-kernel-threads-acceptance-2026-11-29.json)，整体用户运行模块仍在推进。

2026-11-29 用户异常补验：共享xAPIC入口仅提取BSP初始化；默认SMP仍保留至少双核门。用户专项在Bochs单核复用原PhysicalMemory/CR3/停止后回收，实际#XM/#AC后空闲页恢复；同源双核OOM等回归与原内存历史回执分列，见[用户运行账本](user-runtime.md)。

## 状态与范围

模块独立位于 [src/memory](../src/memory/mod.rs)。单核版本已从 codex/memory-management 交付 main，提交 8f1e1fcd55e25547bded7eb55ce4cc80e9954077，[旧版正式机器回执](memory-management-acceptance-2026-11-29.json)保持不变。本次扩展在独立分支 codex/memory-smp-numa-swap 完成，以该提交为基线；SMP/跨核 TLB、NUMA、热插拔、显式大页和磁盘 swap 已通过全部七阶段同源冻结验收，验收后交付 main、同步双远端。测试身份、完整输出和源码 Git blob 身份见[扩展正式机器回执](memory-extensions-acceptance-2026-11-29.json)。

当前实现是**有界、支持多 CPU、4 KiB 基页和显式 2 MiB 大页的内存管理模块**：无分配安全策略、真实 x86-64 硬件适配、显式宿主文件授权适配。默认宿主 Shell 继续使用宿主内存；模块 API 不接管 Windows/Linux 进程的页表或分配器。

本账本的旧独立裸机入口保留用户权限探针及原验收镜像。后续[用户程序运行模块](user-runtime.md)新增统一镜像，将静态 ELF、Ring3 IRQ/syscall 和本内存后端接到同一 Runtime；不再以“两个镜像尚未合体”描述该新入口。旧镜像仍不能同时持有同一段 RAM。统一镜像的任务页、内核堆 backing 都由同一 PhysicalMemory 管理，没有新建 FramePool；TaskKey、代际、停止凭证与全核非活动 CR3 门直接复用。上述为统一镜像 V1 的 BSP 用户调度与 AP TLB 服务范围。后续用户环境 V2 已增加双核 Ring3/IRQ/IPI迁移及逐CPU TSS/trap栈；以[用户运行账本](user-runtime.md)的新同源验收为准，不挪用本内存快照证明新用户态能力。

## 实现清单

| 职责 | 实际实现 | 验收入口 |
|---|---|---|
| 物理内存 | 固件地图、部分页排除、保留区优先、坏页隔离、单页/对齐连续页、保留水位、引用及 pin | physical.rs、策略测试、firmware_map |
| 所有权 | 池/空间/对象实例与代际；非 Clone 页/连续页/pin/堆句柄；溢出拒绝，失败返还拥有句柄 | 跨实例、代际复用、计数耗尽守卫 |
| 堆 | 对齐 first-fit、有界 extent、释放合并、容量/元数据耗尽分型；硬件 GlobalAlloc 真正支持 Box/Vec | heap.rs、kernel_heap |
| 地址空间 | VMA、重叠/范围/canonical 检查、逻辑页配额、READ/WRITE/EXECUTE 与 W^X、整区域 protect/unmap | virtual_memory.rs |
| 页表与缺页 | CR3、4 KiB PTE、U/S/RW/NX、CR0.WP、逐 CPU CR3 重载及 IPI ACK；CR2/PF 错误码；按需清零与 COW | demand_zero、cr3_isolation、copy_on_write、Ring 0/3 探针 |
| 共享 | 共享对象/页引用；最后映射撤销后对象仍保留数据，显式 close 才撤销 | shared_alias、对象生命周期守卫 |
| 文件映射 | 授权 OpenFile、统一 cookie/页缓存、共享脏页/私有快照、回写重试、部分 EOF | file_backend.rs、真实文件系统往返 |
| 压力 | 文件缓存→私有页有界 RLE→显式 swap→typed OOM；pin/共享/槽满与失败成本分型 | resolve、reclaim_one、swap_one、硬件缺页恢复 |
| SMP | INIT/SIPI 启动 AP、xAPIC IPI、全 CPU TLB ACK、跨核活动 CR3 证明、并发内核堆 | smp.rs、smp_heap、smp_tlb_migration、smp_active_reclaim |
| NUMA | ACPI SRAT/SLIT、Bind/Prefer/Interleave、距离回退、共享别名整体迁移、动态 aperture 修正 | numa.rs、extensions.rs、numa_interleave |
| 大页/热插拔 | 真实 2 MiB PDE、拆分小页保护；稀疏高地址 RAM、排空凭证、pin 阻塞与设备删除确认 | huge_2m_split_wp、dimm_hot_add、dimm_drain_eject |
| 磁盘 swap | 实例/槽代际、页校验、三次持久化屏障、失败隔离；ATA 与授权 FileSwap | swap.rs、disk.rs、ata_swap_fault_restore、真实文件往返 |
| OOM | 先完成回收，再返回 typed victim/拒绝；保护任务不被选中；停止且 off-CPU 与非 active CR3 双门 | pressure_oom、stopped_reclaim |
| 拷贝与统计 | 逐页权限检查、部分进度；committed/resident/compressed/缓存/引用/pin/高水位分列 | TransferError、Usage、VmStats、HeapStats |

源码入口：

- [导出](../src/memory/mod.rs)、[物理页](../src/memory/physical.rs)、[堆](../src/memory/heap.rs)。
- [地址空间与压力](../src/memory/virtual_memory.rs)、[压缩](../src/memory/compression.rs)、[平台契约](../src/memory/backend.rs)。
- [文件授权和 FileSwap](../src/memory/file_backend.rs)、[文件往返守卫](../src/memory/file_tests.rs)。
- [NUMA 拓扑](../src/memory/numa.rs)、[迁移/热插拔/大页](../src/memory/extensions.rs)、[swap 协议](../src/memory/swap.rs)、[扩展守卫](../src/memory/advanced_tests.rs)。
- [多核/全核 ACK](../src/memory/baremetal/smp.rs)、[AP trampoline](../src/memory/baremetal/ap.S)、[ACPI 发现](../src/memory/baremetal/acpi.rs)、[ATA](../src/memory/baremetal/disk.rs)、[硬件扩展探针](../src/memory/baremetal/extended.rs)。
- [裸机程序](../src/memory/baremetal/main.rs)、[启动/异常](../src/memory/baremetal/boot.S)、[硬件边界](../src/memory/baremetal/machine.rs)、[页表](../src/memory/baremetal/paging.rs)、[分配器](../src/memory/baremetal/allocator.rs)。

## 容量、计量与失败语义

策略参数 F/V/M/C 指定物理页数、区域/对象槽、映射/缓存槽和压缩槽，地址空间上限 16。普通分配遵守保留水位，受保护分配与内核 backing 仍扣同一物理池。VMA 登记时按逻辑页计 commitment；共享/fork 在每个空间分别计逻辑预算；PhysicalStats.resident 只按实际帧计算，重叠视图不能相加。

当前硬件配置：32768 个物理页元数据槽，初始 64 MiB RAM，2 CPU / 2 NUMA 节点；16 空间、32 VMA/对象、1024 映射/缓存槽、8 压缩槽、16 swap 槽。页元数据槽可承接稀疏高地址，测试通过 ACPI 控制器和 QMP 将 4 GiB 处的 16 MiB DIMM 加入同一物理池。固件保留/坏页、启动数据、内核静态元数据/页表/TSS/栈和模块 payload 均排除；初始跟踪窗口外的固件保留区也保留否决权。排除区账本最多 128 项，容量不足拒绝初始化。尚未上线的候选元数据槽不等于可分配 RAM。

硬件每空间预留页表，支持 [0x40000000, 0x40800000) 这 8 MiB 用户虚拟窗口。范围外 prepare 返回 Capacity。populate_huge 只显式填充对齐的匿名 512 页，由同节点、物理连续且 2 MiB 对齐的 PageRun 提供；映射账本仍逐 4 KiB 计量。单页权限/撤销操作先拆分真实 PDE 并全核失效，再改小页。它不是透明大页自动合并器，也不保证碎片化后一定取得连续帧。

内核 identity 页零不映射，text 为 RO+X、rodata 为 RO+NX，其余 RAM 为 supervisor RW+NX。新细页表先构造完再发布，不能在切换中把正在执行的代码设 NX。SIPI 代码页复制后临时 RO+X，所有 AP 上线后恢复 RW+NX，参数放在不同的 NX 页。

每个压缩槽最多 1024 编码字节，槽/元数据构造前已存在，裸机归启动保留。不可压缩页保持 resident；槽满、pin、多引用拒绝压缩。无映射匿名共享对象不能作为干净文件缓存丢弃。resolve 先真实回收/压缩再重试；PressureCost 保留释放帧、编码字节、完成回写页数，失败返回 ResolveError。只有配置 Swapping 后端才启用磁盘回退；未配置返回显式阻塞。SwapFailure 同时携带错误和已尝试设备字节/flush，失败也计入 PressureCost；不能把写入失败报告成零成本。

COW 旧引用在新页写好并安装/失效 TLB 后释放。fork 的后端准备先于父页降权；锁定页、压缩页或换出页返回 Busy，显式 unpin/恢复后再 fork。protect/unmap 以完整 VMA 为单位；pin 阻止在线撤销；任务停止并切离 CR3 后 destroy 可撤销其 pin 和私有页。共享对象不因一个任务退出而丢失。

2026-11-29 用户运行 V3 接线修订：原严格 pin() 保持拒绝 COW；用户拷贝使用 pin_access(id,address,Access)，读允许固定共享 COW 帧，写先正常完成 COW。读 pin 存续时禁止写升级、fork 和撤销，即使另一所有者退出、引用只剩1也不能绕过。父子在世/回收后均可从只读 COW 缓冲区执行 write syscall；新增必要性反例与当前快照证据归[用户运行账本](user-runtime.md)，不改本文件历史内存回执。

同轮裸机/data持久卷暴露 ATA 固定轮询次数提前超时；后续诊断又实测FLUSH CACHE（0xe7）忙碌超过5秒，撤回“统一五秒足够”的判断。共享 ATA PIO 后端通过独立 PIT channel 2 校准 TSC，Phase明确区分普通Ready/Data/Complete的5秒及Flush的15秒期限；恢复speaker/gate状态，不依赖被trap屏蔽的调度tick。独立flush首档参考已读取的Linux v6.12 drivers/ata/libata-eh.c:102–108，不将其称为ATA规范强制时限。真实错误即时返回并打印phase/状态/耗时，期限耗尽仍失败，不自动重发不确定flush；未改系统配置。六秒真实flush暂停与退回五秒的编译后对照、当前快照证据归[用户运行账本](user-runtime.md)，不把旧内存回执说成已重新执行。

GlobalAlloc 的 256 KiB arena 通过 kernel_allocate 获得 64 个连续帧，生命周期内持有 PageRun；1024 extent、512 分配记录也是有界保留成本。元数据耗尽与 arena 容量/碎片不足分型，不向宿主或第二个默认池回退。分配、释放和统计通过跨 CPU 锁串行化；本 CPU 重入与其他 CPU 争用区分，争用期间允许服务 IPI，不能误报成 OOM。

TransferError.completed 是已复制字节数，不能把跨页失败当作整次无效果。SyncError.completed_pages 保留已完成页数；失败页保持 dirty，下次只重试剩余 dirty 页。close_object 不是事务：可能先完成部分回写/释放再失败；对象仍登记，未完成 dirty 页保留，可查询统计再重试。

## 文件系统边界

默认 Cargo feature memory-host 导出 FileBackend 和 FileSwap，只接受已经授权的 OpenFile，不打开 ambient 路径。登记时拒绝 write-only、append/truncate 模式、空文件、重复 cookie/对象别名；身份不确认也拒绝。read_at/write_at/sync_data 继续经过原租约、权限、配额及实际 I/O 计量门。

授权时冻结文件长度：尾页到 EOF 后填零；回写只写原有效字节，padding 不扩大文件；外部长度变化明确失败。PartialIo.completed 保留已完成字节；writeback 失败保持 dirty，支持整页重试。

同一 VM 域内共享 cookie/页缓存，私有映射从当前缓存取得独立快照。**不保证与域外描述符同时写入、外部同长度修改或宿主 mmap 的缓存一致性**；调用者须持有文件使用权并把映射写入路由到本域。Shell 尚无 mmap/syscall，不能宣称所有文件写入已接管。裸机普通文件映射 load/store 仍明确 Unsupported；文件映射回写证据来自 Windows/Linux OpenFile。裸机 swap 使用独立 ATA PIO 块适配，不能将其扩展成已实现通用文件系统驱动的声明。FileSwap 消费已授权 ReadWrite+Preserve 描述符和扇区子窗口，固定长度并继续使用原 read_at/write_at/sync_data 权限、租约和 I/O 计量门；外部 resize 及越界拒绝，窗口之外哨兵保持不变。调用者须独占该窗口，不能与其他映射或描述符写入重叠授权。

## 复现命令与证据

在仓库根目录、已有 Rust 目标及已校验 QEMU/Zig/Linux 平台 kit 下依次执行：

~~~powershell
python -X utf8 -u tools/memory/acceptance.py policy
python -X utf8 -u tools/memory/acceptance.py windows
python -X utf8 -u tools/memory/acceptance.py build-kernel
python -X utf8 -u tools/memory/extended.py
python -X utf8 -u tools/memory/acceptance.py negative
python -X utf8 -u tools/memory/acceptance.py linux-build
python -X utf8 -u tools/memory/acceptance.py linux
python -X utf8 -u tools/memory/extended_report.py
~~~

[验收入口](../tools/memory/acceptance.py)、[Linux VM](../tools/memory/linux.py)、[必要性反例](../tools/memory/negative.py)、[多核硬件验收](../tools/memory/extended.py)、[扩展正式汇总](../tools/memory/extended_report.py)。构建/夹具/VM/阶段回执都在 target/memory，平台 kit 沿用已有目录；不改宿主系统配置、不建定时任务。

Windows 使用 -X utf8 保证 QEMU 串口及测试输出可打印。GBK 控制台可能因启动日志中的 Unicode 字符使读取线程退出并阻塞虚拟机；这类启动失败不计测试通过，修正调用编码后须重新执行完整 Linux 阶段。

- 策略同时编译 no_std 核心与共享调度策略；调度测试不充作内存专项。
- Windows/Linux 根 crate 内存专项和任务运行时回归逐项比对身份，并非整个文件系统整树复验。
- 硬件必须 debug-exit 33、完整场景名及接受标记；权限探针记录 CR2/PFEC/CPL，不只查 PTE 位。
- 反例只改 target 中的副本：编译成功后必须命中指定业务断言；编译失败/超时不计通过。WP/NX/TLB 摘门同样须启动后命中断言。
- 正式 JSON 只汇总同一源码快照，保存测试身份、完整输出、命令、二进制摘要与源码 Git blob 身份，再导入比较。旧模块回执保持原样，不外推给新源码。

## 多核扩展冻结验收结果（2026-11-29）

七阶段均对应 324 个源码/构建/验收文件的同一原始字节快照，SHA-256 为 fd1beb9d0b60ed6989860977e26874291a27466e6e5adc7a81b7164a76249ee6；正式 JSON 已生成、重新导入并核对等价。旧单核 JSON 保持原样。

| 入口 | 实跑结果 | 证据边界 |
|---|---|---|
| policy | 90 通过、0 失败、0 忽略 | 内存专项 53 + 共享调度策略 37；no_std 与测试均严格编译 |
| windows | 109 通过、0 失败、0 忽略 | 内存专项 58（含 5 项真实文件系统往返/授权守卫）+ 调度 51；全目标严格 Clippy、默认 build 通过 |
| linux-build / linux | 109 通过、0 失败、0 忽略 | 严格 Clippy；GNU ELF 在 Linux VM 实跑，测试身份与顺序逐项匹配 Windows |
| kernel-build / extended-hardware | 24 场景通过、29 次 PF、exit 33 | no_std 严格 Clippy/build；真实双 CPU/双 NUMA 节点、2 MiB PDE 拆分、16 MiB DIMM 排空/删除与 ATA swap |
| negative | 26 个必要性反例通过 | 23 个策略门 + WP/NX/远核 TLB 3 个硬件门；先编译成功，再命中指定业务失败 |

Linux 仅一个 boot_id，来宾 ELF 摘要匹配构建产物，正常关机 exit 0，基础镜像未变。硬件 swap 的 4096 字节页由宿主读取原始盘逐字节核对；DIMM 须同时取得 DEVICE_DELETED 和空设备列表。摘掉远核实际 CR3 刷新、保留 ACK 后，AP 读旧值 4660 而非 22136，指定断言失败。离线期间重配拓扑与写后 Unsupported flush 两条边界也完成先红后绿和编译后反例。

19 个变更 Rust 文件定点 rustfmt --check、6 个 Python 工具 compile() 与 git diff --check 通过。Windows/Linux 及 policy 中重叠的测试不相加冒充独立测试总数；本轮是内存与调度受影响范围回归，不是文件系统整树重新验收。早期启动 NX 切换、SIPI 页权限和 NUMA 压力连续区假设修正后，重新执行全部七阶段；此前首验不用于最终源码背书。

## 单核历史冻结验收结果（2026-11-29）

本节只对应旧提交及旧 JSON，不作为扩展源码的验收结果。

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

单核版本曾未实现 SMP/TLB 广播、NUMA、热插拔、大页和磁盘 swap；这些已在扩展中接线，不能继续沿用“均未实现”的旧判定。静态 ELF/有界 syscall 已由后续用户模块接入；通用动态装载/POSIX、完整 CPU/设备 S4、宿主透明 mmap 和透明大页提升仍未实现。RLE 不宣称生产压缩比，QEMU 不作为生产硬件性能/实时认证。后续 I/O/驱动须通过本内存 API 接入，不得另建绕过共享预算的池；旧正式回执保持其历史快照不变。

- 2026-11-29：建立独立模块/分支与单一能力账本，完成从安全策略到真实 CR3/PF/权限/堆的接线，增加 OpenFile 授权、压缩压力及停止回收；七阶段同源冻结、双平台各 87 项回归、15 组硬件场景与 15 个必要性反例全部通过，正式回执已生成并往返验证。

## 扩展同步、拓扑与持久化约束

策略最多 8 NUMA 节点、16 CPU、32 条内存 affinity；原始 proximity domain 不能当数组下标。SRAT/SLIT checksum、长度、启用位及范围校验后才发布。Bind 不跨节点，Prefer 的远端回退含实际节点和距离；Interleave 严格限制在指定掩码内，本地即使距离相同也优先。动态 DIMM 事件可拆分固件 hotpluggable aperture，并更新实际节点，不改其余地址的归属。固定容量和线性扫描是明确成本，QEMU 距离不是物理 NUMA 性能测量。

manager 和堆均使用 SMP 锁；等待时服务 IPI。IPI handler 只按 epoch 检查目标 CR3、执行本地失效、发布 ACK 和 EOI，不能取 manager 锁。后端 install/remove 返回前等待全部在线 CPU 确认，超时 fail-stop，绝不继续释放旧帧。跨 CPU CR3 切换也参与同一串行化；destroy 需要调度停止凭证和所有 CPU 已切离该地址空间两道证据。共享/缓存别名先全部撤销并确认，再复制、发布新页，最后放旧引用；pin 和未知外部所有者阻止迁移。AP 探针以 Ring 0 执行，共享同一内存管理器；Ring 3 权限回归在 BSP 执行。本镜像不声称提供完整 SMP 用户态任务调度、AP Ring 3 TSS 栈管理或 CPU 热插拔。

begin_offline 返回带池实例和代际的非 Clone 凭证，立即排除新分配；drain_one 每次最多提交一页，pin/内核 backing/目标节点不足时保留已完成进度。finish_offline 必须零引用且零 pin。凭证存续期间禁止 configure_topology，排空中和已离线均适用，防止节点重配使凭证失效。online 消费凭证，平台须先确认设备实际存在，不能将纯策略 online 当设备热添加。本次驱动轮询 QEMU ACPI memory-hotplug 控制器插入/移除标志；排空完成后才发 eject，宿主须看到 DEVICE_DELETED 且 query-memory-devices 已移除 DIMM 后才准许 guest 退出。当前不是通用 ACPI AML/SCI 解释器。

每个 swap 槽用 9 扇区；先失效旧 header 并 flush，写 4096 字节页并 flush，最后提交含 store/slot/generation/checksum 的 header 并 flush。每次成功逻辑设备写入 5120 字节、3 次 flush。任何一次写入或 flush 失败就隔离该槽，保留原 RAM/PTE；读取先暂存并验证 header/页 checksum，再发布内容。13 个写入/屏障失败位置和 9 个读取失败位置分别注入测试。只有 Unsupported 且尝试 I/O 全为零才视为未配置后端；写入后 flush 返回 Unsupported 仍报告 SwapFailed，保留 512 字节、1 次 flush 的尝试成本。SwapIo 是尝试提交给设备的逻辑字节/屏障数，不是闪存实际物理写放大或断电实验数据。

swap 只处理独占、未 pin 的 resident 私有页；共享页和内核堆 backing 不会偷偷换出。压缩优先；恢复从同池分配页，读回/校验成功并安装映射后才释放 swap 槽。FNV64 只检测意外损坏，不提供加密或恶意篡改认证。槽台账仅存于本次运行内存，未实现重启恢复/休眠镜像；真实磁盘往返不等于 S4 休眠。ATA 验收磁盘由 runner 在 target 创建，测试不访问宿主真实物理盘。

官方接口依据：Intel 64/IA-32 SDM 的 INIT/SIPI、APIC 与分页失效约束；QEMU 官方 docs/specs/acpi_mem_hotplug.rst（0xa00 控制器、插入/移除事件与 eject）和 QMP device_add/device_del/query-memory-devices。具体接口与本轮实测输出保存在扩展正式回执中，旧回执不改写。

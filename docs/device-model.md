# 设备模型、总线与驱动框架

2026-11-30 Socket组合修订：设备[IRQ汇编](../src/device/baremetal/irq.S)和用户[context汇编](../src/user_runtime/baremetal/context.S)显式声明各自64位可执行段并恢复进入前的段状态，避免global_asm拼接顺序把MSI-X入口放进不可执行rodata。故障诊断及链接后入口段检查归[网络唯一账本](network.md#ring3-connected-udp4-能力与原-runtime-生命周期)和[Socket验收入口](../tools/network/socket_acceptance.py)；原平台回执不改写。

2026-11-30 统一用户内核IRQ增量：[路由策略](../src/device/interrupt/routes.rs)及原irq边界按实际向量分发，PIC取全部来源并集，用户trap沿用原XSAVE/FXSAVE与FS保护。原双核Ring3、共享块设备与双VirtIO原始帧的共存、退出reset回收及必要性对照归[网络唯一账本](network.md#统一用户内核的多来源-irq-与原始帧共存)与[新回执](network-unified-irq-acceptance-2026-11-30.json)；不外推为用户网络Socket、NIC MSI-X、多队列或网络VT-d。

2026-11-30 网络Runtime DMA增量：[DmaMemory](../src/memory/dma_memory.rs)为sealed受限接口，仅原PhysicalMemory及原MemoryManager实现；Runtime::dma_memory不交出VMA/task页令牌或Backend。设备Dma及VirtIO可直接用原池，发布/停止/reset/busmaster门保留。独立BSP supervisor的网卡证据、共享成本及未接统一用户内核/Ring3的边界归[网络唯一账本](network.md#原-runtime-内存池中的真实-nicdma)与[新回执](network-dma-acceptance-2026-11-30.json)；本页历史回执保留。

## 当前平台扩展状态（2026-11-30）

**本轮1～7已完成下表所列有界实现及32阶段同源验收。** 开发来源codex/device-platform，交付基线为2aa6a84d512770eb1c3db6fd3284afcf86d7e8e0；[本轮正式回执](device-platform-acceptance-2026-11-30.json)记录同一500份构建输入。旧17阶段回执继续冻结，只证明原有界框架。当前能力、成本和剩余边界以本节为准；下方“原框架历史验收”保留旧快照，不把历史缺项继续当成本轮未实现项。

入口仍为 [src/device/mod.rs](../src/device/mod.rs)，共享策略保持安全Rust，MMIO/IRQ/DMA只在独立 [baremetal crate](../src/device/baremetal/Cargo.toml)。本轮复现入口为 [platform.py](../tools/device/platform.py)，产物进入 target/device-platform。

| 用户要求 | 当前实现及实际证据 | 边界 |
|---|---|---|
| 1. 集成异步 I/O | [async_io.rs](../src/user_runtime/async_io.rs) 持有原 TaskKey/Pid/SpaceId/能力与 IoPermit；提交后睡眠，IRQ消费完成并唤醒；两个真实Ring3异步块读请求、AVX/SSE、首启重启均纳入本轮正式回执 | 256字节用户bounce；不得重放已发布write；完成重验能力和页权限；取消不等于DMA已停 |
| 2. 中断 | [interrupt.rs](../src/device/interrupt.rs)、[irq.rs](../src/device/baremetal/irq.rs)：MSI、MSI-X、共享INTx；真实EDU MSI与VirtIO共享IRQ/消息中断已过 | PIC INTx与xAPIC消息向量；不包含中断重映射、任意APIC拓扑 |
| 3. 多设备并发 | [fleet.rs](../src/device/baremetal/fleet.rs)：两设备、各两队列、8个同时在途请求；共同原IoShaper，预算拒绝前不发布描述符 | 显式容量，不宣称无界设备/队列；常规单Stack块接口仍一次一个扇区 |
| 4. 固件及总线 | [firmware.rs](../src/device/firmware.rs)、[devicetree.rs](../src/device/devicetree.rs)：ACPI MCFG/DMAR、PCIe ECAM逐槽parity、DT v17及多层非identity ranges；真实xHCI/HID、ICH9 SMBus I²C/EDID及PL022外部SPI Flash | 普通1/2 cells地址转换；PCI三cells空间显式Unsupported；SPI为ARM MPS3控制器探针，不是ARM整机移植 |
| 5. 生命周期 | 突拔后VT-d撤销/失效/排空再回收；两个独立PCIe root-port下新实例重插；VirtIO resize拒绝旧generation；NVMe D3hot/D0、停止后BAR重分配及真实ACPI S3 | S3限单BSP/NVMe探针；BAR重分配使用明确预留窗，尚非通用bridge-window分配器；不外推全用户SMP休眠 |
| 6. DMA硬件隔离 | [iommu.rs](../src/device/baremetal/iommu.rs)：Intel VT-d default-deny、每RID独立域、4级48位页表、缓存失效及drain；真实跨设备越权拒绝、撤销缓存、跨2MiB叶表；常规VirtIO/AHCI/NVMe及双核Ring3、E1000、xHCI已接入 | legacy转换表；4生命周期domain slot、64表页；RMRR、ATS、device-IOTLB及传统桥RID合并显式拒绝；ExplicitUnisolated分支单独标明，RequireVtd缺硬件拒绝 |
| 7. 实际驱动 | [ahci.rs](../src/device/baremetal/ahci.rs)、[nvme.rs](../src/device/baremetal/nvme.rs)、[xhci.rs](../src/device/baremetal/xhci.rs)、[e1000.rs](../src/device/baremetal/e1000.rs)、[display.rs](../src/device/baremetal/display.rs)；块读写/flush/重启、USB按键、双网卡40帧、显示307200像素逐一核对 | E1000为82540EM同步TX/8 RX ring，未接用户网络ABI；Bochs LFB为2D帧缓冲，不是3D GPU；原VirtIO网卡归[网络账本](network.md) |

### 资源与失败契约

- DMA继续来自同一个 PhysicalMemory，不另建物理池。单lease最多8页；常规VirtIO/AHCI/NVMe、E1000、xHCI分别按实际队列需要分配，仍受Dma总额度约束。
- RequireVtd、ExplicitUnisolated以及实际Protection为显式枚举，缺DMAR/不支持RMRR/合并RID桥时不静默降级。设备缺席与超时不能构造停止证明。
- 已发布lease由Stack或IOMMU域唯一持有；控制器真实reset及禁master读回，或IOMMU撤销上下文、缓存失效与硬件排空证明之后才允许归还原池。
- xHCI输入与E1000收发使用调用者原IoShaper；预算拒绝不得发布ring。短RX输出不消费descriptor，也不修改输出或增加费用。驱动失败不会悄悄新建Scheduler绕预算。
- 集成Ring3硬件入口当前为外部能力对象4的有界块读探针，读取所选盘尾扇区并按用户长度copyout；用户异步状态机同时验证write复制/取消，但未将VFS、swap或用户块写全部改为异步。原同步块后端保持单列验收。
- ACPI必须验checksum，DMAR显式scope优先，桥路径逐级校验；DT请求全span必须落在单个合法ranges窗口内。固件不能自动授予DMA权限。
- 固件发现必须先于撤销BIOS page0映射；缓存已验证RSDT后仍重验表，保留用户内核空页保护。

### 集成回归中修复的暂停竞态

终端信号或远端CPU可在当前上下文进入int 0x80、尚未执行系统调用时暂停任务。此时硬件已把返回RIP推进到指令之后；若直接调度离开，SIGCONT后会跳过该调用。用户内核现在仅对这一“尚未处理且已Suspended”的入口回退两字节，恢复后重新进入；终止上下文不重放，已提交设备请求也不重放。

[platform_resume.py](../tools/device/platform_resume.py) 在target副本的长休眠系统调用入口强制SIGSTOP，以确定性验证此路径：首启与重启都必须出现DEFERRED_SYSCALL_STOPPED及DEFERRED_SYSCALL_REPLAYED，并完整通过原19组用户场景。再只摘除RIP回退赋值、重新构建并通过严格Clippy，必须以DEFERRED_SYSCALL_REPLAY_REQUIRED断言失败；编译失败、超时和其他失败不算摘门成功。该强制探针仅替代副本的一次Ctrl-Z，正常24次Ring3启动仍通过真实UART验证Ctrl-Z/Ctrl-C。

Shell诊断行原先按前缀、逐位数字及换行分别发出多个write，双核父子任务可把foreground与error行交错。现在将七类有符号数字诊断格式化到64字节局部缓冲，用一次el_write_all调用提交完整行；验收仍保留严格error行匹配。[platform_diagnostics.py](../tools/device/platform_diagnostics.py) 编译生产原函数，核对七个实际前缀和五个数值（含i64两端）共35组字节及单次helper调用边界；仅拆开最后一次helper调用、字节保持相同的反例须命中SHELL_DIAGNOSTIC_NOT_ATOMIC。该对照证明格式化函数的提交边界，不承诺底层短写或UART错误时的行原子性；普通多次write的用户文本仍允许进程间交错，不宣称终端按进程整段串行。

网络来源分发反例只跳过第二来源的完成计数，继续读ISR确认电平中断。跳过整个ISR读取会造成中断风暴、令deadline断言无法运行，不能冒充来源门的必要性证据。当前判据仍要求编译与严格Clippy成功、真实QEMU以NIC_RX_EVENT_DEADLINE退出35；超时不计通过。

原设备兼容验收还发现resize探针曾复用原VirtIO的device=v入口，令正常启动误入等待QMP控制的分支。新增探针现使用独立device=R，外部验收仍保留v模式名；原VirtIO入口及9次既有设备启动与真实QMP block_resize均分别重跑，避免新探针改变原启动协议。

### 本轮正式验收

- 构建输入500份，原始bytes冻结SHA256为644aa3c112d9939b46f278b6c6dd3ffa148fd6381f430e9d5e586af338fb3049；32个阶段逐份比较同一清单，完成后再次核对源码未变。
- Windows与独立Linux来宾各507项相关库测试，逐项名称和顺序一致：设备75、内存58、调度56、用户运行时150、网络168。Windows另跑fd_cli 5项、execution_cli 26项、task_runtime 6项，共37项宿主集成；均0失败、0忽略。
- 安全策略独立device harness 75项、user harness 144项及两条no_std构建通过；Windows/Linux严格全目标Clippy、各硬件后端严格Clippy、默认构建与格式检查通过。
- 正例启动共71次：平台20、外设5、原设备9、六种用户内核后端24、网络10、强制暂停恢复2、ARM外部SPI从设备1。Linux验收另为一个独立来宾，测试后正常关机exit0，基础镜像未变；不将QEMU覆盖外推为实机兼容。
- 本轮19项摘门对照全部先编译成功，再以指定运行断言失败；硬件变异同时通过严格Clippy。另有1项SPI缺失外部从设备的独立反例。Shell格式化函数核对35组字节与helper调用边界；正常24次用户内核启动保留真实UART作业控制。
- [正式JSON](device-platform-acceptance-2026-11-30.json)为4344499字节，SHA256 266a3c288d5f11541f5da09ad6c0a08aab60b3c3c8afd77bb55c7a8a0f8cf461；已重新导入并比较完整对象，非仅可读摘要。旧22份正式回执内容保持不变。

### 本轮可运行命令

在项目根目录执行；全量入口为python -X utf8 -B -u tools/device/platform.py all，已有阶段回执的重新导入汇总为python -X utf8 -B -u tools/device/platform.py report。所有产物和摘门副本只进入target/device-platform，不访问宿主物理盘：

    python -X utf8 -B -u tools/device/platform.py device-policy
    python -X utf8 -B -u tools/device/platform.py policy
    python -X utf8 -B -u tools/device/platform.py host
    python -X utf8 -B -u tools/device/platform.py linux-build
    python -X utf8 -B -u tools/device/platform.py linux
    python -X utf8 -B -u tools/device/platform.py platform-build
    python -X utf8 -B -u tools/device/platform.py platform-vm
    python -X utf8 -B -u tools/device/platform.py peripherals
    python -X utf8 -B -u tools/device/platform.py spi
    python -X utf8 -B -u tools/device/platform.py negative

Ring3 INTx、MSI-X、VT-d分别执行user-build/user-vm/user-sse、user-msix-build/user-msix/user-msix-sse、user-vtd-build/user-vtd/user-vtd-sse。构建回执校验全src/tests/tools原始bytes，源码改变必须重跑，不能拿旧binary通过。摘门必须先编译成功，再核对指定运行断言；编译错误、超时或其他断言均不算成功。

### 本轮仍未认领的范围

广泛实机/多主板固件、AMD IOMMU、ATS/PASID/中断重映射、通用PCI bridge-window分配、全用户SMP系统S3、通用USB类驱动与3D GPU未获验收。第8项广泛实机不是本轮1～7的QEMU实现证据；1～7有上表列明的实现和容量边界，本轮汇总只背书正式回执逐项覆盖的范围。

## 原框架历史验收（冻结范围）

本文件是本模块的单一能力、成本、限制和验收账本。入口为 [src/device/mod.rs](../src/device/mod.rs)，块设备硬件操作集中在独立的 [baremetal crate](../src/device/baremetal/Cargo.toml)，网络增量另用[独立网卡crate](../src/device/baremetal/network/Cargo.toml)，复现入口为 [acceptance.py](../tools/device/acceptance.py)。

2026-11-30 状态：**complete（下列 x86-64/QEMU 有界框架实现与验收范围）**。有界 PCI 框架、ATA 适配及现代 VirtIO Block 已通过[17阶段正式同源验收](device-model-acceptance-2026-11-30.json)。开发来源 codex/device-model，交付基线 cdd7af02547a3251aba8de1ec91ded99a5364c2a；本状态不涵盖下列明确未实现的平台和驱动能力。

## 实现与权威归属

| 能力 | 实现入口 | 契约与成本 |
|---|---|---|
| 发现与匹配 | [pci.rs](../src/device/pci.rs)、[registry.rs](../src/device/registry.rs) | 配置机制1扫描256总线及多功能设备，容量不足显式失败；ATA按IDE class，现代块设备仅匹配1af4:1042；后续网络增量匹配1af4:1041及class 2 |
| PCI配置与资源 | [pci.rs](../src/device/pci.rs) | 32/64位BAR sizing期间关闭decode/master，错误时恢复；恢复失败保持decode关闭，status W1C不回写。MMIO/端口/IRQ区间独占，全量预检后绑定 |
| 生命周期 | [registry.rs](../src/device/registry.rs) | namespace/slot/generation不可伪造；Discovered→Bound→Running→Draining→Stopped。Pending/超时保留claims，Stopped且DMA lease为零才能移除 |
| DMA | [dma.rs](../src/device/dma.rs) | 页来自原PhysicalMemory，独占pin、连续页、地址掩码及设备总额度；发布后必须获reset完成证明才能释放。错误pool/registry/owner/lease不消费原所有权 |
| 请求归属 | [virtqueue.rs](../src/device/virtqueue.rs) | split-ring ticket有实例及序列，校验used进度/head/长度/status；取消、超时和畸形完成隔离整队列，reset后旧ticket失效 |
| I/O费用与接口 | [block.rs](../src/device/block.rs) | 调用方提供原TaskKey/IoShaper，未准入不接触设备；失败全额扣费、不自动重试，部分读不copyout。SectorDevice适配原SwapStore，flush收512字节操作费用 |
| 可信硬件 | [baremetal/mod.rs](../src/device/baremetal/mod.rs)、[virtio.rs](../src/device/baremetal/virtio.rs) | ATA复用既有PIO；VirtIO协商VERSION_1/FLUSH/RO、配置queue、发布DMA及复位。先reset status=0读回，再禁busmaster读回，再允许回收 |
| MMIO与中断 | [io.rs](../src/device/baremetal/io.rs)、[irq.rs](../src/device/baremetal/irq.rs) | PCI CF8/CFC地址+数据整对加锁且恢复IF；BSP/AP启动前映射supervisor UC/NX并保留APIC页表。独立探针使用真实PIC INTx，先读ISR ack再EOI |
| 原用户内核接入 | [user_runtime/baremetal/main.rs](../src/user_runtime/baremetal/main.rs) | device-model选择统一ATA，device-virtio选择统一VirtIO；文件与swap共享同一代际DiskHandle、物理池和原Runtime，不新建IoShaper绕预算或重复扣费 |

共享策略模块禁止unsafe；只有硬件crate负责端口、MMIO、DMA内存及IRQ入口。Control/Config/BlockBackend属于内核可信驱动边界，其完成声明需要真实后端证明，不是给Ring3的授权接口。

## 网络驱动后续增量

2026-11-30，f97f3ce轮询里程碑在原Registry/Dma/PhysicalMemory之上新增[net策略](../src/device/net/mod.rs)、[VirtIO硬件](../src/device/baremetal/net.rs)及独立网卡内核；两块网卡共6页pin、轮询used完成和受控reset/reprobe已有专项。完整网络能力、费用边界、52项设备/112项网络测试、12+3项新对照及4次正例QEMU的唯一账本为[网络账本](network.md)，历史证据为[网卡JSON](network-nic-acceptance-2026-11-30.json)。旧17阶段、47项和Linux/用户内核的冻结结果保持历史，不冒充网卡增量已跑这些整合场景；该轮询回执不含网卡IRQ或Runtime集成，IRQ后续增量另见下段。

后续共享INTx增量复用并扩展原irq.rs：保留单来源initialize入口，新增最多4来源分发及每来源事件，网络独立BSP的两NIC可共用PIC IRQ。当前53项设备测试、4项新策略/5项新硬件反例、4次IRQ正例及旧块设备9次启动兼容性统一见[IRQ JSON](network-irq-acceptance-2026-11-30.json)和[网络账本](network.md)；f97f3ce的52项与旧NIC JSON保持历史。本分支仍没有与原用户内核统一IRQ/睡眠唤醒，不把独立NIC和单块设备回归外推为两者在统一内核已并发服务。

## 明确的能力分支

- **独立设备探针**：VirtIO开启真实INTx并验证IRQ计数；每次提交后仍同步检查used ring，尚无异步请求睡眠/唤醒调度。它独占PIC，不与另一个内核的中断控制器共存。
- **双核用户内核**：显式选择Polled，关闭设备INTx并抑制queue中断；在既有Runtime临界区内完成设备请求。双核IRQ抢占、迁移和用户FPU/TLS仍由原用户运行模块处理，不能称为异步设备中断完成。
- **默认旧后端**：未开feature时保留既有ATA路径，单列完整用户回归。宿主Shell不接管主机PCI/物理DMA。
- **停止与错误**：timeout/cancel不表示硬件停止，仍保留已发布DMA；失败初始化保留唯一Stack，reset失败不能通过drop丢掉所有权。请求不隐式重放，读错误不向上层暴露部分buffer。

## 容量与尚未实现

| 项目 | 本次范围 |
|---|---|
| 注册表/claims | 默认32个设备、64个资源声明；可配置无分配表，溢出显式Capacity |
| 硬件发现/激活 | 独立Stack扫描最多64个PCI function，激活一个明确选择的块设备；不猜测其他盘作为降级 |
| DMA/队列 | Stack最多4页DMA，目前VirtIO占一页；每份lease最多4连续页，8个descriptor，一次一个512字节I/O |
| BAR映射 | 仅QEMU 3–4 GiB MMIO aperture，2 MiB supervisor UC/NX映射；保护APIC/IOAPIC区，初始化时AP未运行 |
| ATA | PCI IDE compatibility mode、primary master、原LBA/PIO/flush实现；不支持SATA-AHCI |
| 超时 | PIT通道2校准TSC后按毫秒判deadline；只声明当前QEMU平台，不外推所有真实CPU的时钟同步/漂移保证 |
| IRQ | 原单来源PIC入口保留，网络独立BSP增量支持有界来源共享PIC；接管时关闭固件遗留MSI/MSI-X。无统一Runtime控制器共享IRQ、MSI/MSI-X执行或多队列 |
| 设备移除 | 受控stop/reset/reclaim/remove/reprobe；无突然拔除、运行中PCI重平衡、完整热插拔或电源恢复 |
| 隔离与生态 | 无IOMMU/恶意DMA containment，无USB/NVMe/GPU及VirtIO以外网卡驱动，无广泛实机认证 |

上述未实现项是原框架冻结快照的历史缺口；本轮平台扩展的实现与剩余边界以前面的“当前平台扩展状态”为准。原框架验收不等于全部硬件驱动完成。内存/SMP、用户ABI及有界/data的原限制仍见[内存账本](memory-management.md)和[用户运行账本](user-runtime.md)。

## 验收方法与证据等级

1. **策略与跨平台**：共享源码独立rustc测试与no_std构建；Windows/Linux覆盖设备、内存、任务调度、用户运行和网络五组，逐项测试身份同序核对，全目标严格Clippy和默认build。宿主fd_cli/execution_cli/task_runtime集成另计，不外推整树测试。
2. **真实QEMU设备**：VirtIO/ATA各初启与同盘重启，写入/flush/读取/末扇区/原SwapStore；VirtIO只读盘摘要不变；deadline/cancel/异常完成/无盘；有设备场景均reset回收后重新绑定，拒绝旧代际。
3. **原用户环境**：统一ATA、统一VirtIO、默认旧ATA三后端，各AVX/SSE首次及同盘重启。每次19组原场景，另核对IFUNC/构造析构/dlopen、信号/socketpair、Shell管道重定向/作业控制与持久目录交互。
4. **必要性对照**：副本仅在target内移除单一生产门，编译成功后精确测试必须1项失败。另有两项硬件反例：屏蔽真实PIC路由时IRQ断言失败；放过错误used长度时隔离断言失败。失败退出35不计作正常启动33。
5. **同源与可再导入**：全部阶段包含同一原始bytes摘要；正式JSON保存命令/输出、测试身份、构建摘要、来宾ELF读回、boot_id/正常关机与磁盘证据，写后再导入验证对象相等。改源码须重跑，不能复用旧快照通过。

超时/取消探针发布真实queue但不notify以稳定制造未完成请求，后续执行真实设备reset；畸形完成由内核探针注入共享完成校验器，并非宣称QEMU设备主动产生坏DMA。INTx反例直接屏蔽PIC硬件路由。Linux来宾执行共享库测试，裸机驱动证据来自独立QEMU内核，两者不互相冒充。

## 可复现命令

需要Rust宿主、x86_64-unknown-none及Linux交叉工具链；项目已有platform-tools kit提供QEMU/Zig/Linux镜像。产物只进入target/device-model，验收使用自有raw磁盘，不访问宿主物理盘或用户数据根。

在项目根目录用PowerShell执行：

    $phases = 'quality','policy','windows','build-kernel','baremetal','user-ata','user-virtio','user-legacy','linux-build','linux','negative','report'
    foreach ($phase in $phases) {
        python -X utf8 -B -u tools/device/acceptance.py $phase
        if ($LASTEXITCODE -ne 0) { throw "设备验收失败：$phase" }
    }

原17阶段冻结回执的policy出口为47 passed/0 failed/0 ignored；f97f3ce新增5项NIC策略后为52项，当前再加1项IRQ epoch为53项，须分别看对应回执；positive设备来宾出口DEVICE_ACCEPTANCE_OK（无盘独立标记）/33；用户来宾为USER_ACCEPTANCE_OK/33。negative runner只在所有指定反例均命中后输出DEVICE_NEGATIVE_ACCEPTANCE_OK；report检查全部17阶段，输出DEVICE_REPORT_OK才可认领同源收口。

## 规范溯源与修订

- 采用[OASIS VirtIO 1.2 CS01，2022-07-01](https://docs.oasis-open.org/virtio/virtio/v1.2/cs01/virtio-v1.2-cs01.html)：§2状态/feature/split ring、§4.1.3访问宽度、§4.1.4 PCI配置与capability、§5.2块设备。实际取得版本别名HTML 2677431字节，SHA256 2f366c5ffaf4fd52282930a2f9fe8bdc555fe76de4b32245a46bc3b5f3467649，正文自报CS01；1.3别名返回CSD01，未将其冒称最终标准。
- 4字节对齐common配置中的64位字段按low/high两个32位访问；无notification-data时multiplier为偶数2次幂或零，容量读取前后核对generation。
- 2026-11-30：首轮QEMU发现SeaBIOS遗留busmaster导致接管失败；BSP启动时先关闭decode/master并读回，屏蔽消息中断，再配置新实例，未夺取运行中其他内核的设备。
- 2026-11-30：未发布DMA传错Registry时新增测试实测先释放后panic；现将全部registry/pool校验置于任何pin/page消费之前，并单列摘门验证。
- 2026-11-30：最终17阶段同源验收通过，正式回执保存完整命令、输出、测试身份及来宾证据；历史用户回执保持原始内容，不挪作本模块同源证据。

- 2026-11-30：交付前整合网络main cdd7af02547a3251aba8de1ec91ded99a5364c2a，保留双方README及网络代码，重新冻结435份源码并重跑全部17阶段。Windows/Linux新增覆盖网络41项，合计各342项；首份423文件快照只保留为本机历史，不作最终同源证据。
- 2026-11-30：Windows初次严格Clippy退出0但出现一次增量缓存目录拒绝访问告警；仅验收子进程设置CARGO_INCREMENTAL=0后全目标复验退出0、输出无warning。原输出和复验均保留在正式Windows阶段，未改系统配置或清理缓存。

## 2026-11-30 正式验收结果

| 项目 | 实测结果 |
|---|---|
| 同源阶段 | 17/17；435份源码/构建/工具文件原始bytes一致 |
| 设备共享策略 | 47 passed / 0 failed / 0 ignored，独立no_std构建通过；包含在各平台342项内，不重复累计 |
| Windows / Linux相关库测试 | 各342 passed / 0 failed / 0 ignored；逐项测试身份同名同序，含网络41项 |
| Windows宿主集成 | fd_cli 5、execution_cli 26、task_runtime 6，共37 passed / 0 failed / 0 ignored |
| 构建与质量 | 全目标严格Clippy、默认构建、独立设备内核及三种用户后端构建通过；15份Rust格式、3份Python AST及diff检查通过 |
| 独立设备QEMU | 9次成功：VirtIO/ATA初启及重启、只读、超时、取消、畸形完成、无设备；真实INTx正例计数29和27 |
| 集成用户QEMU | ATA/VirtIO/legacy三后端，AVX/SSE各初启和重启，共12次；每次19场景及原Ring3交互验证通过 |
| 必要性对照 | 23/23：21项策略摘门精确转红，2项硬件反例精确命中IRQ和used长度隔离断言 |
| Linux来宾 | 单boot_id、正常关机、VM exit 0、基础镜像不变；来宾ELF读取摘要与构建产物一致 |

源码摘要：d0ae4043050d75763d90e234ab117a14e195f218590942dd3d0ab61d728b82c8。正式JSON为2199759字节，SHA256 5804891fac4537fb7cd33328d6cf967e39832ad1d62d6732c56347e33c63ee35；写后再导入和JSON对象往返校验通过。复验命令为 python -X utf8 -B -u tools/device/acceptance.py report，出口为 DEVICE_REPORT_OK。

本里程碑采用单一中文提交交付main，两个远端分别推送及读取git ls-remote核对；最终提交SHA以main所属提交及执行账本中的实测回读为准。本次17阶段结果只支持本账本列明的有限平台范围。

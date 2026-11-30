# 设备模型、总线与驱动框架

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

上述未实现项继续保留为后续平台/驱动能力，不能把本模块框架验收通过写成全部硬件驱动完成。内存/SMP、用户ABI及有界/data的原限制仍见[内存账本](memory-management.md)和[用户运行账本](user-runtime.md)。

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

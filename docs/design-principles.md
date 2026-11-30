# ElaraOS 设计原则：无垃圾与流畅

2026-11-30 设备平台约束：设备身份、DMA lease和queue ticket同时验证实例及代际；资源声明先完整预检再绑定。DMA复用既有PhysicalMemory，I/O复用发起者Runtime/IoShaper；集成异步请求沿用原TaskKey与能力门，IRQ完成后重验授权再copyout。取消、超时、畸形完成和PCI absent均不证明DMA已停；只有控制器reset及禁busmaster读回，或VT-d撤销、缓存失效和硬件drain完成后才可回收。RequireVtd缺硬件显式拒绝，不静默退回ExplicitUnisolated。MSI/MSI-X/共享INTx、固件总线、多设备、驱动及有界S3的当前能力与验收状态以[设备账本当前节](device-model.md#当前平台扩展状态2026-11-30)为准；[旧17阶段回执](device-model-acceptance-2026-11-30.json)保持历史，仅证明其原始源码快照。

2026-11-30 六项收口约束：IFUNC和构造/析构只回到Ring3执行，内核保存回调游标，resolver结果须可执行，全部修复后才封RELRO。dlopen沿用原actor/页/I/O预算，独立组窗口先查冲突，TLS重开清零及M:1私有查询同时验证。signal按TaskKey+SpaceId保存可信GPR/FS/FPU帧，停止事件等全CPU切离；管道端点属于原能力表，EOF/背压/SIGPIPE不用外部设备ID替代。cwd/目录操作复用DataRoot或原双bank Journal，子树rename整体提交并同步cwd。六项实现已通过[九阶段同源验收](user-runtime-completion-acceptance-2026-11-30.json)，共享策略229项、Windows/Linux各254项、Windows宿主另37项、AVX/SSE双启动及12项必要性对照通过。完整边界见[用户运行账本](user-runtime.md)。

2026-11-29 PT_INTERP约束：解释器与主程序/四库复用原Runtime、actor、页与I/O预算；16KiB单镜像及80KiB整组上限不扩。PHDR由真实file-backed LOAD推导，CPU先进入解释器，AT_ENTRY仍指主程序；解释器符号独立、自包含，不将用户可写确认字段当内核权限。六个TLS模块的SDK查询与M:1私有复制共同验收；内核仍eager重定位并封RELRO，不承诺glibc ld.so。九阶段同源实测见[解释器正式回执](user-runtime-interpreter-acceptance-2026-11-29.json)，整个模块剩余项仍见[用户运行账本](user-runtime.md)。

2026-11-29 ELF版本符号约束：所有版本表在既有file-backed LOAD内有界解析，32个定义/需求索引、64个aux记录；按实际记录span校验不重叠，支持LLD连续头与分离aux。显式版本同时匹配名称与ELF hash，隐藏旧版不能泄漏给默认查找；强需求先核对指定已授权DT_NEEDED库，不能以其他库、同hash异名或未版本化回退绕过。失败仍由原装载器回滚，TLS与I/O预算复用原权威。九阶段同源结果见[版本符号正式回执](user-runtime-symbol-versions-acceptance-2026-11-29.json)，整个模块剩余项见[用户运行账本](user-runtime.md)。

2026-11-29 多线程exec约束：装载/preflight失败保留旧线程；冻结成功后不在Runtime锁内等待CPU，由dispatch同时核对scheduler current与后端CR3再提交。调用TaskKey/Tid和原预算owner保持不变，已退休owner不能复活；staging OOM先回溯原进程，退出/deadline中止必须释放暂存；硬件按TaskKey+SpaceId重建机器上下文。十阶段同源实测见[exec正式回执](user-runtime-multithread-exec-acceptance-2026-11-29.json)，能力边界见[用户运行账本](user-runtime.md)。

2026-11-29 内核用户线程约束：上下文可以有多个TaskKey，但同进程地址空间/能力表/页额度/I/O桶及EDF admission归属保持唯一。双CPU实际执行扣同一C预算，锁继承扣B；初始上下文退出不能释放仍被成员使用的reservation。join必须等目标上下文实际off-CPU，共享空间destroy还必须证明整组停止、全CPU切离及CR3非活动。远端停止后迟到trap只能切离，不能重做I/O或覆盖首次退出状态；本线程增量已通过[九阶段同源验收](user-runtime-kernel-threads-acceptance-2026-11-29.json)，实现与未完成清单见[用户运行账本](user-runtime.md)。

2026-11-29 异常验收约束：真实异常须核对vector/error、ELF故障指令地址与实际操作码，软件int不能替代。专项单核Bochs与默认双核TCG证据分列；正反例的宿主退出码相同也不能替代来宾断言。#XM/#AC已完成两种FPU能力路径及摘门对照，见[用户运行账本](user-runtime.md)。

2026-11-29 用户态 V3：同一 Runtime 统一页/调度/I/O 权威；完整 copy-in 后才有外部效果；装载/继承失败回滚，exec staged 后经全核 CR3 非活动门交换，fork复用COW；退出须全CPU切离与TLB ACK后回收。重定位先验、RW装载后封W^X/RELRO，逐CPU trap栈与TLS隔离。阻塞等待不保留用户pin，显式restart重新授权且不重放已发生的外部进度；用户线程与分配器复用进程预算。宿主可写DataRoot、裸机只读启动卷和显式授权域共享的有界/data分别标明；数据提交先写payload并flush，再发布校验header并flush，不确定失败隔离，写放大计入原I/O桶。该卷不提供持久多用户UID/ACL，不将它替代文件系统的用户/应用归属治理；能力与验收见[用户运行账本](user-runtime.md)。

2026-11-28实现增量：缓存空间回收必须显式授权并报告已付出的删除成本；Store工作集预留不冒充OS内存总量；跨根归档认证验证先于创建，新域重加密，失败不擅自清理。数值网络端点必须显式选择且保留默认loopback，细节见[文件系统当前账本](filesystem.md#filesystem-pressure-portable-2026-11-28)。任务销毁、身份切换、wait与terminate回收自有timer线程，避免只撤观察行而遗留worker，范围与验收见[任务生命周期](task-lifecycle.md)。

历史快照（先于本轮新增源码）：第9/10/11项Windows/Linux VM受影响范围验收完成：显式安全域、多池物理去重、KEK封套轮换、认证发现及数值loopback加密网络FS已实跑。Windows与Linux五核心组均31/0/1（1辅助忽略），新旧两CLI在两平台各1/0；严格全目标Clippy通过。六边界VM突然掉电6/6，7个boot_id互不重复，原子回执与幂等重试通过。宿主物理断电未验证，最新整树长回归依前序决定未重启。完整范围与证据见[第11项权威账本](filesystem.md#linux-vm-acceptance-2026-11-28)。

第8项共享持久块、快照与live overlay已完成当前Windows冻结验收：最新整树1152/0/6、严格Clippy/build、默认程序双启动合并重开通过。实现成本与O(pool)边界保留；旧1084/2/3作为历史保留。当前结果统一见[最新权威账本](filesystem.md#windows-fs78-full-acceptance-2026-11-28)，原实现见[共享卷记录](filesystem.md#shared-live-store-2026-11-28)。

第7项统一空间与IO总账已完成当前Windows冻结验收：全根占用、原生allocation去重、跨进程持久十通道IO、旧FD真实data pin及受管镜像发现均通过；fsstat/full/io/pools双启动核对通过，265文件前后冻结。证据见[最新权威账本](filesystem.md#windows-fs78-full-acceptance-2026-11-28)。

以下保留各历史增量的原快照证据，历史“未完成”描述不作为当前能力判定。

任务租约空间按证据分列：竞争活锁只观察句柄长度，内容保持未验证；缺失/不确认显式报告。统一registered查询复用原门，不把重叠视图相加成物理总量。本增量Windows受影响范围314项相关回归、必要性与默认双进程验收完成。实现和验收以[本轮权威账本](filesystem.md#accounting-task-and-registered-space-2026-11-27)为准。

- **已登记租约控制空间（2026-11-27）**：复用原恢复只读前置门，只计catalog和已验证owner；payload/witness登记及长度不证明身份/内容，类型固定为Unvalidated，不扫描或回收未登记记录。逻辑角色合计不冒充物理union。Windows受影响范围308项相关回归、必要性和默认双进程验收通过；范围与证据见[租约控制空间](filesystem.md#accounting-open-lease-control-space-2026-11-27)。

- **根授权IO独立口径（2026-11-27）**：根标记验证发生在family构造前，使用RootGrantIoScope区分直接open与prepare_open；成功交接后冻结，不并入九条SinceOpen通道，clone复制原授权证据。原门、读取上界与二次验证保留；失败授权不返回DataRoot。Windows受影响范围验收263项相关回归、必要性与默认双进程实跑已通过，完整边界见[根授权IO](filesystem.md#accounting-root-grant-io-2026-11-27)。

- **固定事务控制空间（2026-11-27）**：仅采样原验证门确认的store.owner、可选replace.owner及已持namespace锁句柄，缺seed用NotPublished，不初始化seed、不扫描或回收stage。空lock仍是一条零字节，实际读取归transaction_io；既有namespace门可创建store/lock，不能承诺整条API绝对无写入。本增量Windows受影响范围验收完成：233项相关回归、摘线必要性、默认双进程重开均通过。范围与证据见[事务控制空间](filesystem.md#accounting-transaction-control-space-2026-11-27)。

- **显式应用版本记录空间（2026-11-27）**：只以access登记Application及已验证ledger.archive_versions为权威，复用原owner/manifest/payload及witness门；未知记录不采用，witness别名不二次计，retired_trees只标被排除登记数。缺ledger显式标implicit_ledger，不把未选或未确认legacy降级成零；真实重复验证读取继续归application_version_io，协议角色checked sum不冒充Host物理分配。本增量Windows受影响配对验收及默认程序双进程重开已完成，范围与证据以[版本空间账本](filesystem.md#accounting-application-version-space-2026-11-27)为准。

> 规定系统如何从源头避免积累垃圾、保持响应，而不是事后清理。其他会话实现任何写入、任务或资源相关功能前必须先读本文件。

- **显式日志空间（2026-11-27）**：只从已验证manifest引用枚举，LogPolicy由调用者显式提供并与持久策略核对；默认不选日志，legacy不采用，坏记录整体拒绝。完整payload/journal长度保留未提交尾部，committed正文仅作重叠子视图；查询不修复日志或认领孤儿，实际验证IO归既有通道，四类协议角色的空间之和不冒充物理union。本增量Windows受影响配对验收已完成，证据以[日志空间账本](filesystem.md#accounting-log-space-2026-11-27)为准；Host物理分配、全私有协议空间与跨进程持久IO仍未完成。

## 1. 文档信息与权威入口

- **建立日期**：2026-11-07。
- **来源**：用户要求把 macOS "流畅的真实来源"（内存压力策略、QoS 调度、固定节拍、不积累垃圾）纳入 ElaraOS，并明确拒绝 Windows 式注册表、服务面板、驱动管理器等分散管理面。
- **适用阶段**：ElaraOS 是命令行系统，没有图形页面；本文只写命令行系统能落地的形式。涉及独立内核的部分标注"内核阶段"，宿主原型阶段只做数据结构和文件系统规则。
- **权威关系**：[README](../README.md) 管理项目状态；[模块总览](operating-system-modules.md) 解释模块职责；[命令账本](ubuntu-style-commands.md) 管理命令语义；本文管理**跨模块的设计约束**，模块实现与本文冲突时以本文为准，除非本文被修订。
- **证据边界**：本文对 macOS 机制的描述来自公开技术资料的一般理解，未逐条核验 Apple 当前文档；它们只作为设计参照，不是 ElaraOS 的兼容目标。
- **当前源码核对**：初始快照为2026-11-07；2026-11-15仅更新P2/P4已落地状态与未完边界，不改变七条原则。文件系统测试和运行证据由[单一能力账本](filesystem.md)维护；任务QoS等其他模块仍须单独核对。

## 2. 核心判断

**Windows 需要清理垃圾，是因为任何程序可以往任何地方写、写完不登记。** 垃圾之所以"隐形"，是因为系统不知道那是谁写的、为什么写、什么时候可以删。

**macOS 不需要清理垃圾，是因为它不允许无主写入。** 系统目录只读，应用只能写自己的沙箱，缓存由系统统一管理并可随时清空，临时文件有明确生命周期。

因此 ElaraOS 的规则只有一条根原则，其余都是它的推论：

> **每一个字节写入磁盘时，系统都必须知道它属于谁、属于哪一类、什么条件下可以删除。不满足这三点的写入被拒绝。**

一个系统如果需要"清理工具"，说明它违反了这条原则。ElaraOS 不提供清理工具；出现需要清理的东西时，修写入源头。

## 3. 七条原则

### P1 系统目录只读

| 项目 | 内容 |
|---|---|
| 规则 | `/bin`、`/sbin`、`/lib`、`/usr`、`/boot` 及其子目录在运行时对所有命令只读，包括将来的 root 身份。只有更新事务（P6）能改它们。 |
| 禁止的事 | 应用把自己的文件、配置、缓存写进系统目录；用户在系统目录下 `touch`、`mkdir`。 |
| 允许写入的根目录 | `/home`、`/root`、`/tmp`、`/var`、`/etc`、`/opt`、`/srv`、`/mnt`、`/media`。各目录的写入类别见 P2。 |
| macOS 参照 | Signed System Volume：`/System`、`/usr`、`/bin` 密封只读。 |
| 模块章节 | §13 文件系统、§15.2 隔离、§20 更新事务。 |
| 当前源码 | **已落实普通写入入口的系统只读规则**：`filesystem/policy.rs` 的统一分类门覆盖创建、替换、追加、文件删除、目录删除，root 身份也不能绕过。配置表在 `config.rs`；更新事务入口尚未实现。 |
| 实现位置 | `filesystem/policy.rs` / `backend.rs` / `types.rs`。错误为 `ReadOnlySystemPath`，与根/布局目录自身的 `ProtectedPath` 分开。 |
| 验收 | `mkdir /usr/x`、`touch /bin/y`、`touch /usr/lib/z` 全部拒绝并报系统目录只读；`mkdir /home/x`、`touch /tmp/y` 成功。对照实验：临时摘掉白名单检查，上述命令必须成功，证明检查是必要的。 |

### P2 每个可写目录有明确的所有者和生命周期

| 目录 | 所有者 | 类别 | 删除条件 |
|---|---|---|---|
| `/home/<user>` | 该用户 | 用户数据 | 只有用户自己删；系统永不自动删 |
| `/root` | root | 用户数据 | 同上 |
| `/tmp` | 写入它的任务 | 临时 | 只回收登记的已死任务、且对象归属可确认的临时数据；活任务和未知数据保留 |
| `/var/cache` | 写入它的应用 | 缓存 | 系统可回收已登记的应用缓存，应用必须能在缓存丢失后正常工作；未知数据不按目录全扫 |
| `/var/log` | 系统日志模块 | 日志 | 按大小/条数轮转，旧日志自动删除，上限写在配置 |
| `/var/run` 或 `/run` | 运行中的任务 | 运行时状态 | 新对象强制有效任务租约，按任务登记和存活证据精确回收；活任务及未知/替换对象保留，不按目录启动清空 |
| `/etc` | 系统配置模块 | 配置 | 只有配置命令能写；应用不直接写 |
| `/opt/<app>` | 该应用 | 应用自包含目录 | 删除目录 = 卸载应用，不留任何其他痕迹 |

规则：

- 一个任务只能写自己所有者范围内的目录。应用写 `/home/<user>/.config` 之类的位置必须经过系统接口登记，不能裸写。
- 没有所有者的写入请求被拒绝。宿主原型阶段"所有者"就是当前命令，用户模块落地后变成用户 + 任务。
- "缓存"的定义：删了之后程序仍然正确只是变慢。不满足这个定义的东西不许放进 `/var/cache`。
- **macOS 参照**：`~/Library/Caches` 由系统在存储紧张时清空；`/private/tmp` 启动清理；`launchd` 维护 `periodic` 清理日志。
- **模块章节**：§13、§18.2 日志/配置、§21 日志轮转。
- **当前源码**：`config.rs`集中分类与普通写入门、受管文件/目录持久所有者、任务临时及RuntimeState租约、应用关联data/cache、应用执行域及整组卸载均已接入。应用聚合预算对应Windows历史快照754/0/0；当前新增管理员显式授权的缓存配额压力驱逐，覆盖路径/FD增长、目录创建和副本峰值，已通过Windows串行全目标测试、默认构建和197文件配对指纹冻结。未实现系统磁盘水位或页缓存压力，不将P2全部改判完成；文件系统租约与`tasks.rs`调度职责不同，最新状态见[压力驱逐账本](filesystem.md#cache-pressure-2026-11-26)。本条就地修订先前“尚无应用聚合预算”的过期表述，历史验收数字不外推当前源码。 统一空间/IO总账首增量已接入明确范围的Host载荷、块镜像Device及日志API载荷独立计量、挂载页去重采样，fsstat只提供管理员查询；受管Host空间按(ObjectId, storage_generation)去重，并计同family仍被FD持有的无名旧代，不能据此推断其他进程或私有协议全空间。[显式镜像集合](filesystem.md#accounting-block-images-2026-11-26)按当前受管代去重，只将Clean协议余量报告为格式层空闲，恢复只读余量单列；检查缓存返回前关闭。显式镜像集合213项属于对应历史快照；历史[日志API载荷增量](filesystem.md#accounting-log-body-2026-11-26)严格Clippy、12组相关回归133/0/0、默认构建及207文件配对摘要一致，非all-targets全量；CLI三项内部11进程及独立两进程通过。日志校验读取和失败前传输保留，journal/manifest等协议元数据、sync/resize暂不在该通道内。资源/应用视图重叠，物理占用、块池全局空间/驻留和跨进程持久IO仍未实现，见[总账范围](filesystem.md#accounting-2026-11-26)。
- **空间/IO总账事务增量（2026-11-26）**：共享事务owner校验/写入、恢复辨认与通用私有原子协议stage载荷现使用独立的family计数；普通用户文件仍走Host载荷通道，日志body仍走日志通道。Accounting查询和fsstat也会经过共享事务锁及恢复标记校验，因此查询会计入自身读取，并可初始化事务store owner标记。该事件计量不等于宿主磁盘IO，不覆盖每种协议直接读写、物理占用、同步/缩放或跨进程持久统计；完整口径见[共享事务账本](filesystem.md#accounting-shared-transactions-2026-11-26)。
- **日志控制元数据计量（2026-11-26）**：直接manifest读取与store.owner/maintenance校验、创建另归log_metadata_io；manifest共享stage字节仍归transaction_io，不把hard link/rename发布计算为复制。family clone共享、独立open/进程重置；后续校验失败保留已发生传输。直接accounting API不额外打开日志body/journal/metadata，shell命令记录则另触发日志API；当前验收状态以[metadata单一账本](filesystem.md#accounting-log-metadata-2026-11-26)为准。
- **Host目录表与绑定marker实际IO（2026-11-26）**：V1 files/access、V2 joint、migration读取/恢复比较、ownership store.owner直接读写，以及对象/目录owner marker直接读取归catalog_io。目录表、迁移标记及owned marker的stage读写仍归transaction_io，发布不虚构复制；公共/私有名各自的实际读取分别计数，不能因硬链接而合并事件。报告包含自身catalog/marker读取，不能要求完整IO快照在重复查询后不变。计量共family、独立open/进程重置；坏格式、绑定失败和恢复比较拒绝不退款，内容IO前的类型/权限拒绝不凭空计量。操作pending直接读取已由[intent增量](filesystem.md#accounting-operation-intents-2026-11-26)计入transaction_io；archive/ledger直接读取现已接入后续[version独立计量](filesystem.md#accounting-application-versions-2026-11-26)，version对应217文件历史快照七组178/0/0、严格Clippy及默认build通过；全私有空间和其余直接协议IO仍待补齐。marker增量Windows配对冻结230/0/0及严格Clippy、默认build通过，非全量/断电验收；证据见[marker当前账本](filesystem.md#accounting-namespace-markers-2026-11-26)及[catalog历史冻结](filesystem.md#accounting-namespace-catalog-2026-11-26)。
- **当前Host控制记录空间（2026-11-27）**：只由已验证的V1/V2活跃目录表及其当前引用的文件/目录marker确定成员，逐alias/双marker身份验证先于计数；公共hard link名称不重复计，未知/退休协议不猜测认领。坏记录报错，checked sum溢出不降级为零；records/logical_bytes不能当作宿主分配块。新读取只计原catalog_io，查询后再取事件快照；不新增长期缓存或持久格式。当前Host命名空间控制记录空间已接入fsstat：V1/V2活跃目录表及当前文件/目录身份marker，按协议记录数和逻辑字节分列；13项专项、三进程CLI和五处接线六命令必要性对照通过。221文件配对验收六组213/0/0，严格全目标Clippy零告警、默认build和格式检查通过，前后源码摘要一致；第7项整体仍in_progress。证据以[空间权威账本](filesystem.md#accounting-namespace-control-space-2026-11-27)为准。
- **租约与密钥实际IO（2026-11-26）**：直接open catalog/container验证及task lease/status读写单列lease_io；共用transaction-owner helper检查和shared发布仍只计transaction_io，硬链接不虚构复制。锁竞争分支未读取内容，不得增加内容read_calls；拿锁后校验失败不退回已传输字节。image key实际内容读取归host_payload_io，保留Zeroizing、take33及必须32字节门，计量和命令不含密钥值。clone共享，独立open/进程重置；bootstrap根标记位于family构造前，明确不并入SinceOpen。lease_io与image key计量增量已通过20项核心专项、三进程CLI及九处接线十路必要性对照；219文件配对冻结53885八组219/0/0、严格Clippy零告警、默认build及格式检查通过，前后摘要一致；证据和未完成边界以[租约权威账本](filesystem.md#accounting-lease-protocol-2026-11-26)为准。
- **日志增量（2026-11-08）**：新建受管日志实现分代限额、轮转、提交前缀校验及有归属恢复；日志预算集中在 `config.rs`，调用接口在 `logging.rs`、实现协议在 `filesystem/log_store.rs`。普通修改受管日志被拒绝，历史无归属日志保留只读，不自动认领。这是日志阶段的历史范围；当时未实现的任务/运行态生命周期现已验收，应用与缓存增量见上条及文件系统账本，完整应用治理仍未完成。不实施未知临时目录全扫。普通追加为 HostBuffered，不能据此宣称断电持久化。
- **实现位置**：`config.rs` 把 `directories: &[&str]` 改成带类别的结构（如 `(path, WriteClass)`），`WriteClass` 枚举 `SystemReadOnly / UserData / Temporary / Cache / Log / RuntimeState / Configuration / Application`；文件系统写接口按类别检查。
- **验收**：启动/任务退出只回收明确登记且已死任务的临时对象；活任务临时对象、未知 tmp 哨兵和 home 持久文件保留。损坏或替换对象必须 deferred，不为通过判据清空整目录。

### P3 临时文件不许留在用户目录

| 项目 | 内容 |
|---|---|
| 规则 | 任何中间产物（暂存写入、下载中的文件、编译中间件）只能在 `/tmp` 或 `/var/cache` 下创建，不能和目标文件放在同一目录。 |
| 为什么 | 暂存文件放在目标旁边，进程崩溃后它就成了用户目录里一个没人认领的文件——这正是"隐形垃圾"。 |
| 当前源码 | **本轮已选择并实现方案 (a)**：`filesystem/transaction.rs` 将暂存放在带归属标记的 `/tmp/.elara-transactions/`，普通虚拟路径保留此组件；不再在用户目标文件旁边写 `.elara-staged-*`。 |
| 当前选择 | 暂存 payload 写入并同步后，通过能力目录句柄进行原子 rename；跨设备或宿主不支持时明确失败，旧文件不变，绝不退回复制覆盖。提交凭据分别报告目录同步和跟进清理状态。 |
| 恢复规则 | `filesystem/recovery.rs` 只回滚本系统标记的事务残留，不重放目标文件、不跟随链接、不扫普通用户 `/tmp` 文件。未知或错误归属内容保留，未标记事务目录报错。启动与写入共享同一文件锁。历史同目录暂存文件不自动删除。 |
| 验收 | `tests/filesystem/transaction.rs` / `recovery.rs` / `boundary.rs` 覆盖成功提交、部分暂存失败、模拟跨设备拒绝、并发替换与恢复、归属识别、初始化实际调用恢复，以及路径检查后父目录替换的能力边界。真实跨卷与断电未测，不外推。 |

### P4 应用自包含

| 项目 | 内容 |
|---|---|
| 规则 | 一个应用 = `/opt/<name>/` 一个目录，程序、资源、依赖全在里面。应用的用户数据在 `/home/<user>/<name>/` 或系统登记过的位置。卸载 = 删除 `/opt/<name>/`，再按登记表删除它的用户数据和缓存。 |
| 禁止的事 | 安装器往 `/usr/lib` 放共享库；应用往 `/etc` 写自己的配置；应用在多个目录散落文件。 |
| 登记表 | `/var/lib/elara/apps/<name>` 记录该应用登记过的所有写入位置；没登记的位置写入被拒绝。这张表就是"系统知道每个字节属于谁"的实现。 |
| macOS 参照 | `.app` bundle 自包含；删除 = 拖进废纸篓；沙箱容器 `~/Library/Containers/<bundle-id>`。 |
| 模块章节 | §20 软件包格式、包数据库。 |
| 当前源码 | 已有Application/Cache持久资源、关联data/cache、整组卸载、应用域及安装/更新/回滚和自包含依赖；依赖快照Windows本机741/0/0冻结见[集成证据](filesystem.md#dependency-integration-2026-11-26)。应用聚合配额已接入，计入候选树/归档/退休对象及路径/FD增长，已通过Windows本机754/0/0冻结，证据见[聚合配额](filesystem.md#application-quota-2026-11-26)；完整P4身份及后续能力仍未完成。 |
| 验收 | 安装一个示例应用后 `find /` 的新增条目只在 `/opt/<name>` 和登记表列出的位置；卸载后 `find /` 与安装前一致。 |

### P5 任务有优先级类别，前台永远优先

当前宿主入口与独立内核后端分列：宿主继续使用下表的 QoS/grant 接口；单核后端增加 IRQ 抢占、实时执行/阻塞分账、传递捐赠、受管物理页/Jetsam 及 ATA 字节整形，完整范围和验收见[内核后端账本](task-runtime-kernel.md)。固定整数优先级的裸机任务不等于已把宿主 Shell 移植到内核。

| 项目 | 内容 |
|---|---|
| 规则 | 每个任务有一个 QoS 类别：`Interactive`（用户正在等它的输出）> `UserInitiated`（用户发起、明确在等）> `Default` > `Utility`（长时间后台工作）> `Background`（用户看不见的维护）。调度和资源限制按类别，不按数字优先级。 |
| 命令行系统的对应 | 前台命令 = `Interactive`；`sleep N bg` 这类 = `Utility`；日志轮转、`/tmp` 清扫 = `Background`。将来的管道、脚本继承发起者的类别。 |
| 低类别任务的约束 | `Background` 任务不能抢 `Interactive` 的 I/O；内存紧张时先杀 `Background`，再 `Utility`，`Interactive` 最后。这就是 macOS Jetsam 的顺序。 |
| 优先级继承 | 高类别任务等低类别任务持有的资源时，低的临时提升到高。内核阶段实现；宿主原型实现合作式grant和worker名额，不把它当内核优先级捐赠。 |
| macOS 参照 | XNU QoS 等级、App Nap、Jetsam。 |
| 模块章节 | §7.2 调度策略与优先级继承、§8.3 OOM 处置、§16.1 资源治理。 |
| 当前源码 | task_runtime/已接五类QoS、用户/会话/父任务上下文、共享worker预算及合作式grant；TaskTable、脚本、管道和同步应用复用。ps/jobs显示类别与归属，runtime只读观察。后台不能消耗Interactive保留名额或其grant；不提供内核抢占、优先级捐赠、物理内存或先杀低类别。证据见[任务账本](task-lifecycle.md#task-runtime-v1-2026-11-29)。 |
| 实现位置 | task_runtime/{qos,scheduler,ready_queue}.rs为共同接口；context显式传QoS，旧命令桥映射Interactive/Utility。script/control.rs在真实执行前消耗grant，worker名额在spawn前取得，取消/错误释放；后台饱和时前台仍可准入。 |
| 验收 | `ps` 显示类别列；表满时 `sleep 5 bg`（Utility）被拒绝但前台命令仍能执行；对照实验：去掉类别判断，表满时前台命令也被拒绝。 |

### P6 配置是文件，不是数据库；变更是事务

| 项目 | 内容 |
|---|---|
| 规则 | 所有配置都是 `/etc` 下的纯文本文件，一个主题一个文件，`cat` 就能看全。没有中央注册表，没有二进制配置库。 |
| 事务 | 系统目录（P1）和 `/etc` 的变更以事务进行：先写新版本到暂存位置，验证通过后原子切换，失败则旧版本不动。事务记录在 `/var/log`。 |
| 禁止的事 | 应用自己解析和改写 `/etc` 的文件；一份配置散在多个文件；配置文件里出现宿主路径。 |
| macOS 参照 | plist 文件 + `defaults` 命令；APFS 快照保证系统更新可回滚。 |
| 模块章节 | §18.2 配置管理、§20 更新事务与回滚。 |
| 当前源码 | `users.rs` 正在做 `/etc/passwd` 式账号文件，方向符合本原则；`write_file` 已有暂存 + 原子替换的雏形。 |
| 验收 | 配置写入中途制造失败（比如暂存文件写到一半），旧配置内容完整不变。 |

### P7 不提供清理工具；需要清理即是缺陷

| 项目 | 内容 |
|---|---|
| 规则 | ElaraOS 不提供"磁盘清理""优化""修复注册表"类命令。`/tmp`、`/run` 的启动清扫和 `/var/log` 轮转是 P2 定义的生命周期，不是清理工具。 |
| 审查规则 | 任何会话发现有文件"不知道是谁写的、不知道能不能删"，这是一个缺陷，要追溯写入源头并按 P1–P4 修正，而不是增加一条删除逻辑。 |
| 可观测性 | 提供 `du`、`find` 之类只读命令让用户看到磁盘上有什么（命令账本 §4.4）；提供应用登记表查询让用户知道每个文件属于谁。看得见就不隐形。 |
| 模块章节 | §21 可观测性。 |
| 验收 | README 和命令账本中不出现任何清理类命令；代码审查时以本条拒绝此类提交。 |

## 4. 内存与响应（内核阶段）

以下机制按宿主与独立内核分列；宿主策略测试不能冒充实际 CPU 页表、抢占或物理页接管。新增内存管理的范围与复现入口见[内存管理账本](memory-management.md)：

| 机制 | 意图 | 模块章节 | 当前实现与边界 |
|---|---|---|---|
| 内存压缩优先于换页 | 不活跃私有页先压缩，容量/可压缩性不足才使用显式配置的磁盘 swap，仍不足再返回 typed OOM | §8.3 回收策略 | 同一 PhysicalMemory 的有界压缩/恢复、授权 FileSwap 与真实 ATA swap；失败保留 RAM 和已尝试 I/O 成本。多核撤销须全 CPU ACK，pin/内核 backing 不换出；默认 Shell 不接管宿主页表，范围与同源验收见内存管理账本 |
| 按 QoS 类别处置内存不足 | 先终止 `Background`，再 `Utility`，`Interactive` 最后；**明确不做**"整机 swap 到无响应" | §8.3 OOM 处置 | 宿主为类别/worker预算；单核后端已接受管页配额及Jetsam，见内核后端账本 |
| 后台任务节流 | 不在前台的任务 CPU 配额与定时器频率降低 | §7.2、§16.1 | 按类别共享的合作式grant（P5），不是CPU配额 |
| 固定节拍输出 | 终端输出按固定周期刷新，慢任务的输出不阻塞前台命令的回显 | §19.1 TTY、§12.1 背压 | 命令行输出缓冲策略 |
| 优先级继承 | 防止低类别任务持锁阻塞高类别 | §7.2 | 单核后端有传递优先级/截止期捐赠；宿主入口边界见任务账本 |

**明确不采用的**：垃圾回收式的内存管理。ElaraOS 的内核与系统程序用 Rust 所有权模型，对象生命周期在编译期确定，不存在 GC 暂停；这对应 macOS 平台选择 ARC 而非 GC 的决定。

## 5. 对当前原型的直接要求（按优先级）

| 序 | 要求 | 对应原则 | 改动位置 | 大小 |
|---|---|---|---|---|
| 1 | 系统目录写入白名单 | P1 | `filesystem.rs` 写接口统一入口 | 一个检查函数 + 测试 |
| 2 | 有归属暂存恢复 + 保留名 | P3 | `filesystem/recovery.rs` 归属核验；`virtual_path.rs` 保留名 | 不扫未知数据 |
| 3 | 登记任务临时回收；禁止 tmp/run 全扫 | P2 | `filesystem/scope.rs`；RuntimeState已接有效租约和重启恢复 | 必须保留活任务/未知对象 |
| 4 | 目录清单带写入类别 | P2 | `config.rs` 结构改造 | 影响 1、3 的实现方式，建议先做 |
| 5 | 任务 QoS、共同准入与合作式预算 | P5 | `task_runtime/`、`tasks.rs`、脚本/管道/同步应用入口 | 宿主V1已接；`ps`/`jobs`/`runtime`可观察，内核边界见P5 |
| 6 | 应用登记表 | P4 | `filesystem/resource_model.rs` / `resources.rs`已有基础 | 关联位置/整组卸载已接，继续补应用身份和包安装 |

4 是 1 和 3 的基础，实际顺序建议 **4 → 1 → 3 → 2 → 5**。每一项都是独立提交，每项提交必须附对照实验（摘掉检查后原来被拒绝的操作必须成功）。

## 6. 修订记录

| 日期 | 修订内容 |
|---|---|
| 2026-11-29 | 内存扩展接入 SMP/TLB、NUMA、热插拔、显式大页和磁盘 swap；就地修订“不提供磁盘 swap”的旧范围，保持压缩优先与同池预算。双平台各 109 项、硬件 24 场景和 26 个必要性反例的同源回执统一在内存管理账本；不外推 S4 或完整 SMP 用户任务调度。 |
| 2026-11-29 | 新增独立内存管理：同池物理页/堆/VMA、实际页表与缺页/COW、文件授权映射、压缩优先压力路径和停止回收。正式验收与容量限制统一在内存管理账本；原“压缩宿主无能力”改为策略/宿主页表边界分列。 |
| 2026-11-29 | P5宿主V1接入五类QoS、任务归属、共享worker名额和合作式grant，贯通timer/脚本/管道/同步应用；更新类别字段首增量口径。验收统一见任务生命周期账本，不将其当作内核抢占、优先级捐赠或物理内存处置。 |
| 2026-11-15 | 后续增量：独立资源489项完整验收通过；Application(ID)关联数据/缓存及整组卸载20项专项通过。原子冻结、子项deferred保留父项、重启按组恢复已接；P4剩余应用身份/包安装/指定视图仍未完成。 |
| 2026-11-15 | 就地更新P2/P4实现状态：RuntimeState已通过任务租约/重启恢复验收，应用/缓存资源专项13项通过但全量验收中。明确独立行政资源登记不满足P4关联位置、应用身份及完整卸载要求；不改变原则或将P4改判完成。 |
| 2026-11-07 | 首次建立。根据用户确认的目标（拒绝分散管理面、拒绝事后清理、纳入 macOS 流畅机制）写成七条原则；核对当前源码后标注 P1 系统目录可写、P3 暂存文件同目录两处与原则不符，以及 P2/P5 缺少类别字段。 |
| 2026-11-08 | 日志生命周期子项增量：受管日志 V2 源头限额、分代轮转、有归属 /tmp 暂存及提交前缀校验；普通追加显式 HostBuffered，轮转才同步。旧未知归属日志保留只读；普通对象/任务/缓存生命周期不计为完成。发生时序回归后改提交策略，未放宽原 sleep1 判据。 |
| 2026-11-07 | 文件系统增量修订：P1 普通写入系统只读门落实；P2 集中分类表落实但 owner 登记与完整生命周期仍待实现；P3 从最初推荐 (b) 改选 (a)，采用能力目录下 `/tmp` 私有事务暂存、失败无复制回退、有归属恢复和共享文件锁。24 项 FS 功能测试及全量跨模块测试/CLI 验收通过，真实断电/跨卷/Linux 未外推。 |
| 2026-11-09 | 用户确认九类宿主影响硬边界：虚拟权限不映射宿主提权；初始化使用固定目录能力；镜像/内部挂载不接管真实设备或卷。就地废止 P2 与优先级表中 tmp/run 启动全清的旧措辞，改为精确归属及活任务保护。当前源码严格 Clippy 6.39s 通过，新增运行测试未执行；权威记录见[宿主影响硬边界](filesystem.md#host-impact-boundary-2026-11-09)。 |

### 2026-11-18 应用包构造边界

安装源先有界捕获再写持久意图，整次持有namespace锁；失败以ResourceId和物理标记核验回收，未知内容阻断而不清空。父default ACL不静默改写包内mode，复制身份不伪装成源owner/group；回执必须携带同步与清理降级。Windows 本机验收已通过，Linux 原生和真实断电未验，详见[应用安装事务](filesystem.md#application-install-2026-11-18)。

第7项主体入口fsstat、fsstat full/io/pools已通过当前Windows整树与双启动验收；范围和证据统一见[最新权威记录](filesystem.md#windows-fs78-full-acceptance-2026-11-28)。历史增量中的未完成描述只保留对应快照意义。

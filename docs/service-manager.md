# init／系统服务管理账本

本文件是本模块能力、边界、成本、接入和验收的唯一账本。初次开发基线是本地 main 已提交的 61a975a06b9e230768ccf18517926eaa9035fa84，开发分支 codex/service-manager，独立 worktree。2026-12-07 集成基线为 main 的 5fe0ff407e427e32961f0d0b4ddd1c33a344e0b7；网络与大型 ELF 的已提交增量完整保留，其他工作区的未提交 Shell 改动不纳入。旧用户运行、内存、设备及网络回执只背书各自源码，不能替代本轮证据。

## 当前交付口径

真正的 Ring3 /bin/init 读取配置和命令文件，经 Elara syscall 63 操作受保护监督器；service-a、service-b 是不同 ELF、真实 Pid、独立地址空间的 Ring3 服务。策略在内核受保护适配层，用户 init 是管理入口，Windows/Linux 宿主测试只验证策略及 Runtime 适配，三者不能混称。2026-12-07 集成冻结矩阵已经完成，本账本列出的约定范围通过；Git 发布以本次集成提交和两个远端 main 的实际核验为准。这不表示整个操作系统完成。

## 诊断主线合并的栈与取证扫描修复

本节是随后合入诊断模块的独立集成范围，不以本账本原服务交付回执背书新源码。集成起点为main `2d79ce9030d4356c3f7b74ea51ecf951030f8ec3`，诊断父提交为 `722446c656a03df69441521b8e79c41e3b2e28ee`；正式r3源码冻结1168项输入，freeze SHA256为 `818a37402bcb9b268bb5798e08d8dfee72a3ec3d747db02943fe5ade8643b963`。新编译、完整库2287项回归及真实服务AVX/SSE各两次启动已经通过；large-exec下另有357项用户运行和21项服务测试通过。此次只认领这些新原件对应范围，未重跑本账本原完整矩阵的所有Linux/negative/compatibility阶段；诊断集成总收口及新回执以[诊断集成节](diagnostics.md)为准。

原失败镜像静态取证的配置解析局部帧为17032B，trap到解析主路径66528B，越过原64KiB栈下界992B并直接覆盖邻接mailbox、锁及计时静态。仅将Config初始化改为const EMPTY的target内试验将解析局部降到10200B、主路径降到59696B，能够到达SERVICE_INIT_RING3_RUNNING，但随后start/wait仍有用户fault与timeout，exit35；不能将这一中间对照写成修复通过。正式修复还将Configure解析及请求体复制移入独立禁止内联的configure函数，避免普通dispatch保留大型临时帧。r3真实ELF独立预算得到主要配置链60304B、parse深链60888B，copy-in缺页分配的保守整帧深链65024B，仅剩512B，尚未计嵌套IRQ、panic和tail call；它排除原配置主链越界，但不是全局栈安全证明。原64KiB栈和TLB发布/确认/超时拒绝语义不放宽。

r2正式max重启后及SSE首启均在wait beta失败。追加仅修改init超时观察分支的max重启对照，确认beta曾发生StartTimeout，随后TERM并回滚；原SSE失败的具体Manager原因未由原件证明。r3只在诊断cache_diagnostics按同Runtime完整Stamp复用资源快照，减少持锁重复扫描32768物理项及映射表的成本；仍逐用户trap/新context获取实时CPU和完整身份，health保留原tick检测和独立stats读取，缓存只供取证。未修改1500tick命令deadline、服务启动期限或资源停止/回收门。target内单变量对照与正式r3分别各自通过max/SSE四boot，互不替代。正式max耗时43.015/37.687秒、SSE33.547/32.719秒，四次均exit33，原依赖/重启/强停/风暴/失败/重复生命周期及资源回收门保持通过。服务盘未提供独占诊断设备，DIAG_STORAGE Unavailable reason=Identify保持typed降级，不算持久化成功。原失败、对照、r3 ELF与语义审计的精确链接统一保留在诊断集成节。

## 2026-12-12：受限服务网络域隔离与 netd/HTTPS 启动集成

受限 spawn_path_limited 服务保留文件授权继承，但不再经 inherit_services 隐式继承管理者网络域；可信 binder 对精确 Pid/TaskKey/代际另授所需权限。普通 spawn_path 子进程保持原继承规则。此为后续网络集成范围，前文“未改网络实现”等语句只描述原服务里程碑。

专用 network-https-lifecycle-probe 中，init 获显式 UART/熵/TLS 时间三句柄及 512 页预算，沿原终端进程组和普通 spawn 交接 Shell；netd 只获 DHCP control，真实 query/UDP/TCP443 均拒绝。新增原生继承正反例、摘除隔离门后指定断言变红和原监督 max/SSE 四次启动均通过；原始服务身份、启动卷及资源全回收由[网络正式回执](network-https-dhcp-boot-acceptance-2026-12-12.json)背书。未宣称生产可信时间、长期运行或 HTTPS 恢复全矩阵完成。

## 实现入口和接线

2026-12-13默认联网启动正式增量：ABI63 op15以原launch请求启动独立控制台domain（service=u8::MAX、单调generation），op16在根退出后清退全部domain后代，等待原Collection/CR3/off-CPU/device门才返回原Exit状态；外部caller或旧PID拒绝，原controller丢失时poll清退。普通Shell保留显式继承句柄及原诊断/网络继承，受限服务diagnostics清零；service_console_launch禁止内联。真实exec/SIGKILL/权限/终端重启、1400共享测试及4个指定断言摘门已由[默认启动正式回执](network-default-boot-acceptance-2026-12-13.json)与[网络账本](network.md)独立验收；实际main及双远端身份读取本块交付回执。原服务回执不抵充新增能力。

- [模块入口](../src/service_manager/mod.rs)：集中导出配置、策略、状态和 ABI。
- [配置](../src/service_manager/config.rs)、[依赖与生命周期](../src/service_manager/manager.rs)、[管理协议](../src/service_manager/protocol.rs)。
- [受保护 Runtime 适配](../src/service_manager/access.rs)：原装载、文件授权、I/O 准入、信号、用户拷贝、收集及跨启动 PID 区间适配。
- [统一内核接线](../src/service_manager/kernel.rs)：唯一 init 的真实 Pid/TaskKey，原 tick/trap 轮询，交给原验收生命周期入口。
- [用户态 init](../src/service_manager/init.c)、[ABI](../src/service_manager/abi.h)、[真实服务](../src/service_manager/service.c)。
- [策略测试](../tests/service_manager/policy.rs)、[Runtime 测试](../tests/service_manager/runtime.rs)、[验收入口](../tools/service_manager/acceptance.py)。

现有文件只作薄接线：lib/harness 注册模块；user_runtime/mod 引入本模块适配器；process 加出生继承、wait/reap 门及 PID 钩子；program 加受限 spawn/fork 继承；baremetal/main 加 feature、唯一 Control 及 syscall/poll/finish 分发。TaskKey 增加只读 namespace/generation，IoShaper 增加只读注册数。未改网络实现、Shell 命令、默认调度器、物理池或设备取消协议。生产内存模块未修改。

syscall、dispatch、poll 保持 inline(never)：大配置对象不能内联挤压原 64 KiB trap 栈。开发中实际定位过大帧破坏 AP 命令的故障；修复函数边界，没有扩大栈或降低门。

## 可执行复现

以下 PowerShell 命令在本 worktree 根运行。工具包已本机核验，仅只读复用 Zig、QEMU、Ubuntu 基础镜像；缓存、编译、磁盘、负例、回执均在自己的 target/service-manager。

~~~powershell
python -X utf8 -B -u tools/service_manager/acceptance.py policy
python -X utf8 -B -u tools/service_manager/acceptance.py windows
python -X utf8 -B -u tools/service_manager/acceptance.py build-kernel --platform-tools D:/develop/workspace/rust_workspace/elara_os/target/platform-tools
python -X utf8 -B -u tools/service_manager/acceptance.py baremetal --platform-tools D:/develop/workspace/rust_workspace/elara_os/target/platform-tools
python -X utf8 -B -u tools/service_manager/acceptance.py baremetal-sse --platform-tools D:/develop/workspace/rust_workspace/elara_os/target/platform-tools
python -X utf8 -B -u tools/service_manager/acceptance.py linux --platform-tools D:/develop/workspace/rust_workspace/elara_os/target/platform-tools
python -X utf8 -B -u tools/service_manager/acceptance.py negative
python -X utf8 -B -u tools/service_manager/acceptance.py compatibility
python -X utf8 -B -u tools/service_manager/acceptance.py report
~~~

完整串行矩阵使用已纳入源码摘要的 [matrix.ps1](../tools/service_manager/matrix.ps1)：

~~~powershell
powershell -NoProfile -ExecutionPolicy Bypass -File tools/service_manager/matrix.ps1
Get-Content target/service-manager/matrix-status.json
~~~

矩阵控制进程持续输出每阶段开始、退出码及最终 SERVICE_MATRIX_COMPLETE；失败立即停止。状态文件保存 state、pid、开始和更新时间、当前阶段、已完成阶段及退出码。running 还应以对应 PID 的实际存活核验，不能只凭陈旧状态文件推断任务仍运行；本会话使用命令会话持续等待结束并报告。没有定时任务或自动化。正式命令及完整输出仍由各阶段 commands-*.json 保存，状态文件只用于进度观察。

每条命令检查 $LASTEXITCODE，失败不算通过。negative 保留每份源码及摘门副本，同摘要实验目录存在时拒绝覆盖。report 只接收所有阶段同源证据；源码变化必须重跑。build-kernel 先编译原 SDK、Rust fixture、Shell contract 和统一内核，再编译 init 与两服务，执行严格 Rust Clippy 和 C -Werror/-Wall/-Wextra。

linux 是公开阶段名，一次完成 Linux 严格 Clippy、测试 ELF 交叉编译和 Linux VM 内测试，同时生成 linux-build.json、linux.json；没有单独的 service_manager linux-build 命令。

Windows Clippy、库测试、默认构建及 CLI 对照从 target/service-manager/workspace/<源码摘要> 的逐文件校验副本执行，Cargo 输出在 workspace-cargo/<源码摘要>，原 CARGO_MANIFEST_DIR 测试夹具也留在该副本的 target 内。基线副本只由起始提交 git archive 导入。注册表缓存复制到私有 cargo-home，不争用其他会话的 Cargo 锁。早期本轮宿主测试曾产生外层 target/test-data，现已保留全部 4585 文件、7545646 字节并迁入 target/service-manager/legacy-test-data；逐文件哈希迁移核对见 target/service-manager/isolation-migration.json，不据旧证据证明新源码。

baremetal 两次运行同一磁盘：首次 Empty/epoch 1，重启 Committed/epoch 2；检查配置归档字节不变、服务 PID 和实例代际均改变，原 19 个用户内核场景仍执行。SSE 与 AVX 使用不同磁盘，互不占用镜像。

2026-12-07 验收入口适配：主线新增 socket 测试依赖 network/network_runtime/device/timekeeping；完整独立测试入口放在 [tests/service_manager/harness.rs](../tests/service_manager/harness.rs)，从私有 Cargo 输出取得真实锁定 smoltcp rlib。摘门副本编译使用同一经哈希核验的协议库，原用户运行 harness 保留 no_std 构建。Windows 和 Linux 扩展覆盖网络库回归。宿主测试线程栈沿用主线 M1 正式环境的 RUST_MIN_STACK=16777216，并写入命令环境；首次使用系统默认小栈的网络 DHCP 测试发生栈溢出，属于宿主验收环境不一致，不算通过。Elara 内核 trap 栈仍为 64 KiB。

共享装载入口保留主线 load_authorized_path 和大型 ELF 的授权、快照收费及释放流程。受限服务使用原小型 ELF 装载流程，在 spawn_set 时直接应用经父权限核验的服务页数、优先级和 I/O 限制，不先启动再削减权限。大型服务 ELF 仍受小型装载上限约束；普通 spawn 的 large-exec 能力不受服务管理接线替换。另编译、严格 Clippy 检查默认、network-shell-probe 和 large-exec 三种内核，并在 Windows 对 large-exec 下的服务策略/适配重跑测试；这三种附加构建不能写成三种实际网络或大型 ELF 来宾运行验收。

### 真正的管理入口

init 的 argv[1] 可指定命令文件，默认 /etc/init.commands；配置来自 /etc/services。命令文件最多 4095 字节，逐行执行，至多四个空格分隔字段，不做 Shell 展开。

~~~text
start beta
status beta
restart beta
stop beta
start-all
stop-all
wait beta 7
resources
quit
~~~

wait NAME PHASE 通过真实查询与原 sleep 等待，命令端最多 1500 tick，超时失败，不冒充释放。resources 与 init 基线核对，需服务已收尽；quit 要求监督器 idle。sleep/mark/fault/assert-* 用于复现验收；fault 沿原信号授权门。换命令文件和服务 ELF 即可接入，无需测试私有函数；未增加 Shell 子命令或网络命令。

## 有界配置

UTF-8，一行一个服务，19 个竖线分隔字段。支持空行及 # 整行注释；无引号、插值、转义、续行。列表逗号分隔，- 为空列表。第一行表头仅说明，不能写进实际配置。

~~~text
name|path|task/daemon|completed/notify|never/failure/always|start|stop|backoff|max_backoff|burst|window|pages|priority|io_bytes|cwd|after_csv|requires_csv|argv_csv|env_csv
prepare|/bin/service-a|task|completed|never|100|15|2|8|3|500|64|10|81920|/home|-|-|service,task|SERVICE_ENV=explicit
alpha|/bin/service-a|daemon|notify|never|100|15|2|8|3|500|64|10|81920|/home|-|prepare|service,tree|SERVICE_ENV=explicit
beta|/bin/service-b|daemon|notify|never|100|15|2|8|3|500|64|10|81920|/home|-|alpha|service,normal|SERVICE_ENV=explicit
~~~

时间为原 Runtime 单调 tick，必须正数，不解释为 UTC/毫秒。priority 0～31，越小越优先；pages 16～128；io_bytes 1～81920，沿原 period=1 IoShaper 注册及装载收费。不得超过 init 的页、优先级、I/O bytes/burst 权限，不能增加实时预算。

| 项目 | 容量／失败语义 |
| --- | --- |
| 服务／配置 | 8 服务，ABI 8192 字节；init 为留 NUL 最多 8191；超限拒绝且零服务启动副作用 |
| 名称／路径 | 名称 32 字节，ASCII 字母数字及 _-；绝对可验证 path/cwd 各 128 字节 |
| argv／env | 各 4 项，每项 64 字节；环境显式 KEY=VALUE，重复 KEY 拒绝，不继承宿主环境 |
| 依赖 | after/requires 合计 32 边；重复、缺失、自环、联合依赖环拒绝 |
| 事件／timer | 原 32 桶、64 槽 TimerWheel，到期批次 64；每服务最多一个、实际最多 8；无额外无界事件队列 |
| 崩溃窗口 | 每服务固定 16 个时间戳，burst 1～16；人工 start 不清零历史 |
| 进程资源 | 原 16 任务槽、8 CPU 上限；本镜像双核实测，后代/线程同槽池；8 服务配置不保证资源足够同时运行 |

完整解析和拓扑验证后才发布 Manager；失败不产生服务进程。文件存在性、原 execute/directory 权限及链接资源在启动时沿原授权装载，失败回滚本轮。

## 状态、依赖、事务

| 数值 | 状态 | 含义 |
| --- | --- | --- |
| 0 | Dormant | 未启动 |
| 1 | Queued | 已选中，等待依赖／机会 |
| 2 | Starting | 有真实实例，尚未就绪 |
| 3 | Ready | 当前 daemon 主进程通过就绪验证 |
| 4 | Completed | task Code(0) 且整个服务域已收集 |
| 5 | Stopping | 已请求退出，仍拥有进程／后代／待释放资源 |
| 6 | Backoff | 旧域收尽，等待计时重启 |
| 7 | Stopped | 已停止、无当前域，不表示历史操作从未失败 |
| 8 | Failed | 启动／依赖／崩溃风暴等失败，详见 failure/last_exit |

Start 计算 after/requires 传递闭包、顺序启动。after 只约束顺序，不要求持续可用；requires 等待 Ready/Completed，并在失效时清退传递依赖者。spawn 成功只进入 Starting；task 必须成功且全域收尽；daemon 必须 notify。

一次启动事务；已可用重复 start 返回 Unchanged，启动/停止/退避冲突返回 Busy。最后一个就绪通知直接提交事务，防止 Ready 后、下一次 poll 前崩溃留下永久 Busy。部分失败只回滚本轮从非可用状态启动的服务，原来已运行服务不误停。Stop 取消选中依赖闭包，StopAll 取消全部；重复操作返回明确 Pending/Complete。

requires 撤销的依赖者不随 provider 重新可用自动复活，需显式 start。Restart provider 先逆序停止原活动依赖者，再按依赖启动，原 Dormant 依赖者不顺带启动。

## 身份、授权及资源

Instance 绑定真实 Pid、完整 TaskKey（运行时 namespace/slot/generation）和 Domain（manager TaskKey、服务索引、服务代际）。fork/spawn 继承，exec 保留，原退出把后代变孤儿也不丢 Domain，改进程组不能逃逸。域外父进程不能抢 wait，reap_root 不能抢收服务孤儿，域内正常父子 wait 保留。

变更只允许内核绑定的 init Pid 且 TaskKey 完全一致。只读 status/name/resources 允许当前真实活进程。notify 只接受当前主 PID、原 TaskKey、正确代际、Starting 且 now 小于 deadline；后代、旧身份、旧 token、期限相等/更晚及重复通知均拒绝。真实服务实际调用越权管理及错误代际 notify，核对 Permission。

ABI 63：0 configure（一次）、1 start、2 stop、3 restart、4 status、5 stop-all、6 start-all、7 notify、8 own-generation、9 resources、12 name-index、14 boot-epoch（owner、先于 configure、一次）。status 为 [abi.h](../src/service_manager/abi.h) 的 128 字节/16 个小端 u64，解释状态、当前 PID/完整 TaskKey、服务代际、重启数、下次期限、退出、forced/desired/timers、owner、failure/cause。Rust Record 保留完整 Exit；ABI 退出沿原 tagged wait status。Released 后清空当前 PID/TaskKey，保留历史退出和代际。

failure 编码：0 None、1 StartTimeout、2 Dependency、3 Storm、4 Clock、5 Timer、6 Cancelled、100+errno Launch、200+errno Backend。cause 编码：0 Manual、1 Dependency、2 System、3 Rollback、4 StartTimeout、5 Exit、6 Restart、7 OwnerLost。资源查询分别报告进程槽、线程槽、空闲物理页、FD、IPC、设备请求、待关闭句柄、待遗忘文件身份、timer、idle、I/O 累计及 I/O 注册数；累计收费不要求回零。

复用同一 Runtime/Scheduler/MemoryManager/PhysicalMemory/IoShaper。先保留 deadline/event，再调用受限 spawn，失败保留原回滚/forget。状态拷贝先检查整个用户范围和权限，再 pin 两页以内，结束逐页 unpin，不半写越权缓冲。

收集等整个 Domain 的每个进程 Zombie(released=true)，原运行时先证明 off-CPU、切离活动 CR3、线程及映射清理，再收 scheduler 槽。外部异步 I/O 等原取消/drain 确认；取消、超时、Pending 都不是释放。当前保守等待整个 Runtime 的 pending_device_io=0，不相关设备也可能延迟最终收集，这是成本。没有在共享锁内等待远端 CPU；门未满足就保留 Stopping。

修订：初期“任意 mapping pin 拒绝 destroy”判据错误，已撤掉。映射自身 pin 可由完全停止后的 destroy 消费，不是外部 DMA lease。原 exec/OOM 三项回归揭示误判，原测试/阈值未改。新测试分别钉住活动远端 CR3、停止后消费 mapping-owned pin，以及 published device 请求等 cancel-drain ack。

## 重启、关停、恢复

never/failure/always 分别不重启、非成功退出重启、退出后始终重启；须已完成启动且没有人工 stop、依赖撤销、系统停止、回滚或 init 失联。显式 restart 独立表达意图。启动失败/超时不自动无限重试；异常先清退整个域再 Backoff。

task 的成功退出本身就是启动完成，因此直接 Completed；此前失败属于启动失败，按事务失败处理。自动重启策略作用于已就绪 daemon 的后续退出。已 Completed 的 task 重复 start 为 Unchanged，显式 restart 可以重新执行；这与常驻 daemon 的 always 策略分开。

退避为 min(backoff×2^窗口内次数,max_backoff)，乘法饱和、deadline checked_add；达到 burst 则 Failed(Storm)，不再创建 timer。人工 start 不重置窗口或累计次数。时间倒退拒绝；时间/服务代际/事件序号溢出及 timer 不足分别记录 Clock/Timer。取消旧 timer 并清匹配序号，不能作用新代。init 失联立即取消待重启 timer，按 Domain 清退实例。

停止先依赖者，其全域收尽才 provider。先原 signal 授权 TERM，期限后原门 KILL；已发 force、取消设备、主 PID 已退均不算安全释放。后端信号失败记录 Backend 并保留归属。StopAll 关闭重启，idle 后交给既有 finish/debug-exit；没有实现 ACPI 关机、S3/S4 或全套 POSIX PID 1。

init 在 /data/service.epoch 读写 8 字节 epoch，递增且 sync 成功才 configure。服务代际和 PID 用 epoch 高 32 位，低位为本次实例/分配区间，耗尽拒绝；epoch 1～0x7ffffffe。文件畸形、读写/同步失败拒绝启动。重启只恢复配置及递增身份，不恢复旧 PID、Ready 或 timer。复用原 /data 日志提交与恢复；本轮同盘正常重启不是任意断电点穷举。

## 成本和边界

x86-64 实测 Config=7880、Manager=15048、Record=304、Control=15080 字节。策略固定数组，无热路径堆分配；统一内核一次 Box Control。每 tick/trap 有界扫描最多 8 服务/64 到期事件，依赖及停止闭包在固定上限内多次扫描，不建忙等线程。init 配额 1 MiB 用于配置/ELF/输出，服务不超过 81920 bytes/tick，收费沿原授权桶；没有免收费装载。

镜像双核、双 NUMA、20 MiB，最终物理页以串口实测为准。任务、物理页、FD、IPC stream、设备请求、退休句柄、文件归属、I/O 注册和 timer 都核对归零/恢复基线。全局设备等待增加停止延迟；资源不足明确失败、回滚本轮。

不提供在线配置热重载、systemd 单元兼容、通用 Linux/POSIX、任意 UID 策略、服务发现/网络命令、日志轮转、持久化全部进程状态、无限后代、新 CPU 实时配额语法或完整 ACPI 生命周期。默认宿主程序仍为原 Shell；服务入口在 service-manager feature 的统一用户内核。

本轮真实服务镜像复用原 ATA 同步／Polled 文件路径；异步设备停止条件另由复用 Runtime 的 published-request/cancel-drain 守卫及摘门对照验证。未据此声称真实服务并发 DMA 的全部硬件路径已经验收。原用户内核对 #XM/#AC 仍保留 exception_not_delivered_by_backend 的 UNVERIFIED 标记，本轮不将其改称通过。

## 正式证据

2026-12-07 21:39:24 至 22:15:02（北京时间），完整串行矩阵结束，进程退出码 0，状态 completed，最终输出 SERVICE_MATRIX_COMPLETE。正式证据为 [12 月 7 日集成回执](service-manager-acceptance-2026-12-07.json)，5742745 字节，SHA-256=e38717a2cc695c26e2382b2129af0c72ea3e6f8f221dcdd46a1652e92c55c952。全部 1102 个源码文件同源，摘要 64f86b09500c28cada11bf456d5e2c0b962cca54e9362ac7d7c660be1f9b7c78；重新导入完整对象相等，重编码字节与哈希一致。逐命令 JSON 保留命令、关键有效环境、cwd、完整 stdout、退出码、耗时、测试身份和源码 SHA-256。

| 本轮实际覆盖 | 结果 |
| --- | --- |
| 独立共享策略测试／no_std | 1256 项通过，no_std 编译成功 |
| Windows | 格式、默认与 large-exec 严格全目标 Clippy、默认构建通过；相关六组 1196 项通过；large-exec 服务另 28 项通过 |
| Linux 隔离 VM | 严格全目标 Clippy、ELF 构建与来宾哈希核对、六组 1196 项通过；VM 正常关停、基础镜像不变 |
| 统一用户内核 | service-manager、默认、network-shell-probe、large-exec 四种构建与严格 Clippy 通过；后三者仅附加构建覆盖 |
| Elara Ring3 AVX／SSE | 各两次、共 4 次启动，每次原 19 场景和服务监督场景通过；同盘 epoch 1→2，配置不变，服务 PID／代际不复用 |
| 资源 | 四次 SERVICE_ACCEPTANCE_OK tasks=0 pages=1200 fd=0 ipc=0 device=0 timers=0；重复启停与失败重试恢复基线 |
| 必要性对照 | 11 项全部先编译 exit0，再精确命中原断言 exit101、0 passed/1 failed |
| 当前主线 CLI 对照 | 基线及当前各 37 项（FD 5、执行 26、任务 6）通过；原测试逐字一致，无新增或既存失败 |

[12 月 1 日回执](service-manager-acceptance-2026-12-01.json)保留历史证据：282 项策略、Windows/Linux 相关 307 项与当时的四次 Ring3 启动；其旧 CLI 基线失败不能表述为本轮失败，也不能拿旧结果替代集成验收。

11 项必要性对照仅改 target 源码副本：就绪代际、期限、管理者、回滚范围、停止顺序、崩溃限额、活动 CR3、设备 drain、Ready 即提交、init 失联取消 timer、域信号身份。每项先 rustc -D warnings 成功，再一个原 exact 测试精确断言失败（exit101、0 passed/1 failed）。编译失败、无关崩溃、超时无效。

2026-12-01 的 Windows CLI 原测试与当时基线 main 的错误输出通道有不一致，不能省略后称全部回归绿。compatibility 用 git archive 导入已提交基线，原测试逐字不变，分别实跑基线/新源码；每侧的退出码必须与本侧失败集合一致，且当前失败集合必须是基线失败集合的子集，任何新增失败都拒绝回执。2026-12-07 对照改用集成基线 5fe0ff4，因为主线已修复并更新这些 CLI 原测试；不能把起始基线的旧测试字面值当成当前主线的接口契约。起始开发基线与集成基线在正式回执分别记录。旧失败仍保留历史意义，不借用其结果证明本轮通过。

兼容性判据修订记录（2026-12-01）：本轮重放发现旧基线有两项失败在当前源码通过。此前要求两侧失败集合和退出码完全相同，会把消失的旧失败误报为回归。现改为逐侧校验退出码与失败集合一致，并要求当前失败集合是基线失败集合的子集；任何新增失败仍拒绝。`execution_cli` 的 `proc_jobs` 若基线与当前结果不同，只允许在同一冻结基线二进制上并发重放 16 次，要求复现原断言通过和原第 680 行取消 stderr 断言失败，每次输出完整保留；其他非基线差异仍拒绝。原 Rust 断言未修改。

## 其他会话接入与 Git

先读本账本、[用户运行](user-runtime.md)、[内存](memory-management.md)、[设备](device-model.md)账本。网络/Shell/时间保留自身入口。服务可引用它们交付的真实 ELF，不能以宿主子进程代替 Elara 进程。

借出原 Runtime/DeviceIo，绑定唯一 init Control，原单调 tick/trap 调 poll，保留原 dispatch/off-CPU/设备取消顺序。不要另建默认调度/内存/I/O 实例，不要绕开服务收集去 reap_root，不要重配 Control 偷重置窗口。daemon 主进程 own-generation 后以同代 notify，task 正常成功退出。

本轮先核验网络会话已经结束，以及本地、Gitee、GitHub 的 main 同为 5fe0ff407e427e32961f0d0b4ddd1c33a344e0b7，再在本 worktree 整合并执行上述新矩阵。原项目目录仍留在其网络分支，Shell 未提交文件保持原样。当前集成提交承接两个父历史，不丢弃网络提交；发布流程是在独立窗口将本地 main 快进到本提交，分别推送 Gitee/GitHub，再逐端 git ls-remote 核对。最终提交身份用 git log --merges --oneline --grep=服务管理 查询，远端交付以实际 ref 为准，验收回执不预写远端成功标记。

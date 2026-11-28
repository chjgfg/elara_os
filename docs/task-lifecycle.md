# 任务生命周期实现与验收

本页是宿主原型任务生命周期与资源调度的单一能力账本。普通任务见[src/tasks.rs](../src/tasks.rs)，作用域脚本见[Shell脚本](shell-scripting.md)。两者都不对应宿主PID。独立单核后端的 IRQ 抢占、实时预算、计时轮、锁捐赠、物理页和设备整形统一见[内核后端账本](task-runtime-kernel.md)，其执行环境和验收与本页的宿主入口分开。

<a id="task-runtime-v1-2026-11-29"></a>
## 任务运行时与资源调度 V1（2026-11-29）

按[项目模块约定](../AGENTS.md)，共同接口集中在独立的[task_runtime目录](../src/task_runtime/mod.rs)：[上下文、名额与grant调度器](../src/task_runtime/scheduler.rs)、[QoS](../src/task_runtime/qos.rs)、[就绪队列](../src/task_runtime/ready_queue.rs)。数字任务、`%ID`作业及同步应用共享预算，保留各自的命令和能力边界。

- 每项工作携带`TaskIdentity { uid, session, id, parent, qos }`。uid是会话所有者的`session_uid()`，不替代Account/ApplicationDomain文件系统凭据；运行时ID与数字TaskId、`%ID`分列。ID单调增加、不回绕；父节点为Session或明确Task ID。
- 五类顺序为Interactive、UserInitiated、Default、Utility、Background。前台解释入口为Interactive，后台timer/脚本为Utility；同步sh/source/exec、应用和管道继承发起者，异步子任务不能自行提升父类别。
- 真实worker能力使用RAII：默认总数48，非Interactive合计最多31，为Interactive保留17（前台入口及最多16个管道阶段）。这是受管worker能力上界，不是整个宿主进程线程数或内存字节上界。旧TaskTable和脚本记录各自16条限制仍同时生效。
- 合作式grant每10ms重置：Interactive不限，UserInitiated 512、Default 256、Utility 128、Background 32。一次grant是解释步骤、控制checkpoint或管道操作的一次准入，一个命令可消耗多次；不代表CPU时间、磁盘字节、IOPS或实时性能承诺。空闲不积累无限额度，子任务和同步应用不能用私有资源表重置共同额度。
- 就绪队列按类别选择当前有额度的请求，同类FIFO；默认最多49个请求，Interactive保留一席。各类额度独立补充，后台耗尽不阻塞前台类别；查询/移除O(n)。原始队列独立使用的严格优先级仍无低类饥饿上界，宿主线程调度也不提供实时上界。
- [Control](../src/script/control.rs)在实际checkpoint等待额度，期间检查暂停、祖先取消和管道中断；[JobTable](../src/script/jobs.rs)及timer在启动线程前取得名额。调度额度等待不持TaskTable、FD或pipe锁。
- [管道](../src/script/streaming.rs)在任何阶段启动或打开输入文件之前取得全部Worker；中途不足就全部回收并返回类型化预算错误，不启动半条管道。原进程级管道池仍限16阶段、其中Utility 8个；它不足时沿用明确的64KiB Buffered fallback，其成本由报告Strategy给出，不能当流式成功。
- 取消、失败和panic归还名额，排队取消移除请求；wait及会话退休仍以真实join为完成依据。旧timer的wait可持其表锁，因为timer退出只依赖独立通道和观察源，不回入表/FD/命名空间。身份切换先取消并join作业/timer，再退休一次共同session，旧context失效，ID不复用。

### 可运行的观察命令

```text
sleep 3600 bg
sleep 3600 &
ps
jobs
runtime
kill %1
wait %1
kill 1
wait 1
runtime
```

`ps`保留ID/STATE/COMMAND，新增QOS、UID、SESSION、TASK、PARENT；`jobs`保留原ID/状态/uid/label前缀并追加上下文。`runtime`不接受参数，只读报告名额、峰值、排队、拒绝、取消排队及逐类grant/throttled累计值。该命令自己占一项Interactive能力，只有它运行时为workers=1/48。计数按本Runtime生命周期累计，session变化不清除历史；应用域不能查询整个会话视图。

### 当前验收与边界

2026-11-29 Windows宿主V1受影响范围冻结验收完成：288通过、0失败、0忽略，按(Cargo target, test name)去重。包括运行时核心14项、普通任务11项、Control 5项、作业观察2项、Shell 2项、系统provider 13项、新运行时集成6项、任务生命周期CLI 1项、完整script_language 208项及execution_cli 26项；首验不重复累计。全目标严格Clippy与默认build均exit0，新模块及新集成模块定点rustfmt检查exit0。完整命令、逐项测试名、日志、源码及二进制指纹见[可再导入的正式验收回执](task-runtime-acceptance-2026-11-29.json)。

273份Rust/Cargo源码测前测后原始字节摘要一致：SHA-256为1f62fd1bcf50138826cd2f3650bb3b260e31abe0962d1ce1e625b2fc3192794a；暂存Git blob逐项等于验收源码的CRLF→LF规范化结果。默认elara-host.exe为76126027字节，SHA-256为ee59a8b608b8db6fc5459329c10f5bff265f7c669ab65eb65c3755fba29d405c，已核对MZ及x86-64 PE标识。误用过滤器选中的0项不计覆盖，provider已用正确路径单独补验13项。

五项必要性对照均在成功编译后精确0通过/1失败：移除QoS防提升、前台保留、worker回收、grant消耗或真实Worker.checkpoint接线。最后一项直接观察真实作业绕过grant门；生产执行门已按原bytes/SHA256恢复，并在格式化后通过上述冻结验收。

宿主 V1 里程碑不包含独立内核抢占、硬件计时器、优先级捐赠、硬实时、统一物理内存/OOM、内核 IO 带宽整形或计时轮；这些后续能力的当前状态见[单核内核后端](task-runtime-kernel.md)。宿主 timer 仍各占一个有界宿主线程，前台磁盘操作仍可能等待已有宿主文件系统锁/同步 IO；前台 grant 不限不等于系统任何时候都不卡顿。此处 288 项是宿主 V1 的历史冻结结果，不覆盖后续源码；旧 1152/0/6 属于文件系统 V1 冻结快照。

修订：下节“只有队列、未接worker”是本日首增量历史，现由上述真实接线替代，不与本次重复累计。Windows增量缓存曾有OS error 5警告，本轮仅对子构建进程使用`CARGO_INCREMENTAL=0`；不改系统/工程配置，不声称宿主权限根因已修复。

## 历史：任务运行时与资源调度首增量（2026-11-29）

按[项目模块约定](../AGENTS.md)，新增能力集中在独立目录 `src/task_runtime/`：[模块入口](../src/task_runtime/mod.rs)、[QoS 类别](../src/task_runtime/qos.rs)、[有界就绪队列](../src/task_runtime/ready_queue.rs)、[八项测试](../src/task_runtime/tests.rs)。入口已由 `src/lib.rs` 导出，旧 TaskTable 与脚本作业入口保持原有语义。

- `QosClass` 顺序为 `Interactive > UserInitiated > Default > Utility > Background`，同类任务 FIFO；这是原型内部就绪队列的出队顺序。
- `NonZeroUsize` 容量包含一个供 `Interactive` 使用的保留席位；其余四类合计最多占容量减一。交互任务已占位时不再额外空置一席，容量为一时只接纳交互任务。
- 总容量、交互席位或可失败分配拒绝时，以 `AdmissionError` 返回原任务所有权；出队使用 `Dispatch::Ready/Idle`，不将空队列伪装成任务失败。队列析构释放仍在队列中的任务，已出队任务归调用者。
- 入队与出队均为 `O(n)`；容量只约束排队任务数，不代表 CPU、内存字节或实际 worker 并发预算。严格优先级尚无低类别饥饿上界。

本增量尚未将队列接入实际 TaskTable、脚本、管道或 worker；任务归属、QoS 继承、取消传播与执行预算属于后续步骤，不能由原语测试推定完整调度已经生效。

2026-11-29 Windows 工程内验收：`cargo test --offline --locked --lib task_runtime::tests -- --nocapture` 为8通过/0失败/0忽略；原 `tasks::tests` 为11通过/0失败，真实 `task_lifecycle_cli` 为1通过/0失败（测试执行11.76s），TERM/INT、wait与真实worker回收保持原契约。全目标 `cargo clippy --offline --locked --all-targets -- -D warnings` 通过。上述阶段269份Rust/Cargo文件测前测后摘要一致；本轮未重跑整树全部测试，不将旧1152项快照外推为新增源码的全量结果。

默认构建及真实CLI编译均exit0，但Windows增量缓存收尾出现OS error 5警告，保留该结果；随后仅对子构建进程设置 `CARGO_INCREMENTAL=0`，`cargo build --offline --locked` 复验exit0（43.469s，无该警告），269份Rust/Cargo文件摘要仍一致。未修改工程配置或系统设置，也不据此声称宿主增量缓存权限根因已经修复。首轮单文件布局的工程编译在用户要求独立目录后主动中止，没有计为测试通过；目录中的真实源码独立编译亦8/0/0，不与工程内同八项重复累计。

## 当前命令

```text
sleep 30 bg
kill -TERM 1
wait 1
echo $?
sleep 30 bg
kill -INT 2
wait 2
echo $?
ps
```

TERM与INT分别请求退出码143、130；普通数字只在当前会话TaskTable中查找。kill等待实际worker退出并join，成功返回0；wait报告并返回任务的实际终态。若自然超时先赢得竞争，保留退出码0，不将请求当作已经取消。已结束任务返回AlreadyExited并保留原状态，未知ID、0、不可取消的前台操作和数字ID上的STOP/CONT均明确拒绝。

`%ID`独立指向作用域脚本作业；原STOP/CONT/TERM/INT与ACK/取消语义保留。后台脚本worker不得终止普通数字定时任务，避免持有TaskTable等待时形成交叉依赖。应用执行域仍没有普通后台timer或数字kill授权。身份切换会退休旧表记录，ID在同一表中不复用；新进程建立新表，不继承旧会话任务。

## 生命周期与成本

- Task持有取消发送端及JoinHandle；worker只持有观察源Weak和完成发送端，不持有文件、描述符表或命名空间锁。
- `wait`、完成状态refresh和显式terminate均回收worker。Task析构先断开取消通道再join，覆盖表销毁、历史退休和身份切换；不遗留分离的timer线程。
- 创建使用可失败的thread::Builder；失败返回WorkerUnavailable并移除未启动行，已分配ID不倒退。
- 后台同时运行数同时受表容量与共同Runtime worker预算约束；表内前台另保留1席。每个后台timer仍占一个宿主线程及通道，不是自研抢占式调度器或统一计时轮。
- TaskState、`ps`、`/proc/jobs`与wait复用同一实际终态，不以手工修改显示值代替取消。

## 验收记录

2026-11-28最终Windows受影响验收：任务核心11/0（0.06s）、完整script_language::job_tests20/0（227.27s，含新增2项接入）、task_lifecycle_cli1/0（6.80s，实际独立双进程）全部通过。覆盖TERM/INT、实际JoinHandle回收、重复终止、原退出码保全、未知/前台拒绝、容量释放、ID不复用、长timer会话退休、worker侧拒绝及%ID兼容。CLI实际输出joined: exited 143、TERM=143、joined: exited 130、INT=130和proc真实终态；配置、根外sentinel保持，新进程无旧任务。

相关73项与格式检查是受影响阶段记录；后续同一265文件源码已通过严格全目标Clippy、默认build及Windows整树1152/0/6完整验收，源码清单、命令、退出码与可往返回执见[当前完整验收](filesystem.md#windows-fs78-full-acceptance-2026-11-28)。可单独运行`cargo test --offline --locked --test task_lifecycle_cli -- --nocapture`复现真实命令序列。首次CLI因夹具将换行放进逐行输入引号而0/1，改为echo后通过，未改生产行为或放宽断言；首验任务11/0及接入2/0不重复累计。

必要性对照：撤去refresh和wait的join_worker调用后，两项timer_termination测试均成功编译后精确0 passed / 2 failed，分别命中worker未回收的断言；恢复src/tasks.rs原bytes并核对SHA-256后重新验收。不能仅靠终态字符串为143/130判定线程已join。

测试源：[任务核心](../src/tasks.rs)、[脚本接入](../tests/script/jobs.rs)、[真实程序](../tests/task_lifecycle_cli.rs)。本页不将宿主线程实现称为独立内核、宿主信号、进程组、TTY控制、完整QoS或OOM调度。

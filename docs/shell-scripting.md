# ElaraOS Shell 脚本

> 宿主原型的语言与执行子集：词法 → AST → 受限求值 → 实际模块接口。不是完整 Bash，不启动宿主 Shell 或外部可执行程序。

## 1. 入口与职责

- 建立日期：2026-11-07；最近核对：2026-11-30。本轮四项范围、最终同源验收与交付状态统一见 [Shell改进账本](shell-improvements.md)；下方M1–M5数字属于历史。
- [README](../README.md)：工程入口；[命令账本](ubuntu-style-commands.md)：命令可用性单一账本；[模块总览](operating-system-modules.md)：§19 Shell、§9 程序接口、§10 IPC、§13 文件系统。
- [script/mod.rs](../src/script/mod.rs)：选项、授权读取、UTF-8 验证和脚本入口。
- [lexer.rs](../src/script/lexer.rs)、[parser.rs](../src/script/parser.rs)：保留引用/转义信息、完整程序预解析、递归下降 AST。提示符与脚本共用前端。
- [arithmetic.rs](../src/script/arithmetic.rs)、[expansion.rs](../src/script/expansion.rs)：检查算术与命令/参数展开；解析深度显式传递，不使用可变线程全局计数。
- [pattern.rs](../src/script/pattern.rs)、[globbing.rs](../src/script/globbing.rs)：有界模式匹配、实际目录游标、逐路径授权。
- [runtime.rs](../src/script/runtime.rs)：环境、控制流、展开、输入消费、状态、流式策略与显式缓冲回退。
- [pipe.rs](../src/script/pipe.rs)、[streaming.rs](../src/script/streaming.rs)、[count.rs](../src/script/count.rs)：有界字节队列、并发阶段、逐块文件读取；流式/缓冲 wc 共用计数器，printf 共用格式器。
- [control.rs](../src/script/control.rs)、[jobs.rs](../src/script/jobs.rs)：合作式暂停/取消、实际 ACK、作用域作业、等待与 join。不是宿主信号或内核调度器。
- [output_mux.rs](../src/script/output_mux.rs)：最终stdout/stderr标签队列，调用线程实时消费及取消；[job_output.rs](../src/script/job_output.rs)：后台授权spool、应用capture回退与消费后回收。
- [modules.rs](../src/script/modules.rs)、[shared.rs](../src/script/shared.rs)：模块桥与真实资源共享；不建立空的假任务表或假 FD 表。
- [fd.rs](../src/script/fd.rs)：句柄薄适配；模式、代际、IO 进度与身份边界见[句柄专题](file-descriptors.md)。
- [shell.rs](../src/shell.rs)：提示符、认证 UI、身份切换与结束作用域；[src/lib.rs](../src/lib.rs)：真实二进制和测试共用模块库。
- [功能测试入口](../tests/script_language.rs)、[真实进程测试](../tests/script_cli.rs)：测试调用实际实现；所有新增功能测试在 `tests/`。

**分工边界**：Shell 不重写文件系统业务。访问经过 `VirtualPath`、实际 `Account` 的权限规则和 `DataRoot`；写入分类、对象权限、原子提交、目录持久性与恢复以[文件系统专题](filesystem.md)为准。共享的是已授予的同一个 DataRoot，不重新 ambient 打开目录冒充继承能力。

## 2. 初始化后可运行的入口

先在项目目录运行 `cargo run`。以下输入到 ElaraOS，不是宿主 PowerShell：

```text
sh -c 'echo hello; false || echo recovered'
sh /tmp/demo.sh world
sh -n /tmp/demo.sh
source /tmp/context.sh
. /tmp/context.sh
```

- `sh FILE [ARGS...]`：授权读取虚拟根内 UTF-8 文件；`$0` 是传入路径，`$1` 起为参数。
- `sh -c TEXT [NAME [ARGS...]]`：NAME 是 `$0`，缺省 `sh`。
- `sh -n FILE`：解析整份程序，不执行、不改变变量、目录或文件。
- `source` / `.` 也接受 `-c/-n`；变量、函数和目录变化保留，包括错误前已经成功的变化。无参数继承调用者位置参数；有参数临时替换 `$1...`，保留调用者 `$0`；结束后恢复参数。
- `sh` 隔离变量、函数、参数和目录变化；真实 FS、任务、FD、日志资源仍共享。子脚本 `fd close` 会关闭外层可见句柄。
- 提示符可直接输入赋值、if/for/while/case、函数、重定向、管道和 `&`。不完整的引用、展开、heredoc及复合语句可续行，整段解析通过前无前缀效果；非法语法与不完整输入按类型区分。终端编辑、多行与资源边界见 §3.4。
- `sh --profile common-v1 -c TEXT` / `source --profile common-v1 -c TEXT` 选择与Ring3共用的有界语法；前者隔离子环境，后者保留当前环境。也接受单物理命令文件及 `-n` 检查，末尾可有一组LF/CRLF。共同命令、容量与平台差异见[共同契约](shell-improvements.md#语言与平台profile)。
- 提示符 `exit [N]` 结束程序并返回 0–255；省略 N 使用 `$?`。管道阶段的 exit 不关闭调用者；sh 的 exit 只结束子脚本；source 的 exit 结束当前调用环境，return 只结束 source/函数调用。
- `#!/bin/sh` 按注释处理，不启动宿主 `/bin/sh`，也不支持直接执行 `./script.sh`。

## 3. 已实现的语言子集

| 类别 | 可用语法 | 边界 |
|---|---|---|
| 分词 | 空格、Tab、LF、单/双引号、反斜杠、相邻词段、空引号 | `#` 仅在词首开始注释；单引号不展开；保留转义字面的属性 |
| 文件编码 | UTF-8、LF/CRLF | CRLF 归一为 LF；诊断偏移按归一文本的 UTF-8 字节，无效 UTF-8/控制字符拒绝 |
| 变量 | `X=value`、`export X=value`、`unset X`、`local X=value` | 赋值不分词；local 仅函数可用，结束后恢复；set -u 区分未定义 |
| 参数 | `$X`、`${X}`、位置参数、`$#/$?`、`"$@"`、`${#X}` | 长度按 Unicode 字符；`$@` 必须独占整词 |
| 参数修饰 | `${X-word}`、`${X:-word}`，以及 `= / + / ?` | 区分 unset/空值、有无冒号；未用分支不求值 |
| 截取/替换 | `${X#pattern}`、`## / % / %%`、`${X/old/new}`、`${X//old/new}` | 前后缀支持引用感知 wildcard；替换仅字面模式，不是完整 Bash 模式替换 |
| 命令/算术展开 | `$(commands)`、`$((n + 1))` | 实际解释器，不是宿主 eval；命令替换去尾部 LF，输出要求 UTF-8 且无 NUL；算术为检查溢出的 i64 十进制、变量、单目、四则/余数、比较与逻辑短路 |
| 字段/路径展开 | IFS、`* / ? / [a-z] / [!a]`、`~ / ~/path` | 仅裸展开分词/glob；隐藏项须显式点开头，未匹配保留字面；不支持 ~user |
| 顺序/条件 | 换行、`;`、`&&`、`||` | 条件按状态 0/非零；管道/连接符后可换行 |
| 分支 | `if ...; then ...; elif ...; else ...; fi` | 关键字仅在语法位置有效 |
| 循环 | for（有/无 in）、while、until | 无 in 遍历参数；共用执行预算 |
| 函数 | `name() { ...; }`、调用、return、local | 参数/局部变量恢复；内建/系统命令保留，递归有限 |
| case | `case WORD in p1\|p2) commands ;; *) commands ;; esac` | 首个匹配分支；引用影响模式；无 `;& / ;;&` |
| 选项/退出 | `set -e/-u/+e/+u`、`trap 'commands' EXIT`、`trap - EXIT` | -e 区分条件位置；正常 exit/EOF 执行 EXIT 一次；已观察的合作式取消不再执行 handler 的模块效果 |
| 控制 | break、continue、exit/return `[0..255]` | 无层数参数；错误上下文失败 |
| 重定向 | `< / > / >>`、`<< / <<-`、`2>`、`2>&1`、`3<&0`、`3>&-` | FD为0..9，静态单数字复制/关闭；重复重定向按源码顺序，复制绑定当时目标；非多文件事务 |
| 子Shell | `(list)` | 隔离环境/cwd/退出处理，共享已授权文件能力、Runtime与预算 |
| 管道 | `a | b`、`a |& b` | 适用阶段真实并发流式，stderr可合流；其余显式有界缓冲，见 §3.2 |
| 后台/作业 | `program &`、jobs、bg、fg、wait、kill | 解释器作用域 worker，%ID；非宿主进程组/信号；见 §3.3 |

### 3.1 内建与模块命令

语言内建：`:`、true、false、echo、printf、pwd、cd、whoami、cat、wc、ls、mkdir、touch、rm、rmdir、export、unset、local、set、trap、test、`[`、exit、return、break、continue、sh/source/`.`、jobs/fg/bg/kill，以及用户函数。模块桥接入 ps、sleep、wait、users、log、fd、mv/cp/stat/find/du；对象归属新增桥的进度以文件系统账本为准，不把它算作 Shell 自行实现的 FS 业务。

- printf：`%s/%d/%%`、`\n/\t/\\`，按参数重复格式；无宽度、精度等扩展。
- wc：`-c/-l/-w`；缺省字节数，只有计数输出，不是 GNU 全格式。逐块保持跨块/文件的单词状态。
- cat：原始字节，不补换行；无文件参数使用当前阶段输入，不读取外层提示符/密码。最终sink及文件重定向逐块写，可传多MiB；报告capture、命令替换与显式缓冲中间数据仍各限64KiB。
- status：输出调用前的最后状态；供共同profile无需变量展开即可取得状态，随后status本身成功为0。
- heredoc：未引用delimiter的正文展开参数/命令/算术，引用delimiter保留正文；`<<-`只剥离行首Tab，多正文按源码顺序绑定。复杂展开delimiter及反引号不支持；正文里的引号、括号和分号不重新变成外层语法。
- cd 无参数使用 HOME 初值，仍按实际账户授权；修改 USER 不改变身份。
- touch 已存在报错，不更新时间戳；多路径按顺序执行，不是事务；没有递归删除。
- test：空/非空、`! / -n / -z / -f / -d`、字符串 `= / !=`、整数 `-eq/-ne/-lt/-le/-gt/-ge`。
- `help/info/clear/su/passwd/useradd` 仍是独立提示符 UI 控制，静态复合调用整体预拒绝；动态名字也不能取得认证输入。

### 3.2 真正流式管道与回退

原有静态内建快路径覆盖echo、printf、cat、wc、pwd、whoami、true、false、`:`。其他阶段尝试共用执行器中的解释器worker：函数、子Shell、复杂展开与重定向可并发；可fork的真实模块继承同一Runtime/预算。准备失败在读取和效果前返回类型化回退，已启动后失败不会顺序重跑。模块数据路径仍须具备流接口；默认有界adapter不能伪装为任意大数据支持。

```text
cat /tmp/large | wc -c
printf '%s\n' a b | wc -l
```

- 每阶段真正并发，队列有背压、EOF 和读端关闭唤醒；不是先收集整个中间 stdout 再执行下一阶段。
- stdout/stderr共用最终8×4096字节标签队列，调用线程实时送sink；stderr不等阶段结束才收集。sink失败取消整条管道并join所有worker。
- 文件系统mv/cp/stat/find/du/fsstat和FD流式接口直接写sink；未实现流接口的其他模块继续使用有界adapter。find沿用文件系统有界遍历快照，不宣称枚举零内存。
- 文件源调用真实 `OpenFile`，以 READ 模式逐次最多 4096 字节读取；打开时 length 是该次读取上限，后续追加不会导致永不 EOF。这不是内容一致性快照，已有范围内并发修改仍按后端语义。
- 末阶段状态为管道状态；`StageOutcome::Exited/Panicked/NotStarted` 保留每阶段结果。上游读端早关兼容状态 141，取消兼容 130，但不表示发送了真实 SIGPIPE/信号。
- `Report.mode` 明确 Buffered / Streaming / Mixed；每条多阶段管道的 `Trace` 保存 `Strategy`、阶段状态、队列真实统计和继承输入实际消费量。
- 失败返回 `Completion::Failed { error, partial }`，保留已收集输出、阶段状态与消费进度；**不重放已经消费的父 stdin**。队列统计不可读使用 `QueueSnapshot::Unavailable`，不伪造零进度。

| BufferedReason | 回退原因 | 实际代价/边界 |
|---|---|---|
| InterpreterCommand | 内建快路径不接受的阶段 | 优先尝试解释器并发stage；真正回退时中间数据最多64KiB |
| ComplexExpansion | 内建快路径不接受的复杂展开 | 转解释器stage执行一次，不预展开后重放；命令替换自身capture仍64KiB |
| ExpansionPreflight | 简单参数准备失败 | 转原解释器给出既有诊断；未启动流式 worker |
| AtomicOutputRedirect | 内建快路径不处理的输出重定向 | 解释器stage可逐块写已授权OpenFile；不承诺整份大文件的多文件原子事务 |
| ModuleIsolation | 模块不能fork且无法证明纯解释器 | 在启动/消费前明确回退；64KiB有界代价，不绕过模块能力 |
| StageQuota | 超过 16 阶段 | 原有顺序有界解释，不超额启动线程 |
| WorkerQuota | 进程总池/Utility 名额不足 | 不等待抢占前台名额，显式回退；大输出可能因 64 KiB 上限失败 |
| WorkerPoolPoisoned | 池锁不可用 | 明确回退原因，不宣称资源预留成功 |

流式取消返回 **ConnectionAborted** 等不可重试中止；不能使用 Interrupted，`Write::write_all` 会自动重试 Interrupted 并可能永远不退出。

### 3.3 作用域作业与身份生命周期

```text
sh -c 'echo background; exit 3' &
jobs
wait %1
echo $?
sleep 1 &
kill -STOP %2
jobs
bg %2
fg %2
```

这里 %1/%2 只适用于新会话，实际使用按打印 ID：

- `&` 可包裹一条连接链/复合节点；worker 环境副本隔离变量、函数、参数和 cwd，真实模块资源共享。后台 stdin 为 EOF，不抢提示符或密码输入。
- 登录域stdout/stderr写入原DataRoot/Account授权的0600任务临时spool，每次最多4096字节，两通道共享64MiB磁盘预算；wait/fg分块写最终sink，兼容顺序为先stderr、再stdout、再作业状态，不承诺作业生成时的跨通道总序；未wait的输出保留在作业记录，shutdown取消/join后丢弃并回收。应用域缺少/tmp授权，显式回退到64KiB capture；旧wait报告API也保持64KiB预算。不是完整POSIX异步FD继承。
- 会话最终退出先join后代，再释放自身cwd/FD并精确回收；后台Job最终边界同样释放自己的cwd。可复用Program仍保留cwd身份，外部仍持有的对象按文件系统既有Deferred恢复契约处理。
- jobs 显示 Running/PauseRequested/Stopped/Resuming/Cancelling/Cancelled/Exited/Panicked。Stopped 必须所有已注册 worker 实际 ACK；Cancelled 必须 worker 实际观察取消，晚到请求不改写已完成成功。
- 已观察的合作式取消保持`Flow::Abort(130)`，不追加`Error: execution cancelled`、嵌套脚本的`status 130`或EXIT trap非法控制流诊断；取消前已交付的stderr和真实错误保留。只有取消请求而未观察到取消时，仍按实际命令结果报告；显式`exit 130`保留原有非零退出诊断。回归守卫见[cancellation.rs](../tests/script/cancellation.rs)，当前验收状态统一见[Shell改进账本](shell-improvements.md)。
- `bg %ID` / `kill -CONT %ID` 请求恢复；`fg %ID` 恢复并等待；`wait %ID` 等待、取结果、移除记录并 join。wait/fg 回收后旧 ID 失败；不能等待自身。
- `kill [-STOP|-CONT|-TERM|-INT] %ID` 仅合作式控制本解释环境，不操作宿主 PID。暂停时间不计入 sleep 的活动等待时间。
- 完成而未回收也占槽，总记录最多 16；容量/身份/closing/ID 溢出门在 module fork 与 worker 创建前。ID checked_add，不 wrap，不在身份切换时复用。
- `ModuleFork::Ready/Unsupported` 明确是否支持共享工作上下文。fork 只能非阻塞克隆能力，不执行脚本/IO、不重入 registry；拒绝不发布假作业。
- 一个提示符程序中的同步调用和 `&` 后代共用同一个 `Arc<Budget>`，总计 4096 步；新提示符程序创建新 invocation。不能用递归 `&` 重置预算。
- Shell exit、EOF、IO 错误先取消并 join 全部作用域作业。su 在改变实际 Account 前先 join 旧作业、关闭旧 FD（保留代际）、丢弃旧私有输出并清 Context；不能只改 owner 标签。
- 旧 `sleep N bg / ps / wait ID` 仍是 TaskTable 接口；数字 ID 与作用域 `%ID` 是两个命名空间。后台 worker 不允许创建 detached 旧计时器或阻塞等待旧 TaskTable；应使用作用域 `& / wait %ID`。这不等于旧任务模块已经拥有一般进程调度能力。
- [任务运行时V1](task-lifecycle.md#task-runtime-v1-2026-11-29)已接真实执行门：前台/管道继承QoS，后台子任务不得自行提升；timer、作业和同步应用共用worker/grant预算。额度等待检查暂停/取消，管道全部worker准入后才启动；失败释放名额。runtime只读计量，ps/jobs追加上下文；内核抢占与物理内存仍未实现。

### 3.4 交互编辑与输入生命周期

真实终端支持上下历史与草稿恢复、左右Unicode光标、Backspace/Delete、Home/End、Ctrl-A/E/U/K及Tab命令/虚拟路径补全；补全复用Account与DataRoot授权，不枚举宿主路径。水平视口按Unicode显示宽度重画，终端尺寸只在进入/Resize时查询。

历史仅存内存，最多128条/64KiB；身份/密码控制、含敏感关键字等输入不保存，身份及密码UI前清空历史。关键字过滤不能识别任意自定义秘密。认证继续独立隐藏输入；编辑器raw mode覆盖整段多行，Ctrl-C取消整段并置130，空行Ctrl-D/Z为EOF。多行最多64KiB/1024物理行；损坏或超限续行结束会话，不能把剩余尾行当新命令执行。普通重定向stdin不使用行编辑或历史。

Tab同时补当前用户函数、内建命令和已授权虚拟路径，识别管道后的命令位置。文件名中的空格、美元符等以安全字面转义写回，不执行文件名内容；复杂动态展开不尝试猜测。多候选显示列表，最多128项/8192字节，截断时停止自动扩展，避免将不完整集合误当公共前缀或唯一候选。

## 4. 跨模块命令契约

`ModuleCommands::execute(Request)` 是稳定入口，后续模块不需要改词法和 AST：

- Request：命令名、已展开参数、虚拟 cwd、实际缓冲 stdin，不传宿主 Shell 指令字符串。
- Dispatch：Handled(CommandOutput) / Unsupported，执行失败另用 Result；不以 Option 混掉失败与未注册。
- CommandOutput：status、stdout、stderr、InputUse::Untouched/Consumed(N)。解释器验证消费量并真正推进输入。
- 流接口为StreamRequest/StreamDispatch::Handled或Buffered；InputPolicy明确Unused或Buffered额度。兼容预读有界且失败不提交消费。FD的read/readat/write/writeat已接分块通道；大read进入capture前先拒绝，避免提前移动游标。
- SystemModules 直接调用真实模块；SharedModules 使用同一任务/FD/log 资源的 Arc/Mutex，共用授予的 DataRoot 和实际 Account。固定 tasks→files 锁顺序；受控 sleep/旧 wait 不持有 FD 锁。
- 文件写入仍受 FS 类别/对象权限/事务规则约束，运行时错误不是整个脚本回滚。

## 5. 明确未支持

宿主未支持完整POSIX/Bash、动态或多位FD、复杂heredoc delimiter、反引号、数组、算术赋值/自增/位运算、完整模式替换、非EXIT trap、eval、宿主外部程序/ELF及宿主真实进程组/抢占式调度、完整文件名行列诊断。宿主exec只执行已授权虚拟脚本；Ring3的ELF/内核信号能力见用户运行账本，不与宿主混算。

- 不支持的语法整份预解析拒绝，前面命令不会先执行。未注册命令在求值时状态 127；默认无 errexit，后续仍可执行。
- IFS 空值不切分，未设为默认空格/Tab/LF；非空白分隔符保留中间空字段；不影响语法操作符或安全身份。
- 真实并发按 §3.2 的能力和准入门选择；作用域线程不是独立进程地址隔离或OS安全沙箱。异步输出仍是有界job报告，不等于完整POSIX重定向继承。

## 6. 资源与安全契约

| 项目 | 上限/规则 |
|---|---|
| 文本 / token | 64 KiB / 4096 |
| 解析/展开/总调用深度 | 各 32 层；函数、sh、source 共用调用深度 |
| 执行预算 | 每 invocation 4096 步，同步及异步后代共享 |
| 报告capture / 命令替换 / 缓冲管道 / 展开词 | 各64KiB；最终数据sink和文件重定向不受报告capture总量门限制 |
| 登录域后台输出 | stdout/stderr共享64MiB授权磁盘spool；应用域无spool授权时64KiB capture；仍受文件系统配额约束 |
| 交互多行 / 历史 | 整段64KiB/1024物理行；内存历史128条/64KiB |
| 流式队列 | 块 4096 字节、排队 8 块，每队列 payload 最多 32768 字节；端点 pending/argv/输出等另外有界，**不是整个进程 RSS 上限** |
| stream worker 池 | 单宿主进程最多 16，Utility 最多 8；Foreground/Utility 名额策略，不是宿主线程优先级或内核 QoS |
| 作业记录 | 每 Shell 作用域最多 16，完成未 wait 也占槽 |
| 参数 / 提示符输入 | 参数最多 1024/64 KiB；输入 64 KiB，超长/非法 UTF-8 整行排空后拒绝 |
| 变量与保存绑定 | 最多 256，键值及保留 local/临时旧值合计 64 KiB；恢复不能越过预算 |
| 函数 | 最多 64 |
| glob | 快照 4096 项、页 256；总枚举 4096，结果 1024/64 KiB |
| 模式 | 4096 字节，匹配最多 100000 步；截取/替换另计共享执行预算 |
| 权限/审计 | 实际 Account；修改 USER 无效；日志只记操作/状态/步数/模式，不记脚本、参数/FD 正文或密码 |

语法错误/-n 无求值副作用；运行时错误不会回滚已经成功的效果。原子可见性、目录持久性和提交后清理不能混称“已持久化”。

## 7. 示例与复现

[shell-demo.sh](examples/shell-demo.sh) 为文档示例。真实 CLI 测试将它部署到独立测试根，不修改 `.env` 指向的数据。参数 world 的输出：

```text
星澜脚本
hello Alice
hello Bob
arg=world
3
```

项目目录验收命令：

```powershell
cargo test --offline --target-dir target/shell-build --test script_language -- --test-threads=1
cargo test --offline --target-dir target/shell-build --test script_cli -- --nocapture
cargo test --offline --target-dir target/shell-build -- --test-threads=1 --nocapture
cargo clippy --offline --target-dir target/shell-build --all-targets -- -D warnings
cargo run --offline --target-dir target/shell-build
```

隔离构建目录避免与用户运行的旧 exe 冲突；测试根在 `target/test-data`，不终止用户程序。全量采用显式单线程测试次序，避免对进程全局 worker 配额的验收互相干扰，不等于禁止产品内部并发。

## 8. 验收记录

### 8.1 功能 → 测试

| 功能 | 测试文件 | 代表性证据 |
|---|---|---|
| 共同前端/UI预拒绝/输入预算/身份 | [interactive.rs](../tests/script/interactive.rs) | 直接语法、状态、字节精确输出、超长/UTF-8 整行排空 |
| 展开/算术/引用 | [expansions.rs](../tests/script/expansions.rs) | 实际命令替换、未用分支无效果、检查算术与整体预解析 |
| local/选项/IFS/EXIT/累计预算 | [declarations.rs](../tests/script/declarations.rs) | 保存绑定门摘掉后实际长度错误，不只是缺错误文字 |
| glob/tilde/授权/限额 | [globbing.rs](../tests/script/globbing.rs) | 实际有界目录游标、禁止目录不枚举、未匹配枚举 |
| case | [case.rs](../tests/script/case.rs) | 首个分支、引用模式、命令替换括号/注释 |
| 嵌套 sh/source | [nested.rs](../tests/script/nested.rs) | 参数/输入/状态恢复、FD 共享、总调用预算 |
| 词法/AST | [lexer.rs](../tests/script/lexer.rs)、[parser.rs](../tests/script/parser.rs) | 引号/转义元数据、整体预检查、嵌套上限 |
| 求值/模块/原Shell | [runtime.rs](../tests/script/runtime.rs)、[shell.rs](../tests/script/shell.rs) | 控制流、文件效果、模块输入消费、权限、日志隐私 |
| 有界 pipe / cooperation | [pipe.rs](../tests/script/pipe.rs) | 实际 blocked_writes、二进制往返、EOF、早关、ACK、取消不可重试 |
| 并发流式与回退 | [streaming.rs](../tests/script/streaming.rs) | 2 MiB→2097152、printf→131200、消费失败不重放、typed fallback、配额释放 |
| 作用域作业 | [jobs.rs](../tests/script/jobs.rs) | 实际模块/嵌套 FD 共享、EOF stdin、退出/身份 join、暂停/恢复/取消、容量前置门、ID不复用、预算共享 |
| 实际程序 | [script_cli.rs](../tests/script_cli.rs) | 文件脚本、直接语法/exit 7、2 MiB流、后台退出3、暂停/恢复、取消130及无后续文件 |

### 8.2 最新执行与历史快照

2026-11-30四项改进的当前同源结果与源码身份仅由[Shell改进账本](shell-improvements.md)维护；本节以下数字和Clippy失败均保留其历史日期，不作为当前源码通过或失败的判据。新增用例为[multiline.rs](../tests/script/multiline.rs)、[redirection.rs](../tests/script/redirection.rs)、[data_stream.rs](../tests/script/data_stream.rs)、[common_profile.rs](../tests/script/common_profile.rs)、[共同fixture](../tests/script/common-v1.json)及[ConPTY](../tests/terminal_pty.rs)。

- M4 历史稳定快照：152 模块单元 + 118 脚本功能 + 5 实际进程/ConPTY = **275 通过**，当时严格 Clippy 通过，源码/测试前后一致。此数不是 M5 当前工作树的全量结果。
- 最新稳定全量（2026-11-08）：`cargo test --offline --target-dir target/shell-build -- --test-threads=1 --nocapture`，**169 模块单元 + 145 脚本功能 + 6 实际进程/ConPTY = 320 全部通过，exit 0**。145 包含原118及 pipe8、stream7、jobs12；6 为 FD、文件桥、日志、对象归属、脚本真实进程及 ConPTY，不叠加历史批次。源码/测试前后 SHA-256 一致：`961b66b74116bbe0ca5356d39d90f6e78d266318fb0d0b792b5ef08e03dad19c`。
- 同批严格 Clippy **未通过，exit 101**：`src/filesystem/ownership.rs:293` collapsible_if；`src/filesystem/ownership_model.rs:66` manual_is_multiple_of、`:102` write_with_newline。均为并行 FS 增量，本会话未改其业务/守卫、未加 allow、未放宽门槛；不能把测试通过写成全仓质量门全绿。
- M5 修正后真实 CLI 通过：2 MiB→`2097152`、后台退出3、STOP 实际 ACK、bg/fg回收；TERM 后 wait和嵌套诊断均为130，无 status 2、无取消后的文件。正常 exit/EOF 和身份切换 join、实际共享 FD、空后台stdin、满表前置门/前台存活均纳入功能回归。
- M5 新增功能首次回归145中144通过，唯一失败是新增 FD 共享测试把 seek 参数顺序写反；按实际 `fd seek TOKEN OFFSET ORIGIN` 修正后145全过。取消错误曾被通用诊断映射为2，已按实际观察状态统一传播130，并防止嵌套sh/source/条件分支和EXIT handler在取消后执行更多效果；未改FS或时间阈值。
- M5 必要性对照（独立 rustc 编译，源码只在内存变更）：正常大文件/消费守卫各通过；强制全部缓冲后实际输出 `0\n` 而非 `2097152\n`，断言 exit 101；摘掉父 stdin 的 drain 后剩余字节断言 exit 101；取消类型改回 Interrupted 后 write_all 在 5 秒内无法结束，独立进程被限时终止并等待退出。源码/测试哈希前后一致。独立编译包装首次未正确定位 filesystem 子模块，修正后才执行对照，首次编译失败不计为守卫红。
- M4 必要性：分别移除 local/临时旧值预算，编译成功后得到 `40000:40000`，正常必须 `40000:0`，断言 exit 101；嵌套重置预算变体为 15 而非 4096，守卫红；移除 Literal 转义元数据后词法守卫红。生产文件未改。
- M3 236（152+79+5）、更早 190（133+54+3）、128/126/101 等为历史，不叠加。FD14、FS 批次已包含在对应总数中。
- Ubuntu/Linux 原生、真实断电、全部 Windows 终端、全部敌对并发未测。Windows ConPTY 不外推为所有终端通过。

<a id="9-已批准开发顺序"></a>

## 9. M1–M5历史开发顺序

| 顺序 | 状态 | 边界 |
|---|---|---|
| 1. mv/cp/stat 薄适配 | 已验证，附 find/du | 真实 FS 接口，不改 FS 业务 |
| 2. 共同交互/脚本入口 | 已验证 | 直接单行程序；多行续行 UI 未完成 |
| 3. 脚本互相调用 | 已验证 | 参数/输入/环境恢复、共享资源和预算 |
| 4. 常用语法 | 已验证限定子集 | 不外推完整 Bash |
| 5. 流式管道与作业控制 | 功能与真实 CLI 验收通过；全仓严格 Clippy 待 FS 三处 lint 修正 | 仅适用阶段流式；typed fallback；作用域合作式控制，不冒充内核信号/进程组 |

本表是已批准推进顺序，不因模块能编译便宣称全量完成；新增能力须同步本文件、命令账本、README 和 help。

## 10. 修订记录

| 日期 | 修订 |
|---|---|
| 2026-11-08 | M5 接通真正并发有界阶段与作用域作业，就地撤回“全部顺序缓冲”“不支持 &”；注明回退代价、队列/RSS边界、ACK/实际观察、共享预算、身份/退出join。取消统一130，新增共享FD测试参数顺序纠正；稳定全量169+145+6=320通过，三个必要性对照成立。全仓严格Clippy仍有FS三处lint，未放宽。 |
| 2026-11-08 | M4 常用语法限定子集、提示符/累计参数/保存绑定预算、显式解析深度；275 与严格 Clippy 通过，local/临时旧值必要性数据变体红。 |
| 2026-11-08 | M1–M3 文件桥、共同前端、exit 和嵌套接通；清除普通命令双分发，迁移 cat 字节精确/多路径/合法操作符，保留授权和 FD 操作审计。236 与严格 Clippy 通过，共享预算变体红。 |
| 2026-11-08 | FD 薄适配与 owner 绑定、身份关旧能力保代际，14功能及真实 CLI；190 历史快照。 |
| 2026-11-07 | 独立 lexer/parser/runtime 与 sh/source；模块库统一测试入口，真实任务/用户/日志和输入消费；128/126 历史快照。 |

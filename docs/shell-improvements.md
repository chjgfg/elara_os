# Shell 改进范围与验收账本

更新日期：2026-12-01。本文件为四项改进的单一权威账本；语言参考见 [shell-scripting.md](shell-scripting.md)，Ring3 平台边界见 [user-runtime.md](user-runtime.md)。

## 2026-12-01 宿主回归修复

基于时间V1交付提交9293583，修复原全库及旧运行时集成中的两项红灯。这两项是普通正向测试的实际失败；在无时间模块的基线复现，只证明问题早已存在，不属于必要性摘门的预期失败。下方四项改进集成回执保留其原始快照。

- `cat`旧用例仍要求超出65536字节时报显示上限，与最终sink流式输出契约冲突。更新为精确核对65537字节、UTF-8短文件、无额外LF和退出状态0；同步修正help。报告capture及命令替换仍保留64KiB限制，相关原测试继续参与回归。
- 已观察的合作式取消沿`Flow::Abort(130)`传播；普通命令、展开失败、管道收尾、嵌套`sh/source`及EXIT trap不再追加取消伪错误、`status 130`提示或非法控制流提示。保留取消前已交付的stderr与真实错误，不清空作业输出。
- 原`task_runtime`真实进程用例的`result.stderr.is_empty()`及worker回收断言保持不变，定点复核通过：进程退出0、Utility workers=0。`cat`新用例定点复核亦为1通过/0失败。

[取消诊断守卫](../tests/script/cancellation.rs)通过真实JobTable/module/Worker边界确定性触发取消，不依赖sleep竞态；九项全部通过，包括正常错误、仅请求但未观察取消、显式`exit 130`三个对照。修前先加入的七项为1通过/6失败，六项均命中对应诊断断言；因此不能用删除原空stderr断言或在取消时统一清空stderr替代此修复。入口仍为[script_language.rs](../tests/script_language.rs)。

扩大全目标扫描时，完整库为1467通过/0失败/4忽略；随后`accounting_cli`为10通过/5失败，Cargo在该target停止。五项分别覆盖blocks、leases、log、transactions、versions的拒绝场景，均停在[旧测试助手](../tests/accounting_cli.rs)第26行的空stderr断言：助手仍要求诊断并入stdout，而真实Shell已使用独立stderr。修复前提交9293583的干净已跟踪源码在独立Cargo目录实跑同组15项，复现相同10/5、五个失败名称及诊断。这五项是另一组待处理的测试契约问题，不是预期失败；本次不修改这些测试或文件系统实现，也不能据本次两项修复宣称仓库全目标全绿。原全目标失败输出保留，未运行的其余target不继承通过。

## 2026-12-01 四项改进集成快照（回归修复前）

四项Shell改进及追加收口已在main的ed98d2c27d220b068b079b2b9d4ac4d6db5654c7基线上完成本轮受影响范围验收，保留网络/设备19个新增提交。源码冻结558个文件，SHA-256为 `4a7480640b412120ddc46e06d5184c6d4675ea498d8edd50b202c8faac9cbea3`。全部运行阶段及report均passed；下方11月30日两份回执仅证明各自历史快照，不拼入本轮结论。

[12月1日正式回执](shell-improvements-acceptance-2026-12-01.json)为619,707字节，SHA-256为 `b11e7dd07064548e10787e17e771bec2e3e64fed1b15e058aae0b016645a5816`。已从target原字节导出并重新导入，完整对象及字节哈希一致；包含558文件清单、各组测试身份、原始输出、内核构建、两轮Ring3与必要性反例。Shell源码指纹不含文档；network探针另冻结562项，包含README及相关网络/设备文档，逐项字节核对一致。

| 阶段 | 本轮集成快照实测 |
|---|---|
| build | 通过，150.656秒；Ring3 Shell 16,056字节，原16KiB镜像门不变；内核/app严格Clippy通过 |
| windows | 通过，1,445.812秒；严格全目标Clippy零告警（249.703秒）；739次执行/0失败/0忽略 |
| host | 通过，304.672秒；18项共同用例逐项stdout/状态核对，禁止前缀文件不存在 |
| ring3 | 通过，74.531秒；初启/同盘重启各18项共同用例及19个原内核场景、exit33、物理页归还；另验编辑/历史/Tab/多行、stderr隔离、EOF回收、嵌套run及每轮16次短命管道，SSE路径 |
| negative | 通过，131.938秒；仅target副本摘共享parser拒绝门，两轮实际产生禁止文件并精确命中no-prefix守卫，生产源码不变 |
| network | 通过，133.781秒；两次真实Ring3 connected UDP/fork/exec启动，并检查原IRQ/块设备/Shell作业控制兼容；不等于完整58次网络矩阵 |
| report | 通过，0.672秒；六份运行回执及内核构建均同当前源码、内核产物哈希一致；SHELL_COMMON_ACCEPTANCE_OK 18 |

Windows的739为各target测试执行次数：script库27、signal库6、完整user_runtime库161、network库192、network_runtime库22、device库81、shell_input12、script_language234、真实CLI2、ConPTY2。signal包含在user_runtime过滤集中，共享parser也在不同target执行；不将重复执行计为独立新增用例。ConPTY实际验证编辑、Unicode、历史/草稿、函数与路径Tab补全、多行、Ctrl-C/EOF、密码隐藏和回显恢复。

三处文本冲突保留双方能力：Cargo.lock同时保留smoltcp和终端依赖，README保留网络/设备入口，Ring3数字输出保留main负数格式及Shell独立stderr句柄。build从真实C函数抽取测试-1、i64最小/最大值、0及输出通道：正例exit0；仅target副本摘符号门后exit2，原断言不变。

用户已授权合并及跨会话协调，网络会话已明确让出共享main窗口，其未提交TCP用户态接线留在独立network-stack工作区，不在本次回执内。交付顺序为Shell单提交、main快进、Gitee与GitHub依次推送并分别ls-remote核对，完成后通知网络会话恢复；实际提交与远端状态由Git refs证明。开发和验收均在Shell独立worktree完成。集成前恢复点58d8ab97cc6f2734a7ca4ce2e0abba30fe162263与55e501a9c7498377b17af33f4c71571e17d33ec4保留，不删除。

20a1edd集成版因main随后新增TCP通道提交而作废，只在核对PID和命令后结束本会话旧Windows批次，诊断记录留target，不作为最终证据。接入ed98d2c后536个未受增量影响的旧源码文件及两份历史JSON原字节不变，全部阶段重新同源执行。全仓测试、Linux、AVX、Bochs和完整网络矩阵未在本轮重跑，不继承其他回执的通过结论。

## 隔离与交付

- 基线为 main / aef747a5083e6d7d937dc525048d463f167adb8c；分支为 codex/shell-improvements，开发、测试和构建均在独立 worktree。
- 设备会话工作目录不编辑、不切换、不还原、不构建；已安装 Zig/QEMU 只读复用，其缓存、磁盘与验收副本均在本 worktree 的 target/。不读取真实 .env，不修改 Windows 服务、注册表、驱动或启动配置。
- 用户已授权本里程碑交付；main合并及Gitee/GitHub推送使用与其他模块协调的串行窗口，禁止覆盖或夹带其他会话未提交修改。

## 追加收口验收结果（revision2）

2026-11-30，四项Shell改进及追加收口已完成该历史快照受影响范围验收：管道stderr实时有界复用、最终会话及后台cwd释放、嵌套终端归还票据、Ring3 stderr能力/基础编辑、文件系统模块sink、后台授权spool和宿主补全均已写入独立分支。下方427文件回执只证明首轮历史快照；本节为集成前430文件源码的历史结果，不证明2026-12-01主线集成版。

[revision2历史回执](shell-improvements-acceptance-2026-11-30-revision2.json)含430个源码/测试/工具文件的逐项清单，以及各阶段原始命令、输出和测试身份。源码摘要为 `c4000c9911de90824681e8760c5eae6675b9794ce3d127ceb08d91382cfd1aa5`；JSON为206,418字节，SHA-256为 `fb2b6e6eef5c31366577cd47f32891e8d26d402d995a559deca2840f8857a6c9`。从target原字节导出后，已重新导入并核对对象及字节哈希一致；首轮JSON未覆盖。文档不属于源码指纹。

| 阶段 | revision2历史快照实测 |
|---|---|
| build | 已通过，42.000秒；Ring3 Shell 16,232字节，保留原16KiB镜像门；内核/app严格Clippy通过 |
| windows | 已通过，779.891秒；严格全目标Clippy零告警（206.843秒）；script库单元27、signal库单元6、输入harness12、script_language234、真实CLI2、ConPTY2，合计283次测试执行/0失败/0忽略 |
| host | 18项全部通过，阶段142.375秒（含构建132.203秒）；逐项stdout/状态与Ring3相同，禁止前缀文件不存在，未再出现自身cwd清理警告 |
| ring3 | 已通过，59.094秒；18项在初启/同盘重启各逐项核对，两轮各19个原内核场景、exit33及物理页完整归还；另核对native编辑、stderr重定向、EOF后台回收、真实嵌套run归还及每轮16次短命管道，SSE路径 |
| negative | 已通过，77.968秒；仅target副本摘共享parser拒绝门，两轮均实际产生禁止文件且精确命中no-prefix断言，正常源码不变 |
| report | 已通过，0.765秒；四份运行回执、内核构建和当前源码相同，内核产物哈希一致；SHELL_COMMON_ACCEPTANCE_OK 18 |

283为各target测试执行次数；共享parser单元在库和输入harness中均执行，不把重复执行说成独立新增用例。ConPTY实际验证函数/特殊字符路径补全、Unicode编辑、多行、Ctrl-C/EOF、密码隐藏和回显恢复。此前后台输出顺序失败保留原断言修复后，已通过完整234项集成；8项大数据、cwd释放及原克隆身份守卫同轮通过。

## 实现范围与边界

| 轨道 | 本轮实现 | 明确边界 |
|---|---|---|
| 交互 | 类型化不完整语法、多行整段预解析、历史/草稿、Unicode 光标/删除/Home/End、Ctrl-A/E/U/K、Tab 内建/函数/安全转义路径补全及候选列表、Ctrl-C/EOF | 内存历史128条且64KiB，不写历史文件；多行最多1024物理行/64KiB；身份切换清空历史；密码独立输入 |
| 宿主语义 | heredoc 与引号/展开/Tab stripping、0..9 FD按顺序重定向/复制/关闭、重复重定向、stderr管道、子Shell分组 | 静态单数字FD；复杂heredoc delimiter、反引号、POSIX全语义未支持；运行时失败不回滚先前合法效果 |
| 大数据 | 最终stdout/stderr sink、函数/分组/展开/重定向的并发解释器stage、FD分块read/readat/write/writeat、有界背压与嵌套取消链 | 报告capture及命令替换64KiB；登录作业spool共享64MiB；应用域及未实现流接口的模块有显式有界adapter；worker/隔离准入拒绝可回退，已启动失败不得重跑 |
| 共同契约 | 一份safe无分配Rust parser，同时用于宿主与Ring3 C ABI；共同fixture经过真实CLI及QEMU | 共同子集与host扩展、Ring3原生能力分开；不宣称所有宿主脚本可在Ring3执行 |

## 语言与平台profile

[contract/mod.rs](../src/script/contract/mod.rs) 是共同语法唯一实现；宿主 [common.rs](../src/script/common.rs) 直接转换其AST，不交给丰富语法二次解释。独立no_std crate使用同一文件；[baremetal/lib.rs](../src/script/contract/baremetal/lib.rs) 只承担有界C ABI及panic边界。C/Rust两侧核对Program为736字节。

- `elara-shell/common-v1`：最多511 UTF-8字节、48 tokens、3 stages、每stage16参数；前台管道、引号/转义、`< > >>`；输入重定向必须先于输出，同方向重复重定向拒绝。
- 共同命令为 echo、cat（0或1个文件）、pwd、cd（1个目录）、true、false、status、exit（0..255）。整份解析、能力筛选通过前不打开文件或执行命令；不支持的展开、FD、heredoc、分组等整体拒绝，不能悄悄变成字面参数。引用后的字面元字符保留。
- 宿主入口为 `sh --profile common-v1 -c TEXT`；隔离子环境。`source --profile common-v1 -c TEXT`作用于现有环境，验收用它对应Ring3交互会话的cwd状态。`-n`及文件入口同样检查profile；文件只可含一个物理命令，允许末尾一组LF或CRLF。
- Ring3入口为原生Shell中 `run /bin/shell --common`；内核用最多16层LIFO归还票据，使交出前台的合法调用者只能按序取回自己的原进程组，票据一次消费，普通后台和跨会话进程仍无权抢占。owner覆盖设置清空票据；进程退出删除其票据。共同profile以 `exit N` 离开后，原Shell继续读取终端。
- Ring3默认 `elara-shell/ring3-v1` 复用同一parser，另有末尾后台符、外部ELF与jobs等原生命令；宿主丰富语法为host扩展。宿主执行仍复用发起者Runtime/Budget，worker取消不是内核信号。
- 共同fixture比较stdout与最后状态；诊断格式/传输、宿主安全对象模型、Ring3真实进程/信号和文件容量不纳入等价范围。宿主使用独立stderr；Ring3通过ELARA_STDERR继承已授权句柄，缺省绑定初始stdout，stdout重定向保留原stderr，不等于完整POSIX描述符ABI。
- 相同相对路径用例分别在已授权的宿主 `/tmp` 与Ring3 `/data` 运行，文件系统实现仍各自独立；不修改宿主目录分类来迁就验收。

## 数据与失败契约

- `data_io::Input`共享打开描述、消费位置及有界lookahead；预读失败不吞掉字节，只有明确的InputUse提交消费。`Output`复制绑定当时的目标及偏移。
- stdout/stderr的最终sink与控制报告分开：多MiB数据逐块写，不依靠放大64KiB。短写记录实际成功字节；caller sink永久失败终止尾部效果；显式文件重定向失败为普通命令失败；Interrupted保留可重试语义。
- 函数、子Shell、sh/source/exec继承活动数据通道。解释器stage与原生内建stage共享有界执行器、worker池和join；模块fork在启动前完成；不支持隔离时只有可静态证明纯解释器的stage可使用PureModules，否则返回ModuleIsolation。
- FD流式接口复用已授权、代际校验的FdSession/OpenFile。SharedFiles每块释放锁后再等待管道；不持有全局FD表锁等输入/输出。uncertain write不盲目重试。
- 每个宿主pipe队列为8×4096字节payload；最终stdout/stderr共用另一条同容量标签队列，由调用线程实时消费，外部sink不必实现Send。sink失败触发取消并join全部worker；16 worker上限/Utility 8；队列并非进程RSS上限。
- 登录域后台作业在原DataRoot/Account授权下创建0600任务临时spool，两通道合计64MiB磁盘预算，每次最多4096字节，wait/fg分块送最终sink，兼容顺序为先stderr、再stdout、再作业状态；不承诺作业生成时的跨通道总序。结束记录保留输出直到消费，shutdown丢弃时仍回收spool。应用域没有/tmp授权，使用类型化64KiB capture回退，不冒用登录域能力；旧wait报告API同样保留capture预算。
- 最终会话先join后代，再释放自身cwd租约及模块FD，然后精确任务回收；普通可复用Program边界保留cwd身份，后台Job最终边界释放自身cwd。原CLI的1个Deferred来自自身cwd尚未释放，不能作为已解决状态保留。仍有真实外部持有者时，沿用[文件系统任务恢复](filesystem.md)的登记和Deferred契约，不强删。

## 可复现入口与回执

[tools/shell/acceptance.py](../tools/shell/acceptance.py) 提供 build、host、ring3、negative、windows、network、report 阶段；build/negative/network接受 `--zig`，ring3/negative/network接受 `--qemu`，传入已验证存在的可执行文件。实际绝对路径写入JSON命令记录。

```powershell
python -X utf8 -B -u tools/shell/acceptance.py windows
python -X utf8 -B -u tools/shell/acceptance.py host
python -X utf8 -B -u tools/shell/acceptance.py report
```

windows运行全目标Clippy及Shell相关库测试、完整user_runtime/network/network_runtime/device库测试、信号/终端门测试、输入harness、script_language、真实CLI、ConPTY。network另跑两次真实Ring3 connected UDP/fork/exec兼容启动；build先抽取真实C数字格式函数验证正例及摘门反例。report要求host/ring3/negative/windows/network/formatter六份回执和内核构建均为当前源码，不能用旧结果拼出通过。顺序为build→ring3→negative；host/windows/network可独立执行，但源码冻结期间不编辑src/tests/tools。

每阶段开始写入 `target/shell-improvements/PHASE-status.json` 的running/PID/源码摘要，正常结束为passed，异常为failed并打印SHELL_PHASE_FAILED。成功还有明确SHELL_*_OK标记；running本身不证明进程仍活着，未见终态不能宣称完成。最终acceptance.json保存源码清单、原始输出、测试身份、初启/重启、摘门对照及构建命令；JSON重新读入核对相等。

## 首轮历史源码验收结果

[正式回执](shell-improvements-acceptance-2026-11-30.json)包含427个源码/测试/工具文件的完整清单与各阶段原始证据。源码摘要为 `2f83af42244baea4b071e2f283097892b82cb28b0e01929b41f77600a0e437ea`；正式JSON为191,134字节，SHA-256为 `58f53da39f9efd8e02d71ecf38e1874bddbca83cf2e85b7250818674bed92980`，已从target导出后重新导入核对对象相等及字节哈希。文档不属于源码清单。

| 阶段 | 首轮快照实测 |
|---|---|
| build | 已通过；Ring3 Shell 16,000字节，未放宽16KiB镜像上限；内核/app严格Clippy通过 |
| windows | 已通过，637.594秒；严格全目标Clippy零告警；script库单元20、输入harness10、script_language229、真实CLI2、ConPTY2，合计263通过/0失败/0忽略 |
| host | 首轮18项全部通过，75.484秒；输出与状态和Ring3逐项一致；禁止前缀文件不存在 |
| ring3 | 首轮18项在初启/同盘重启均逐项核对通过；两轮各19个原内核场景、exit33；SSE路径，阶段31.375秒 |
| negative | 已通过，39.953秒；仅target副本摘掉共同parser的未引用美元符拒绝门，两轮均实际产生禁止文件并命中no-prefix断言；正常源码不变 |
| report | 已通过，0.485秒；host/ring3/negative/windows及内核构建均同源，内核产物哈希一致；SHELL_COMMON_ACCEPTANCE_OK 18 |

本次revision2只证明本分支Shell受影响范围；全仓测试、Linux、AVX及Bochs未在本轮重跑，不继承历史回执的通过结论。Ring3共同profile不含宿主扩展的全部语法或通用stderr ABI；普通未实现流接口的模块仍受有界adapter约束。上述为11月30日历史验收边界，当时未进行Git交付；本轮结果与授权见顶部12月1日集成节。

## 修订记录

- 2026-11-30：范围由首个多行增量扩展到用户确认的四项；实现与验收分别记账。
- 2026-11-30：修复命令替换超限误返回半截成功、多行raw mode间隙、嵌套worker取消链及FD管道持锁；两个/dev/full失败保持原断言，VFS定点19/19通过。
- 2026-11-30首轮：共享parser的Zig导出策略改用导出表；Rust尺寸优化及Shell C禁向量化后满足原镜像门。首轮共同profile以exec保留终端能力，尚不能证明嵌套run归还；追加收口已用受控票据和真实嵌套run替代此边界。控制数字行合并成一次有界写入，避免与子进程数据穿插。
- 2026-11-30首轮：历史源码Windows263项、严格Clippy、宿主18项、Ring3两轮18项及摘门两轮全部通过；首轮正式JSON已往返验证。命令文档两处旧最终输出/白名单口径就地修订。首轮曾将真实CLI的延迟清理警告视作既有文件系统边界；追加收口已确认是自身cwd未释放并修复，不再保留该完成判定。

- 2026-11-30追加收口：首轮已验收表改标历史；原延迟清理归因为最终会话仍持cwd pin，新增finish_session保留普通Program契约，原“沿用Deferred”不再作为解决方案。受控归还票据已通过真实QEMU嵌套run及revision2同源完整验收。

- 2026-11-30追加收口：补全129候选反例修前误补aa、后台自有cwd反例修前Deferred=1；新增截断不扩展和Job最终释放边界。stderr提前投递、满队列取消、spool错误/取消回收及共享预算守卫已通过库内测试，并纳入revision2最终同源Windows回执。
- 2026-11-30追加收口：QEMU严格共同用例暴露短命令先退出竞态，wait_job仅对已结束目标组继续reap，其他权限错误保持拒绝；新增每轮16次短命管道，初启/重启均通过。Ring3镜像16232B，原16KiB门不变；嵌套run、EOF回收、stderr隔离及native编辑均实跑。

- 2026-11-30追加收口最终验收：保留后台作业原断言，将spool/capture回放统一为stderr→stdout→状态；完整234项集成通过，Windows合计283次执行全过。六阶段同源、430文件指纹、revision2正式JSON往返验证完成；首轮JSON保持原字节，Git交付仍待用户验收及串行窗口。
- 2026-12-01主线集成：先接入20a1edd并保留双方冲突语义，main继续前进后保存第二恢复点再接入ed98d2c；旧批次只作诊断，禁止拼作最终同源证据。
- 2026-12-01网络快照修订：首轮两次VM均exit33，但运行中修改README触发source drift，原守卫正确拒绝；未放宽判据，冻结README及相关文档后完整重跑network并通过，562项清单再次逐项核对。
- 2026-12-01最终集成验收：558文件同源build/host/ring3/negative/windows/network/report全部passed；Windows739次执行/0失败/0忽略，18项共同契约双端一致，正式JSON原字节导出并完成对象与哈希往返核对。两份11月30日JSON原哈希不变。

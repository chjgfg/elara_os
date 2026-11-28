# 文件系统实现与验收

当前第7/8项Windows完整冻结验收见[最新证据](#windows-fs78-full-acceptance-2026-11-28)；能力增量见[水位、工作集、端点与归档](#filesystem-pressure-portable-2026-11-28)。旧第11项Linux VM回执只适用于当时源码，不借用旧回执。

<a id="windows-fs78-full-acceptance-2026-11-28"></a>
## 第7/8项最新Windows完整冻结验收（2026-11-28）

第7/8项已完成当前Windows冻结源码验收：全目标严格Clippy和默认build均exit0；22个Cargo主目标合计1152通过、0失败、6忽略，完整all-targets耗时4163.609s。默认程序额外真实双进程共享卷合并/重开及四种fsstat通过；265个Rust/测试/Cargo文件测前测后及烟测后完全一致。

执行命令（项目根目录，子进程环境CARGO_INCREMENTAL=0）：

```text
cargo clippy --offline --locked --all-targets -- -D warnings
cargo build --offline --locked
cargo test --offline --locked --all-targets --no-fail-fast
```

| Cargo主目标 | 通过 | 失败 | 忽略 | 秒 |
|---|---:|---:|---:|---:|
| unittests src/lib.rs | 875 | 0 | 4 | 2036.84 |
| unittests src/main.rs | 0 | 0 | 0 | 0 |
| tests/accounting_cli.rs | 15 | 0 | 0 | 104.91 |
| tests/accounting_global_cli.rs | 3 | 0 | 2 | 46.12 |
| tests/cache_pressure_cli.rs | 3 | 0 | 0 | 50.21 |
| tests/default_acl_cli.rs | 2 | 0 | 0 | 28.66 |
| tests/dependency_cli.rs | 1 | 0 | 0 | 51 |
| tests/domain_network_cli.rs | 1 | 0 | 0 | 75.13 |
| tests/execution_cli.rs | 26 | 0 | 0 | 259.79 |
| tests/fd_cli.rs | 5 | 0 | 0 | 149.73 |
| tests/filesystem_cli.rs | 1 | 0 | 0 | 14.15 |
| tests/host_boundary_cli.rs | 3 | 0 | 0 | 19.72 |
| tests/logging_cli.rs | 1 | 0 | 0 | 29.66 |
| tests/ownership_cli.rs | 1 | 0 | 0 | 33.1 |
| tests/quota_cli.rs | 1 | 0 | 0 | 26.9 |
| tests/script_cli.rs | 1 | 0 | 0 | 106.54 |
| tests/script_language.rs | 208 | 0 | 0 | 953.32 |
| tests/sealed_shared_cli.rs | 1 | 0 | 0 | 28.79 |
| tests/setgid_cli.rs | 1 | 0 | 0 | 23.17 |
| tests/sticky_cli.rs | 1 | 0 | 0 | 39.43 |
| tests/task_lifecycle_cli.rs | 1 | 0 | 0 | 5.85 |
| tests/terminal_pty.rs | 1 | 0 | 0 | 2.88 |

统计每个主目标的最终0 filtered out总结，不重复计算父测试启动的helper。6个ignored中5个为父测试带夹具显式调用的进程helper；1个为本轮Windows未运行的Linux VM掉电helper。Clippy耗时1.547s，默认build耗时0.469s，三阶段exit_code均为0。

第7项实证：accounting_global_cli三父测试3/0/2辅助忽略；四进程累计写480/读9840字节、十通道in_flight全零，独立重开保留累计；另一进程持有已unlink旧代时仍盘点到12字节真实data pin。默认fsstat/full/io/pools的范围与同步标识均通过。

第8项实证：共享Store工作集、live持久写、snapshot/overlay/COW/合并/回收、双根恢复、冲突拒绝与共享域生命周期守卫均包含在875/0/4核心组；208/0脚本组及26/0执行CLI完整通过。旧execution_cli两失败在本轮同一冻结整组转绿，保留旧1084/2/3失败记录作为历史。

额外默认程序双启动：第一进程创建main/base/work、写overlay并合并到main，视图数3；卸载并删除work/base、修复后，第二独立进程重开main得到FS78_OVERLAY与revision4，视图数1。两个进程分别14.516s、5.984s，均exit0且stderr为空；每进程四份报告Synchronized且十通道in_flight全零。只读重开后镜像字节、根marker、夹具配置、根外sentinel及用户.env均不变。

源码冻结算法：相对POSIX路径Ordinal排序，以path:原始字节数:小写SHA256逐行LF连接（无末尾换行）后SHA256。265文件前后摘要为cb4d0730195f5c3a2425d0bf767f25a34288eac96d85ecc5629c1ac10a0bbeca；changed_source_paths=[]。测前旧29ae8539摘要未按该算法复现，已记录，不能替代本轮冻结证据。

当前默认二进制为target/debug/elara-host.exe，75973965字节，PE头MZ，SHA256 f7845e086e8fb1165ae586074da29590b17ac069fbe422553f953c2afcddaaae。本轮Cargo整树构建后的二进制重新取证，与额外双启动使用的文件完全一致；不混用测前旧二进制摘要。

可再导入的[正式JSON回执](filesystem-7-8-acceptance-2026-11-28.json)已写入/回读/JSON往返验证，包含265文件前后清单、阶段命令/退出码/耗时、22主目标统计、ignored原因、默认程序逐字命令及两进程stdout。恢复原session64619续读，没有重跑已结束的全量组。

范围：本节只确认当前Windows宿主原型。当前源码Linux/VM、宿主物理断电、物理满盘、非loopback跨机器网络及独立内核不在本次通过范围；旧Linux/VM回执保留原源码范围。未改Rust/Cargo、测试源码、阈值或宿主配置；既有dirty保留，无提交推送、清理或定时任务。

修订：原第7/8项in_progress现按上述终态改判complete（当前Windows冻结范围）；本节为最新验收入口，旧过程中的待验/失败只表示对应历史快照。

<a id="filesystem-v1-delivery-2026-11-28"></a>
## 文件系统V1交付清单（原十一项执行计划）

本清单随仓库发布，是原十一项计划的正式状态入口；各项保留所列验收范围。当前Windows源码已统一通过上方1152/0/6完整冻结验收，旧Linux/VM回执不外推到当前源码。宿主原型文件系统V1进入维护，独立内核与其余OS模块仍保留原未实现边界。

| 顺序 | 工作项 | 当前执行状态及未完成内容 |
|---|---|---|
| 1 | 应用安装事务 | 本机冻结验收已收口；安装快照证据不覆盖后续更新源码 |
| 2 | 应用更新与回滚 | complete（Windows本机冻结）：修后配对批次 `bbyykru8v` 严格 Clippy、默认 build、legacy 格式7/0、两个卸载入口1/0、更新/回滚CLI1/0、全目标705/0，182文件前后指纹一致；仅证明本机进程故障边界，不含Linux原生、真实断电或后续能力，证据见[单一能力账本](filesystem.md#application-update-2026-11-19) |
| 3 | 自包含依赖管理 | complete（Windows本机冻结）：正式源码已接入；批次 `dependency-landed-freeze` 严格Clippy、默认build均exit 0，全目标741/0/0（507核心、191脚本、43其他），189文件前后指纹一致。默认程序依赖CLI五进程1/0包含在全量中；Linux原生/真实断电未验证。证据见[正式集成账本](filesystem.md#dependency-integration-2026-11-26) |
| 4 | 应用聚合配额 | complete（Windows本机冻结）：正式源码、app budget和峰值门已验收；严格Clippy、默认build均exit 0，全目标754/0/0，192文件前后指纹一致。证据见[聚合配额](filesystem.md#application-quota-2026-11-26)；不外推Linux或断电 |
| 5 | 后台应用与取消联动 | complete（Windows专项）：前轮控制8/0、应用2/0、真实CLI3/0；本轮完整脚本193/0、332.14s、exit0，收口前轮悬空终态。该快照早于缓存增量，见[后台应用](filesystem.md#background-application-2026-11-26) |
| 6 | 自动缓存配额压力驱逐 | complete（Windows历史冻结范围）：受管逻辑字节/对象及应用聚合配额压力驱逐已接，管理员显式授权，默认manual；197文件摘要一致，串行全目标exit0。未含宿主磁盘水位、OS ENOSPC重试或页缓存压力，见[缓存边界](filesystem.md#cache-pressure-2026-11-26) |
| 7 | 统一空间与IO总账 | complete（当前Windows冻结范围）：全根普通/私有名字、原生allocation去重、普通/受管FD真实data pin、十通道跨进程持久IO、受管镜像发现与Store退门关闭口径已验收。当前22主目标1152/0/6、严格Clippy/build及默认双进程四模式fsstat均通过，265文件前后冻结；见[最新权威证据](filesystem.md#windows-fs78-full-acceptance-2026-11-28) |
| 8 | 共享块快照与live overlay | complete（当前Windows冻结范围）：共享持久块、snapshot/overlay/COW/合并/回收、冲突与恢复、工作集预算及共享域生命周期守卫已通过875核心与208脚本全组；默认程序双进程合并重开通过，最新全目标1152/0/6；O(pool)解码及边界保留，见[最新权威证据](filesystem.md#windows-fs78-full-acceptance-2026-11-28)和[实现记录](filesystem.md#shared-live-store-2026-11-28) |
| 9 | 透明加密与全局去重 | complete（显式安全域模式、Windows/Linux VM受影响专项）：ELARAKR1 KEK封套轮换、认证发现、ELARADM1域内独立镜像池共享物理blob与持久路径/FD已验收；260文件冻结及必要性反例通过。旧shared-sealed格式保留，非任意跨安全域去重，轮换非DEK全盘重加密；见[权威章节](filesystem.md#secure-domain-network-2026-11-28) |
| 10 | 网络FS与跨DataRoot身份 | complete（数值loopback、Windows/Linux VM受影响专项）：真实TCP、root/domain/pool/inode身份pin、PSK认证加密、固定revision checkout/CAS、持久回执重连重试与取消已验收；默认程序五进程双根Windows1/0（49.34s）、Linux VM1/0（135.14s）。外部端点不在本轮授权范围，非逐读缓存一致或分布式POSIX锁；见[权威章节](filesystem.md#secure-domain-network-2026-11-28) |
| 11 | Linux原生、真实断电与Windows验收 | complete（本轮Windows/Linux VM受影响范围）：Linux交叉check/ELF构建、严格全目标Clippy（67.31s）通过；实际Linux五核心组31/0/1、新旧CLI各1/0、无断电对照及六边界VM突然掉电6/6通过，7个boot_id互异，完整49876 exit0 / LINUX_VM_ACCEPTANCE_OK。Windows新增严格全目标Clippy通过（43.88s），原Windows冻结保留；内存故障模型与VM突然掉电分列。宿主物理断电未验证；后续当前Windows整树1152/0/6已通过[最新冻结验收](filesystem.md#windows-fs78-full-acceptance-2026-11-28)，当前源码Linux/VM未重跑，不外推全平台或宿主物理掉电。见[最终权威证据](filesystem.md#linux-vm-acceptance-2026-11-28) |

<a id="filesystem-pressure-portable-2026-11-28"></a>
## 水位、工作集、端点与归档（2026-11-28）

| 入口 | 实现与边界 |
|---|---|
| cache space | 管理员查询HostSpaceSample的available_bytes和allocation_granularity；前后核对路径与已授权根的native身份。路径采样是诊断，不是空间预留或无竞争原子快照，写入仍走原根能力。 |
| cache policy PATH storage RESERVE_BYTES | RESERVE_BYTES必须非零，仅Cache可启用StoragePressure；V11严格canonical编码，原manual/pressure继续保持旧字节格式。 |
| StoragePressure回收 | 宿主低水位即使本资源配额尚足也可触发；只取同资源或同应用显式授权缓存，保护目标/活FD/cwd，未知或替换对象不认领。以实际allocated_size预估，删除后重新采样，候选不足不先删。 |
| StorageFull重试 | 仅载荷write/set_len等已接线primitive，实际释放足够空间后最多重试一次；不重放write_all已写前缀、整份事务或sync。失败通过CachePressureBlocked保留不可逆回收成本，PressureOutcome::Reclaimed携带实际进度。元数据建票等更早失败不保证自动恢复。 |
| vfs working-set | 当前进程默认Store预算域的预留工作单位与512MiB上限；open_with_budget显式传入的独立预算由其usage查询，不混作默认域总量。不是OS RSS、全文件系统heap或live Volume页缓存上限。 |
| Store::open_with_budget | 可显式共享PoolMemoryBudget；从已验证manifest估算，在解码payload前申请；候选create/commit及snapshot/overlay扩容先过预算门，Drop归还，失败用WorkingSet结构错误报告requested/reserved/limit。 |
| vfs net-serve-at DESCRIPTOR POOL TOKENFILE ADDRESS PEER_IP | 显式数值IP端点与单一数值对端名单；拒绝通配/多播监听，不改原loopback默认。认证、pin、AEAD、CAS、回执幂等与取消门继续使用同一实现。 |
| vfs net-mount-at ADDRESS IDENTITY TOKENFILE MOUNT | 显式数值远端；没有DNS解析、实时逐读一致性、分布式POSIX锁或多用户远端ACL。真实TCP验收只在loopback，没有宣称已跨机器验收。 |
| vfs domain-export DESCRIPTOR ARCHIVE_KEY OUTPUT | 管理员32字节私有归档密钥，ELARAXP1随机nonce及ChaCha20-Poly1305认证封装；完整池、revision、frozen与回执。仅Clean域，新输出且不覆盖。当前整个归档上限1MiB，过大明确拒绝。 |
| vfs domain-import ARCHIVE ARCHIVE_KEY DESCRIPTOR ARENA KEYFILE SLOTS | 先认证、验证完整文件图及双根容量，再创建新root/domain身份与随机DEK重加密。源域不变；中途失败返回DomainImportIncomplete，明确新输出可能保留，不擅自删未知对象。 |

工作集估算保留32MiB固定余量、8倍载荷和每条目512单位，候选按现存blob、输入及引用数量保守计费；预留不随每次小提交缩减，随Store关闭释放。底层块校验和pool解码仍是全池工作，未通过跳过校验声称增量加载。只覆盖Store工作空间，不能承诺整个进程不会OOM。

独立预校验也需要临时预留，函数结束即释放；format_named持有Store预留期间调用预校验会同时计费，不能只用最终Store.stats当作该调用的峰值预留。这是保守工作单位，不是实测heap。

必要性对照：同时撤去共享/域create和commit的reserve_candidate接线，两项工作集测试均在成功编译后精确0 passed / 2 failed，命中WorkingSet业务断言；非编译失败。三生产文件随后逐字节恢复并分别校验SHA-256，正常门已rg回读。临时摘线产生的两个dead_code告警不属于恢复后的生产快照，最终全目标严格Clippy已通过。

实现源：[水位诊断](../src/filesystem/host_space.rs)、[缓存压力](../src/filesystem/cache_pressure.rs)、[工作集](../src/filesystem/vfs/working_set.rs)、[可移植归档](../src/filesystem/secure_domain/portable.rs)、[网络端点](../src/filesystem/network_fs.rs)。密钥轮换不能撤回已经导出的历史归档。

首验Windows专项：完整cache_pressure 26/0（59.42s）、secure_domain 7/0（51.64s）、network_fs 5/0（19.88s）、shared_store 10/0（4.35s，含2项工作集）、domain_faults 2/0（0.78s）、sealed_shared 6/0/1（59.41s）、shared_live 7/0/1（54.61s），按测试名去重63 passed / 0 failed / 2辅助ignored。首次独立工作集2/0不重复加总。真实默认程序cache_pressure_cli 3/0（67.99s）、domain_network_cli 1/0（91.82s，含跨根归档、独立重启、显式TCP）、sealed_shared_cli 1/0（21.72s）。首验结束时预算preflight、压力错误进度小修和任务增量仍待最终检查；最终结果见下一段，不将首验标为整树全绿。

最终配对98055完整exit0：预算preflight及压力错误进度修正后，cache_pressure26/0（71.92s）、shared_store10/0（4.76s）复验通过。真实CLI再次cache3/0（50.12s）、domain1/0（55.72s）、sealed1/0（22.57s），另有任务CLI1/0。与任务/作业组一起共73/0/0；全目标严格Clippy（82.641s）、默认build（57.546s）、四新增文件格式和diff --check通过。265个Rust/测试/Cargo文件前后摘要一致，详见[当前完整验收](#windows-fs78-full-acceptance-2026-11-28)。首验与反例不重复累计，不外推整树全量、当前源码Linux/VM、跨机器或物理断电。

> 文件系统范围来源：用户此前确认文件系统与Shell解析按职责分开，后续要求完整文件系统能力版图“全都做”，本轮又明确继续推进其他OS模块。本文仍只承担文件系统实现与验收的单一账本；新增任务模块另见README入口和任务生命周期账本。

## 完整能力账本

**前序快照**：[任务租约空间与统一已登记协议查询](#accounting-task-and-registered-space-2026-11-27)已完成其Windows受影响范围验收；当前第7项主体状态见下一条及本文末的主体账本。

**当前验收（2026-11-28）**：第7/8项当前Windows完整冻结验收complete，1152/0/6，证据见[最新权威记录](#windows-fs78-full-acceptance-2026-11-28)。第9/10项当前源码随同通过本轮Windows全量；旧Linux VM五核心31/0/1、两CLI及六边界掉电6/6只适用于原快照，宿主物理断电未验证，原回执见[Linux VM记录](#linux-vm-acceptance-2026-11-28)。

**安装阶段快照：2026-11-19。** 应用安装事务已通过本轮专项 12/12、恢复门负对照、真实双进程 CLI、严格 Clippy、默认构建及全目标串行回归 673/0；详细证据见[应用安装事务](#application-install-2026-11-18)。这不是 Linux 原生或真实断电证据。不以测试数替代能力完成度。

“基础已有”不等于整项完成；宿主实现不等于自有磁盘格式或独立内核实现。后续按依赖顺序持续推进，不删掉尚未完成的项。

| 序 | 能力 | 当前状态 / 剩余工作 |
|---|---|---|
| 1 | VFS 路径与命名空间 | 内部 Registry 最长前缀解析已接；cwd pin、嵌套挂载与挂载目录遍历已验收，显式symlink-global与Host双向链接、统一40次预算已通过[627项全量](#cross-backend-2026-11-16)。 |
| 2 | 目录对象与遍历 | 固定目录句柄、快照分页/定位/刷新、有界树遍历已实现；Unix 原生未测 |
| 3 | 文件对象与句柄表 | 共享对象、代际/表身份校验、重复句柄、会话退出与账号切换释放已实现并接 fd；任务 FD 引用回收已接，当前权限/生命周期及sticky矩阵408/408通过，见文末最终矩阵 |
| 4 | 打开模式 | 类型化 access/creation/behavior、独占创建与统一分类门已实现并接 fd |
| 5 | 随机 IO 与长度 | 逻辑位置、read_at/write_at、seek/truncate、追加位置异常显式状态已实现并接 fd |
| 6 | rename/move/copy | 一般 rename 和有界新文件原子 copy 后端已实现；mv/cp 已接共享 Shell/脚本命令；打开目录的宿主限制见正文 |
| 7 | 虚拟链接 | 内部卷硬链接/符号链接已实现；硬链接共享 inode；普通symlink保留卷内语义；显式symlink-global跨内部挂载，不跟随宿主链接。 |
| 8 | 虚拟 stat 与元数据 | 内部卷有独立 inode/nlink/逻辑时钟及带卷 ID 的身份域；宿主后端保持原 ObjectId/代际。逻辑时钟不伪装为宿主时间。 |
| 9 | 所有者/组/umask/ACL/特权 | 执行 setuid/file SGID 和写入清位已验收；内部卷接 access/default ACL、继承 umask、chgrp、执行映像。路径/类别上界仍生效。 |
| 10 | 写入归属与生命周期 | 受管文件、任务临时对象及 RuntimeState 租约已接；/run 与 /var/run 新对象强制有效任务 scope，精确回收、活任务及未知/替换对象保留；应用/缓存登记、关联位置及整组卸载已验收，管理员显式启用的缓存配额压力驱逐已接，宿主磁盘水位与StorageFull单次恢复已接（见上方当前增量），页缓存压力未接 |
| 11 | 并发/共享打开/锁/删除语义 | 内部卷共享/独占打开、强制共享/独占锁、打开后 unlink/覆盖 rename 已接；受管Host协作锁/独占共享已接并通过V3全量验收（未知归属Host仍Unsupported），跨卷 rename 明确拒绝。 |
| 12 | 自有缓存 | ELARABK1显式镜像IO接有界1..512页LRU、脏淘汰/写回与命中统计；不是透明挂载缓存，disk-load仍完整物化内存卷。 |
| 13 | 数据/目录同步 | 句柄 sync_data/sync_all、目录同步、原子提交及rename父目录凭据已实现；真实断电未测 |
| 14 | 分配/空闲空间/碎片/耗尽 | 根内镜像4KiB槽分配、双代引用保护、空闲孔洞复用、耗尽拒绝及最大连续空闲段统计已接；碎片/容量专项通过。不是宿主真实磁盘分配器。 |
| 15 | 自有磁盘布局 | ELARAFS1压缩/去重checkpoint保留；新增ELARABK1双超级块、稳定inode/目录元数据分页和稀疏原始数据页，显式disk-save只写变化数据和新清单/根。 |
| 16 | 磁盘级一致性与恢复 | ELARABK1持久COW：保护两代引用→写新数据/清单→同步→发布另一根→同步；故障后只读，重开旧版或完整新版。shared-mount及shared-sealed-mount的普通写入已接透明持久提交；普通disk-load仍使用显式保存。未做真实断电试验。 |
| 17 | 校验/坏块/只读降级/修复 | checkpoint双副本校验保留；块镜像校验根/清单/记录，最新坏只读回退，皆坏拒绝；disk-repair验证图后重发幸存根，不恢复已丢失新数据，不接真实设备。 |
| 18 | 注册/挂载/卸载/繁忙检测 | 内部注册、卸载、文件/目录打开引用及 Arc pin 繁忙检测已接；不挂载宿主目录。cwd/search-only 父目录租约与嵌套挂载已验收；显式symlink-global跨内部挂载已验收。 |
| 19 | 特殊文件系统 | 内存卷、显式 pseudo 及默认 /proc /sys /dev 已接；默认 provider 已通过完整回归。提供虚拟身份/版本/运行时间/上限与 null/zero/full，不读取宿主进程或设备；资源租约、scoped JobState目录与legacy TaskTable计时观察已接（见下文），前台解释器执行目录已接，扩展验收中。 |
| 20 | 容量与配额 | 内部卷逻辑字节、inode、UID 配额已接；目录项/配额记录另有 4096 上限。运行态登记/租约/精确回收已验收；应用/缓存逻辑字节/注册对象配额及关联整组卸载已通过专项；宿主原生allocation由[第7项全根盘点](#accounting-global-space-and-io-2026-11-27)另列，配额仍按逻辑字节/对象，不冒充物理磁盘水位。 |
| 21 | 统计与只读诊断 | list、句柄 info、stat、有界 walk 与逻辑 usage 已实现；stat/find/du 已接命令，逐节点授权且不返回冒充完整的部分结果；日志可查协议预算；[第7项全根原生allocation与跨进程持久十通道IO](#accounting-global-space-and-io-2026-11-27)已通过[当前Windows完整冻结验收](#windows-fs78-full-acceptance-2026-11-28) |
| 22 | 高级能力 | 原共享卷及加密live写入保留；[安全域与网络FS](#secure-domain-network-2026-11-28)已完成Windows受影响专项冻结：KEK封套轮换、域内独立镜像池共享物理blob、认证发现和数值loopback真实TCP，含固定revision checkout、CAS/幂等/取消。Linux交叉构建/严格Clippy已通过；Linux VM运行与六边界VM突然掉电6/6已通过；宿主物理断电未验收；当前Windows整树已通过[最新冻结验收](#windows-fs78-full-acceptance-2026-11-28)，Linux VM仍为[原源码证据](#linux-vm-acceptance-2026-11-28) |

实施顺序：对象/句柄 → 目录/命名/元数据 → 归属/生命周期/权限/一般锁 → VFS/内存与特殊后端 → 缓存/配额/同步 → 根内自有镜像格式/恢复/校验 → 高级后端。自有格式只使用虚拟根内的普通镜像文件，不操作真实磁盘、分区、启动配置或宿主挂载。


## 入口与职责

- 项目入口：[README](../README.md)。
- 设计约束：[无垃圾与流畅](design-principles.md)。
- `src/filesystem.rs`：薄门面，仅注册模块和导出稳定 API。
- `src/filesystem/backend.rs`：能力目录句柄、受限读取、创建、追加、删除、共享命名锁入口。
- `src/filesystem/modes.rs`：类型化打开模式，不允许只读创建/截断/追加，截断与追加不能同时构造。
- `src/filesystem/ownership_model.rs`：可往返验证的 V1 文本 catalog、虚拟 ObjectId/存储代/所有者/mode。
- `src/filesystem/ownership.rs`：归属事务、公共名称绑定、受管文件新建/改写/移动/删除/chmod 与恢复。
- `src/filesystem/owned_access.rs`：账号入口、旧文件只读与别名拒绝、受管文件能力授予。
- `src/filesystem/binding.rs`：同对象/不同对象/无法确认的显式锁探测，不以内容 hash 猜对象身份。
- `src/filesystem/open.rs`：能力根内的打开、独占创建与分类策略，不处理登录身份。
- `src/filesystem/objects.rs`：共享文件对象、逻辑位置、随机 IO、长度与文件同步。
- `src/filesystem/handles.rs`：有表身份和代际的句柄、复制/转交、关闭/退出释放、表容量。
- `src/filesystem/directory.rs`：固定目录句柄、排序快照、分页/定位/刷新。
- `src/filesystem/metadata.rs`：普通元数据、阻断链接识别、时间与目录同步的显式支持状态。
- `src/filesystem/namespace.rs`：一般 rename 与原子发布的新文件 copy，不做复制删除式移动回退。
- `src/filesystem/namespace_access.rs`：账号命名分派，不用目标数据读权限代替rename授权；最终后端重新取锁验证。
- `src/filesystem/traversal.rs`：有数量/深度上限的迭代遍历；不跟随宿主链接，不做有损名称转换。
- `src/filesystem/diagnostics.rs`：只读逻辑用量统计，不伪造物理分配量。
- `src/filesystem/policy.rs`：普通写入的统一分类门及布局目录保护。
- `src/filesystem/transaction.rs`：完整内容的原子替换、暂存和锁。
- `src/filesystem/recovery.rs`：启动时回滚有归属的事务残留。
- `src/filesystem/log_store.rs`：受管日志分代、长度/hash提交凭据、源头限额、轮转跟进、未知数据保留、兼容视图及显式持久化状态。
- `src/filesystem/types.rs`：错误类型、提交凭据和恢复结果。
- `src/config.rs`：集中保存目录布局、写入类别、事务目录标记与大小上限。
- `src/initialization.rs`：能力目录内准备布局并恢复，prepare_open 转交固定根句柄，不重开宿主路径。
- `src/filesystem/host_boundary.rs`：配置/初始化/打开共用的专用本地根位置校验。

测试全部位于 `tests/filesystem/`，与功能对应：`io.rs`、`policy.rs`、`boundary.rs`、`transaction.rs`、`recovery.rs`、`modes.rs`、`open.rs`、`objects.rs`、`handles.rs`、`directory.rs`、`metadata.rs`、`namespace.rs`、`traversal.rs`、`diagnostics.rs`、`binding.rs`、`ownership.rs`、`owned_open.rs`、`access.rs`、`default_acl.rs`、`host_boundary.rs`。测试模块由薄门面的 `cfg(test)` 路径注册；私有故障注入和守卫摘除不会进入生产构建。

## 普通写入策略

系统路径 `/bin`、`/sbin`、`/lib`、`/usr`、`/boot`、`/dev`、`/proc`、`/sys` 及其后代只读，普通写入 API 不因 root 身份而绕过。错误为 `ReadOnlySystemPath`，不是“根目录受保护”。更新/安装事务尚未提供；原子替换 API 本身仍遵守普通只读规则。

其他分类：用户数据、临时数据、缓存、日志、运行时状态、配置、应用。前缀匹配有路径组件边界，Windows 覆盖大小写别名；没有分类的写入明确拒绝，不默认为可写。

目录分类与用户/任务权限是两层：分类描述存储用途，上层仍通过现有权限接口检查身份。任务文件所有权、临时/运行态租约及精确回收已实现；应用资源登记与缓存登记/精确回收已通过专项；应用外部数据/缓存关联已接、专项通过；压力自动驱逐尚未接。不提供全量 `/tmp`/`/run` 清空；日志限额轮转仅对本轮创建的受管日志实现，历史未知归属数据不自动接管。

## 能力目录边界

固定版本 `cap-std 3.4.4` 提供 Rust 安全接口。只有最初对已验证根目录的授权使用宿主路径；之后数据 IO 只通过持有的目录句柄和相对路径操作。

原来的链接/reparse point 检查保留；实际打开操作不再退回 `std::fs` 绝对路径。测试将已检查的父目录替换成指向测试根之外的 junction：普通宿主路径读取能读到哨兵，能力目录打开/写入均拒绝，哨兵不变。

这是已授权根内 IO 的约束，不是完整 OS 级沙箱：不限制恶意改过的程序使用其他宿主 API，也不承诺抵御首次授权时的恶意根目录替换、宿主挂载操作或全部根内策略竞态。

## 原子替换与代价

`write_file` 保持原 `Result<(), FsError>` 兼容接口；需要提交细节时调用 `replace_file`，返回 `CommitReceipt`：

- 文件内容全部写入并 `sync_all` 后才替换。
- 替换只有原子 rename 一条路径；不能原子替换时返回 `AtomicReplaceUnavailable`，**没有复制覆盖回退**。
- 提交后目录同步结果为 `DirectoryDurability::Synced` 或 `Unconfirmed(ErrorKind)`；Windows 的目录 flush 不支持/权限限制不会被冒充为断电持久化保证。
- 提交后暂存清理结果为 `CleanupStatus::Complete` 或 `Deferred(ErrorKind)`。已提交但跟进失败，不误报为“旧文件未变”。

普通兼容接口保证原子可见性，不承诺目录项的断电持久化；应用若依赖后者必须读取显式凭据。

每次替换的成本包括事务锁、独立目录与归属文件、暂存文件写入/同步、rename、目录同步尝试和归属清理。事务 payload 上限为集中配置中的 1 MiB。追加仍是追加接口，不冒充原子完整替换。

## 暂存与恢复选择

采用设计原则 P3 的方案 (a)：暂存只在虚拟 `/tmp/.elara-transactions/` 的系统私有目录，不在用户文件旁生成 `.elara-staged-*`。

私有目录有专用归属标记；每个事务使用原子创建的独立目录、归属文件和 payload。普通虚拟路径不允许访问这个保留组件。根内事务锁由 Rust 1.89 起稳定的文件锁持有（Cargo 已声明最低版本）；正常退出/进程终止后由 OS 释放；恢复和替换共享同一锁，不能在写入过程中清走活跃事务。

恢复只丢弃有归属的未完成暂存，不重放或覆盖目标文件。未知名字、错误归属、额外文件或链接保留；未标记且非空的暂存目录明确报错，不接管、不删除。普通 `/tmp` 用户文件和历史同目录暂存文件不扫描清理。

跨设备不能 rename 的分支通过故障注入验证，旧内容保留；没有据此宣称做过真实跨卷迁移或断电试验。

## 文件对象、打开模式与句柄

- `FileMode` 字段私有，通过 `new(FileAccess, FileCreation, FileBehavior)` 构造；`READ` 和 `CREATE` 是明确常量。只读不能创建/截断/追加；`Truncate`、`Append` 是互斥枚举，不存在“两种同时开启”的非法组合。
- `OpenFile` 持有能力根内实际打开的文件，`clone` 共享同一个对象、互斥锁和逻辑位置；再次 `open_file` 是独立位置。`opened_path` 是打开时的名称，不冒充 rename 后的新名称或虚拟 inode。
- `read` / `write` 是单次、有界的流式 IO，允许短读/短写并返回实际字节数，不是完整内容原子替换。默认每次最多 1 MiB；旧 `cat` 显示上限仍是 64 KiB，旧 `TooLarge` 文本保持兼容，句柄上限使用 `IoRequestTooLarge`。
- `read_at` / `write_at` 不修改逻辑位置；每次普通 IO 都从逻辑位置重新定位，不依赖宿主指针是否被随机 IO 改动。`seek` 支持 Start/Current/End，负位置/加法溢出拒绝；截断不改变当前位置，扩展由宿主后端零填充。
- Append 始终写到 EOF，不受前面的 seek 影响；追加句柄的 `write_at` 拒绝。若内容已写但位置查询失败，返回 `WritePositionUnconfirmed { bytes, error }`，位置显式变为 `FilePosition::Unconfirmed`；不能把旧位置当新位置，不重试写入。必须从 Start/End 重新定位才恢复顺序读取/相对定位。
- 只读句柄拒绝 write/write_at/truncate/**文件同步**；只写句柄拒绝 read/read_at。对象锁中毒明确拒绝访问，不取出内部数据继续运行。
- `HandleTable` 默认上限 256，创建/截断前先检查表容量。令牌包含表身份、槽位与代际；关闭、close_all 和复用后旧令牌都拒绝，代际溢出时永久退役该槽位，不回绕。复制句柄共享位置；转交给另一表获得目标表令牌；释放一个表不破坏其他表仍持有的引用。
- 表或会话退出释放**它持有的引用**，不自动删普通数据文件；其他合法持有者的引用继续有效。接入任务退出与普通临时文件的持久生命周期仍是后续工作。
- CLI 薄适配由 Shell 会话维护，使用 `fd` 子命令族。`SLOT:GEN` 是当前会话的局部文本令牌，不是跨会话授权；账号切换要关闭旧表、保留递增代际，不能让普通用户拿到旧 root 能力。底层 DataRoot 分类门不替代上层账号授权。

## 目录、元数据、命名和只读诊断

- `open_directory` 返回持有目录能力的排序快照游标：分页最多 256 项、快照最多 4096 项。定位/rewind 操作当前快照；refresh 成功才替换并回到起点，失败保留旧快照和位置。隐藏协议保留名，不把快照描述成实时目录。
- Windows 当前 `cap-primitives 3.4.6` 的目录句柄刻意关闭 `FILE_SHARE_DELETE`，这是其路径式能力边界的一部分，**没有修改这道门**。打开目录游标时移动该目录返回 `BusyPath`（宿主共享冲突 32/33）；打开子文件时移动非空父目录也可能被宿主拒绝，原错误保留在 `AtomicRenameUnavailable`。关闭相关句柄后相同移动成功。Unix 的“目录改名后游标仍定位原目录”是独立测试，本机未测。
- 一般 `rename` 支持普通文件与目录树移动，拒绝布局目录、系统只读路径、既有目标和移动到自身后代。创建/删除/可写打开/追加/rename/事务恢复共用根内命名锁，锁失败不无锁回退。**不覆盖既有目标的保证针对遵守锁的本系统写入者**；敌对宿主直接写入导致的竞态不在该保证内。原子移动不支持时明确失败，不改做复制删除。
- `copy_file` 只复制观测到的内容到新普通文件，不克隆所有者/权限/时间。最大 1 MiB；复用私有事务暂存，经 payload 同步后以硬链接**原子发布新目标**，随后移除暂存链接。复制品不与原源文件共享对象。发布失败、目标占用或不支持链接时不退回目标旁写入，不发布半内容。这是宿主内部提交原语，不是虚拟硬链接功能。
- `stat` 明确 File/Directory/BlockedLink/Other；末级链接只识别不跟随，中间链接拒绝。时间是 `Timestamp::Available` / `Unavailable(ErrorKind)`；`host_readonly` 只是宿主属性，不是虚拟账号权限，不杜撰 uid/gid/inode。
- `sync_directory` 与 rename 的两个父目录同步均返回 Synced/Unconfirmed；文件句柄的 sync_data/sync_all 不等价于目录项持久化。
- `walk` 迭代遍历，默认最多 16384 项、64 层，不跟随宿主链接，不把无效/非 UTF-8 的宿主名字有损转换成另一虚拟路径。超限/中途失败不把部分结果冒充完整树。它是各目录的观测集合，不是整个磁盘的原子快照。
- `usage` 报普通文件逻辑字节数、文件/目录/阻断链接/不可寻址名称数量；物理使用量显式 `UnavailableOnHostBackend`，不把逻辑字节当作已分配块或对宿主硬链接去重。私有协议存储不包括在普通命名空间统计中。计数溢出报错，遍历和统计不创建事务存储，也不删除数据。

## 宿主增量：命令桥与日志协议（2026-11-08）

### 现有能力接入

`mv/cp/stat/find/du` 复用同一个模块适配器，文件系统业务不复制进解释器。`walk_checked/usage_checked` 在每个路径的 stat/目录枚举之前调用授权门；任意节点拒绝时不输出冒充完整的树/总量。一般移动仍不覆盖、不跨卷复制删除回退；复制仍为单普通文件、最大 1 MiB。Windows 目录同步不确定的凭据保持可见。

真实进程测试入口为 `tests/filesystem_cli.rs`；功能测试为 `tests/script/fs_commands.rs`。Shell 共享入口由另一会话维护，命令数量与语法契约以命令账本为准。

### 受管日志 V2

- 新建日志使用 `/var/log/.elara-logs/` 私有协议；普通路径禁止访问该组件，列举和遍历隐藏它。`store.owner` 为 V2 标记，manifest 是活动代/归档集合的唯一权威。每代有正文 payload 和纯文本 journal，journal 记录已提交长度及 SHA-256；hash 是完整性检查，不单独充当所有者证明。
- 新建代的 journal/payload 先写入 `/tmp` 下带 `ELARA_LOG_GENERATION_TX_V2` 归属的独立暂存目录，同步后整体 rename 到最终代目录；不在 `/var/log` 或用户文件旁准备半成品。启动恢复按 owner 版本识别 V1 替换和 V2 日志代暂存，V1 仍不接受额外 journal 文件。
- 默认单代正文最多 64 KiB、保留 4 个归档，journal 也有独立上限（单代正文上限的 4 倍加 256 字节）。`LogPolicy::peak_named_bytes` 另计正文、journal 和协议固定开销；这是**受管命名文件预算**，不是物理分配、未链接打开对象或其他未知文件的空间配额。共享 `/tmp` 事务暂存属于另一个协议，不把它混进日志空间统计。
- 正常记录仅在共享命名锁内追加正文和提交凭据，不逐条进行 fsync/完整文件替换；`LogDataDurability::HostBuffered` 明示代价。轮转才同步旧代、创建并同步新代、原子发布 manifest；目录同步仍为 Synced/Unconfirmed，不声称真实断电保证。
- `/var/log/elara.log` 是指向当前代正文的内部硬链接兼容视图，普通修改/追加/删除被服务归属门拒绝。Logger 的 tail 读 manifest/journal，不把兼容视图中的未确认尾部当成已提交记录。此链接不是用户可创建的虚拟链接功能。
- 轮转前后的 maintenance/pending 状态覆盖视图绑定、退休代与 `/tmp` 暂存清理；已提交而跟进失败单独报告，不能诱导重试同一条记录。下一次访问或初始化在同一锁内完成跟进，不增设定时任务。`NamespaceGuard` 绑定具体 DataRoot，私有发布和锁内恢复拒绝其他根的守卫。
- 半条追加或半条 journal 只在归属协议有效、已提交前缀 hash 匹配时裁掉未确认后缀；前缀被破坏时保留数据并报错。陌生文件、错误标记、额外内容不按名字扫删。
- 历史无标记的 `elara.log` 保持 LegacyReadOnly/Unmanaged：有界尾读、返回实际字节数，不自动截断、认领或施加新日志预算。旧 V1 受管目录也不静默升级为 V2；需另行迁移。普通对象 owner/ACL/配额并未因此完成。
- 性能修订：最初逐记录分代替换方案在全量中导致原有 `sleep 1 → ps` 判据失败；改到追加/轮转策略后，未调整时长或判据的同一测试复验通过（1 passed，1.91s）。不能将日志完整性测试耗时当成单条 IO 基准。

测试入口：`tests/filesystem/log_store.rs`（轮转上限、前后提交故障、半记录、hash/服务守卫摘除、旧日志与未知数据保留、同进程独立实例）；`tests/logging_cli.rs`（两个实际 binary 竞争记录并触发轮转）。最终数量以本轮验收记录为准，不提前标全量通过。

## 当前可验证命令

```text
cargo test --offline --lib --target-dir target/fs-build filesystem:: -- --nocapture
cargo test --offline --target-dir target/fs-build
```

测试/编译产物属于宿主项目 `target`；测试根属于 `target/test-data`。本轮没有对用户现有 `D:/os` 做清空、递归删除或迁移。

## 验收记录

- 写入策略阶段：13 项文件系统测试通过，包含摘掉统一写入门后 `/usr` 创建能成功的对照。
- 事务/能力边界阶段：23 项文件系统测试通过；包含 IO、权限分类、模拟部分暂存失败、模拟跨设备拒绝、保留未知数据、启动实际调用恢复和父路径替换的能力边界对照。
- 该阶段全量兼容：86 项库单元测试、39 项脚本语言测试、1 项脚本真实进程测试和 1 项原生终端测试通过。
- 2026-11-07 历史最终验收：24 项文件系统功能测试通过（含并发替换与恢复共享锁）；87 项库单元测试、39 项脚本语言功能测试、1 项脚本真实进程测试、1 项原生 ConPTY 测试全部通过，共 128 项非空测试。
- 真实进程文件系统验收通过：全新测试根中 `/usr` 文件创建、`/bin` 目录创建均拒绝；用户文件创建/读取/删除与目录删除闭环成功；root 密码更新触发 shadow 原子替换成功，`/etc` 旁无暂存文件，事务私有目录没有已完成事务残留；退出码 0。
- 2026-11-08 对象/目录/命名增量：70 项文件系统功能测试通过；全量 `cargo test --offline --target-dir target/fs-build`：133 项库测试、52 项脚本语言测试、1 项 fd 真实进程、1 项脚本真实进程、1 项原生 ConPTY，共 **188 项非空测试**通过。该快照覆盖账号切换清掉 root 句柄、同槽复用拒绝旧代际、脚本共享句柄、写入正文不进入日志。实际 Rust 测试程序启动真实 binary，并非只以进程 exit 0 代替逐命令断言。
- 本轮错误修订：只读文件句柄 Windows flush 返回 PermissionDenied，统一改为可写句柄才可同步；打开目录时移动失败，读 cap-primitives 的安全门后保留禁 SHARE_DELETE，改为平台明确的占用契约并做关闭前失败/关闭后成功的对照，Unix 保留独立测试；`TooLarge` 文字改动破坏旧 cat 判据，恢复旧文字并为句柄新增独立 `IoRequestTooLarge`，未改外部测试来迁就回归。
- 2026-11-08 最终收尾快照：`cargo test --offline --target-dir target/fs-build` 为 133 项库测试、54 项脚本语言测试、fd/script/ConPTY 真实进程各 1 项，共 **190 项非空测试通过**；文件系统仍为 70 项，不累计历史批次。新增脚本空/非空谓词四组合与文档顺序逐条执行回归，closeall 放在最后使用之后。
- 构建：独立 `cargo build --offline` 成功，19.82 秒；Cargo metadata 确认默认 target/build 目录均为本项目 `target`，实查 `target/debug/elara-host.exe` 已生成。构建不运行初始化，不依赖或清空实际数据根。
- 静态检查：独立 `cargo clippy --offline --all-targets --target-dir target/fs-build -- -D warnings` 复验通过，2.63 秒、退出码 0。此前发现的脚本布尔表达式、测试故障构造、终端布尔断言及残留导入均按等价语义修正，未降低检查级别；脚本与终端测试修正由原会话维护。
- 2026-11-08 本会话宿主增量最终独立验收：`cargo test --offline --lib --target-dir target/fs-build filesystem::` **89 passed、0 failed，41.41s**；其中日志协议 19 项已包含在 89 内，不另加到总数。`--test script_language fs_command_tests` **8 passed、0 failed，5.98s**。`--test filesystem_cli --test logging_cli -- --nocapture` 两个实际进程验收各 **1 passed**（4.36s / 5.13s）；双账号/双进程共 10 个不同账号+命令 label 的事件，各出现恰好一次，敏感正文不入日志。
- 本会话严格 Clippy 全目标复验通过：`cargo clippy --offline --all-targets --target-dir target/fs-build -- -D warnings`，4.59s、退出码 0。默认 `cargo build --offline` 独立通过，9.02s、退出码 0，不运行真实数据根。
- **2026-11-08 历史共享全量未通过（当前结果已由文末 2026-11-09 串行验收更新）**：最后一次 `cargo test --offline --target-dir target/fs-build` 在库阶段为 **148 passed、4 failed、152 项，53.84s**，退出码 101，Cargo 未继续该次外部集成套件。失败均在共享 Shell 统一入口后的旧边界判据：cat 末尾换行、mkdir 参数错误文字、旧“拒绝重定向”断言、旧“日志包含 echo 正文”断言。未替另一会话修改判据或调阈值；既有权限拒绝和原 sleep 1 → ps 已通过。以上独立验收不能冒充当前全量通过。
- 批次边界：本次实际完成 M1 命令桥与 M2 受管日志；普通对象 owner/ACL、任务资源与临时/缓存治理、配额、一般锁、VFS/内存/特殊后端（M3–M5）仍未实施。相关共享入口由另一会话重构，协调消息存在权限模式差异而未全部送达；不绕过边界修改其工作，不以 API 桩提前勾选完成。
- 未测：Linux 原生、真实断电、真实跨卷失败和全部敌对并发场景。完整能力版图的未完成项仍见本文开头账本。

## 修订记录

| 日期 | 修订 |
|---|---|
| 2026-11-07 | 文件系统从单文件拆为职责模块，保持已有 API；写入类别集中配置；加入能力句柄边界、只在 `/tmp` 暂存的原子替换与有归属恢复；测试全部迁至 tests/filesystem。修正不存在路径优先返回 NotFound、无标记事务目录返回专用错误的契约。 |
| 2026-11-08 | 本会话新增 mv/cp/stat/find/du 共用命令桥、逐节点授权遍历、受管日志 V2 限额/提交凭据/有归属暂存与恢复；修正逐记录同步造成的时序回归，保留原判据并复验。FS89、桥8、真实文件/双进程日志各1通过；严格Clippy和默认构建通过。最新共享全量148过4红，明确不勾选普通归属/权限/配额/VFS等后续项。 |
| 2026-11-08 | 新增文件对象/打开模式/代际句柄/随机 IO/同步、目录游标、统一宿主元数据、一般移动与新文件原子复制、有界遍历及逻辑统计；建立完整22项账本。修正只读同步、Windows目录占用、旧cat文本兼容回归，保留安全门并记录平台对照。Shell会话接fd薄适配，本会话独立全量初验188、最终190测试及严格Clippy/默认构建/真实fd进程验收通过。 |

<a id="owned-open-2026-11-09"></a>

## 受管文件句柄收口（2026-11-09）

来源：用户确认先落入 open_file_as、修复七项 Clippy，再将 fd 接入受管权限并做真实进程验收。目录所有权/目录权限 → umask → 组/ACL → 任务临时文件生命周期是后续依赖路线，未实现项继续保留在开头能力账本。

- open_file_as 与裸打开复用 existing_options/classify_open_error；缺失已有文件为 NotFound、目录为 IsDirectory；系统写入类别在旧归属判定前拒绝。创建固定为当前账号、0600；gid==uid 是私有主组模型，不是共享组。
- fd 使用 HandleTable::open_as；owner_uid 是表的会话主体，不等于对象 uid。fd stat 同时显示对象 ObjectId、storage_generation 和授予时 uid/gid/mode。表容量仍先于创建/截断检查。
- chmod 影响未来打开，不撤销已授予能力；rename 不变 ObjectId；replace 递增存储代，旧句柄仍绑定旧代；删除公开名称不使旧句柄重新打开新路径。clone/dup 共用位置，独立 reopen 不共用。
- 账号读门覆盖 cat/wc/输入重定向/流式来源/脚本文件/stat/find/du/glob；任一树节点拒绝不返回冒充完整的树或总量。旧文件保留只读，不按内容、大小或路径猜所有者；宿主硬链接别名及名称被替换无法确认时明确拒绝。
- cp 接账号读取和受管新建，目标由调用者拥有，不克隆源所有者；mv 对受管普通文件走归属事务。包含受管后代的目录一般 rename 目前拒绝，防止公开目录与 catalog 路径脱节；目录归属事务尚未实施。
- 普通临时文件仍为 OwnerRequest，不因 close/drop/启动而删除；任务生命周期、umask、共享组/ACL、目录对象权限没有被本轮能力快照冒充完成。

### 证据与当前状态

- 上轮内存候选不是落盘验收。本轮已落源码，正式 Cargo 首轮库 179 passed、fd 真实进程 2 passed；filesystem/logging/ownership/script 真实进程各 1 passed。
- 首轮默认并行脚本为 143 passed、2 failed，失败在原两秒取消/退出判据；独立并行 job_tests 为 10 passed、2 failed，串行保持原判据为 12 passed、0 failed，12.26s。没有改变时限，也不把串行通过冒充默认并行通过。项目此前稳定快照本就使用 --test-threads=1。
- 既有七项 Clippy 等价修复，不增加 allow；首次全目标 cargo clippy --offline --all-targets --target-dir target/fs-build -- -D warnings 通过（6.45s）。最终快照全目标严格 Clippy 复验通过：11.85s、exit 0；默认 cargo build --offline 通过：15.17s、exit 0。一次最终链接因中间测试 exe 占用而失败（Permission denied、exit 101）；查明该测试进程已退出后重跑，未删文件、未改测试时限。
- 验收中补充 help 与目录后代守卫测试后，旧中间串行任务主动停止；不以旧任务输出充当最终源码结果。
- 最终命令：cargo test --offline --target-dir target/fs-build -- --test-threads=1。测试根只在 target/test-data，没有操作已有用户数据根。外部集成含真实 elara-host，不仅检查父进程退出码。

### 上一阶段最终落盘验收（历史快照，不代表下节新增源码）

- cargo test --offline --target-dir target/fs-build -- --test-threads=1：**180 个库测试 + 145 个脚本功能测试 + 7 个真实进程/ConPTY 测试 = 332 项非空测试全部通过，exit 0**。库 144.19s，脚本 152.52s；fd 实际进程两项合计 20.06s，filesystem/logging/ownership/script 进程各 1 项，ConPTY 1 项。主 binary 单元和 doc-test 各 0，不计入 332。
- fd 多会话实测：私有新建/其他用户拒绝；cat/wc/输入重定向/流式管道/stat/find/du 同样遵守对象读权限；chmod 收紧拒绝未来打开但旧授予可写；cp 目标归调用者、mv 保持身份；rename 后旧 opened_path、replace 后新旧代隔离；删除名称后旧句柄仍读原代；旧文件截断拒绝且原内容保留，活跃注册对象的宿主别名读取拒绝；身份切换旧 root 令牌失效。
- 最终源码/测试集合 **95 个 .rs 文件**在验收前后摘要一致：`0db777bba8dbdaccbb3c16b0fa2ad3b8006d9b6c934b29d1ab037a4f6620ea53`。摘要按 src、tests 顺序，各目录路径排序，逐文件相对路径 UTF-8、NUL、原始字节流累计 SHA-256。未在 runs/.scratch/TEMP 落自建中间文件；构建与测试夹具使用 target。
- 332 是最终串行快照，不冒充默认并行全绿；初始两项并行时限失败和一次链接占用失败保留在上面。七项 lint 等价修复，无 allow、无降低检查级别；原两秒判据未改。
- 本轮完成受管文件打开/真实 fd 权限链和跨命令集成。**当轮未实现这四项；现已接入，最新实现和未完成验收状态见下节**；没有清空用户现有 /tmp 或接管未知文件，没有操作真实磁盘或宿主挂载。

修订：2026-11-09，旧“最新全量未过/当前 Clippy 未过”保留为历史；332 项通过仅对应上一阶段快照，不累计到下节四项新增源码。

<a id="directory-access-task-2026-11-09"></a>
## 目录权限、umask、共享组/ACL、任务生命周期（当前串行矩阵已验收）

**目录SGID历史快照：四项、default ACL与目录setgid通过完整串行矩阵390/390及严格Clippy，默认程序已构建；验收前后108个Rust文件指纹一致。当前sticky源码验收见文末，不套用旧结果。106文件378项仅保留为前一历史快照；失败与修订不抹除。** 不沿用上一阶段 332 项通过结论。

### 入口与协议

- [权限/目录事务](../src/filesystem/access.rs)、[规范权限模型](../src/filesystem/access_model.rs)、[任务租约](../src/filesystem/scope.rs)、[权限命令](../src/script/access.rs)。新增测试入口：[文件系统不变量](../tests/filesystem/access.rs)、[真实多会话/进程终止/作业 CLI](../tests/fd_cli.rs)。现有 Shell/FD/命令账本应链接本节，不另存生命周期记录。
- `access.catalog` 是 `/var/.elara-objects/` 内的 `ELARA_ACCESS_CATALOG_V1`（无 default ACL）或 `ELARA_ACCESS_CATALOG_V2`（带目录 default ACL），以及下节目录setgid增量的`ELARA_ACCESS_CATALOG_V3`规范 JSON：目录、共享组/成员/主组覆盖、按稳定文件 ObjectId 关联的 access ACL、任务记录及单调计数。严格字段/权限/容量/ID 校验；重新编码必须与输入逐字节相同。该378项快照的`VirtualMode`反序列化单独验证`000..777`；当前目录setgid增量仅额外接受`02000`，普通文件仍只允许`000..777`，sticky/setuid仍拒绝。
- 文件归属 catalog 在有 `TaskExit` 对象时使用 `ELARA_OWNERSHIP_CATALOG_V2`，保留原七列并增加 `owner` 或 `task:ID`。既有 V1 严格往返读取，仍为 `OwnerRequest`；不因升级或启动把旧 /tmp 对象改成可回收对象。
- `access.pending` 持久意图包含旧/新权限 catalog、必要时旧/新文件 catalog，以及目录命名操作。目录发布、退休、树移动及 chmod/ACL 联合更新均走共享命名锁；恢复只接受意图声明的旧或新状态，并检查身份/代际/路径变更关系。所有账号入口、裸入口拒绝门及事务恢复先处理该意图，不无锁降级。

### 四项行为契约

1. **目录所有权/权限**：新目录取得持久 ID、uid/gid/mode/ACL/删除条件。准备和退休对象只在有归属的私有存储；最终目录内 `.elara-dir-owner` 被虚拟路径全局保留，并从 list/cursor/walk 隐藏。标记与私有 owner 的 OS 锁对象绑定是协议归属证明，不是能抵抗恶意宿主移植标记的 inode 证明。目录保留真实宿主布局；祖先需要 x，列举需要 r+x，创建/删除子项需要父目录 w+x。实际标记参与查找，Windows Unicode 名称别名不能只靠 ASCII catalog key 被当作未受管目录。新 home 建立账号目录归属，既有未知 home/文件/目录不自动认领。
2. **会话 umask**：默认 `0077`；无父 default ACL 时，新文件 `0666 & !mask`、新目录 `0777 & !mask`；有 default ACL 时按下节继承规则处理，不再扣 umask。接入 mkdir/touch/owned create/fd open/cp/输出及追加重定向；已有文件不重设模式。零模式新文件可以返回本次创建授予的 FD，但未来重新打开仍受零模式约束。同步 sh、替换及管道作用域隔离 mask，source 保留 mask，后台继承数值但独立任务租约，su 重置。重定向持有打开能力，不在命令副作用后靠名称重新打开。
3. **共享组/access ACL**：`groupadd GID NAME`、`groupmem add|del GID UID`、`groupmem primary GID UID`、`groups`；管理 root-only。`chmod MODE PATH`、`chgrp GID PATH`、`getfacl PATH`、`setfacl ENTRY[,ENTRY...] PATH`、`setfacl -b PATH` 支持受管目录及文件。ENTRY 为 `u:UID:BITS`、`g:GID:BITS`、`g::BITS`、`m::BITS`；BITS 为八进制 0..7。授权顺序 owner → named user → 匹配组并集 → other；named user/匹配组失败不能再退回 other。扩展组类受 mask 限制；chmod 与 mask 通过同一意图提交。目录/文件元数据只允许 owner/root 修改，普通 chgrp 要求成员资格。既有 FD/cursor 不因之后 chmod/ACL 收紧而撤销。
4. **任务临时生命周期**：任务租约由根能力 family 和 uid 绑定，持久 TaskScopeId 不回绕。Context 用共享懒租约承载同步子调用，纯 echo/sleep/取消不会创建租约；后台分离租约。新作用域对象仅在 `/tmp/` 使用 `TaskExit(ID)`，home/root 用户数据与显式持久 API 对象保留 `OwnerRequest`。正常退出、取消、panic 的 Drop、su 和会话结束接回收；FD 结束钩子只关闭该任务创建/dup 的槽位引用，不 close_all 其他任务。共享表中的明确令牌仍是能力，显式 dup 可转交引用，任务退出不撤销其他已授予引用。

### 回收与边界

- 启动只检查精确登记的任务锁：`WouldBlock` 保留活任务；取得锁后经**自己的锁句柄**有界读取/验证租约 magic，避免 Windows 锁内另开句柄读冲突；错误/坏 magic/未知内容保留并报告 deferred。缺锁且确实没有登记对象只退休空记录，不猜测有对象的任务已死亡。
- 清理按登记的 ObjectId/DirectoryId、uid、TaskScopeId、payload/marker 绑定逐项证明，只删除任务名称。目录按深度退役，未知额外子项、宿主替换、损坏标记、无法确认的对象均保留。生命周期回收是系统归属权限，不被用户 chmod 000 阻止；它仍不能删除未知对象或绕过系统写入类别。不递归扫删 /tmp，不自建计划任务/cron，不清理实际用户数据根。
- `TaskRecovery` 给出 files/directories/live/deferred；`cleanup()` 为 `Complete` 或 `Deferred`。Drop 不 panic；可观察边界记录回收失败。Windows 固定目录能力可能令移动/删除 Busy，保持该安全门，不加共享删除或复制删除回退。
- 保留路径上界：ACL/组不授权普通用户写别人 home、/etc 或系统只读分类；共享写入使用获授权的 /tmp 目录。`root` 也不能通过普通入口写系统只读目录。access ACL、default ACL继承及目录setgid在390/390历史快照已验收；后续sticky亦已接入并通过408/408最终矩阵，见文末修订。setuid/file SGID执行身份、虚拟链接与完整inode仍未实现，不实施宿主权限同步。
- 容量上限：权限 catalog 400 KiB、联合意图 1 MiB；目录 4096、file ACL 4096、共享组 256、每组成员 256、每对象 named ACL 64、任务租约 64。超限在公开命名变更前拒绝，不把宿主分配器/目录同步的未确认分支当作自研磁盘或断电保证。

### 已运行证据与修订记录

- 起步 shell heredoc 两次在 shell 解析阶段失败，未生成模块；改用可靠文件工具/短命令。首轮 compile 出现 V2 header 缺变量，及 useradd 将目录提交回执匹配为 `()`；均已改。后续 `cargo check --offline --all-targets --target-dir target/fs-build` 曾通过：9.50s、exit 0，仅对应当时快照。
- 新 12 项库测试首次 **11 passed / 1 failed，72.39s**：活任务被误计为 deferred，根因为 Windows 已锁文件经另一个句柄读取 magic 失败；已改为先 try_lock，再经自己的锁句柄核验。
- 后续 `cargo test --offline --target-dir target/fs-build -- --test-threads=1`：**192 项库测试中 189 passed / 3 failed，201.78s**；其中新增 12 项全部通过。失败分别为：未知 owner store 过早影响根结构打开；会话退出临时文件仍被旧判据要求存活；rm/rmdir 未先分类目录/文件。对应入口/分类已改，临时判据按任务退出契约修订。此批次在库失败后退出，**脚本及真实进程测试未运行**。
- 此后还增加 Windows Unicode 目录别名门、规范事务变更验证、完整 VirtualMode 反序列化门、CLI 用例与旧持久夹具修订，**均未复测**。需要退出后保存字节的旧测试移至 root/home 持久目录；未知源文件需要写入的夹具改为显式受管创建。原字节/身份/权限断言保留，原两秒取消/退出阈值未改。
- 最后试图运行严格 Clippy、fd_cli、script_language、ownership_cli 矩阵时，执行权限明确拒绝运行新 `serde = 1.0.228`、`serde_json = 1.0.149` 及其依赖代码。没有改权限配置、换工具绕过，也没有把旧输出当新验收。
- 2026-11-09 权限修订：用户回复“执行”后自动审批仍拒绝；用户经 /permissions 添加精确 Bash(cargo clippy ...) 白名单后成功启动。首轮严格检查 exit 101，定位 precedence、needless_borrow、测试 field_reassign_with_default 三项，等价修复后复验 **11.91s、exit 0**，无新增 allow、无降低检查级别。编辑脚本曾因重复匹配及 CRLF 精确匹配不成立而中止，未把脚本中止当作 Rust 测试失败。
- 同轮 cargo test 完整串行命令仍在启动前被拒绝：新增白名单只覆盖 clippy，**没有新测试结果**。
- **当时待权限放行后的必跑项（下节已执行矩阵，最终收口中）**：当前全量串行 Cargo、默认构建；真实权限/umask/组/ACL/进程终止恢复/后台 FD 清理；摘祖先搜索、ACL mask、活任务锁门的必要性对照；最后复核引用与当前 src/tests 摘要。未做 commit/push。

### 未验收源码指纹

该阶段 src/tests 共 100 个 .rs，SHA-256：a6bc1ef96cb98f5a5dcece1fb51d8648aa8d3ed51fcf52a9367914562e1ea7f1。最新宿主边界源码见下节。按前文算法读取当前原始字节；**该快照通过编译期严格检查，但不是运行测试通过证明**。本地引用审计另外执行，不替代运行验收。

<a id="host-impact-boundary-2026-11-09"></a>
## 宿主影响硬边界（2026-11-09）

来源：用户要求按“功能对宿主的实际影响”完整表格落实，并确认继续。粘贴中被截断的 VFS/高级能力/网络行按原完整表恢复。本节是边界契约的单一权威；不是将尚未实现的功能勾选完成。

### 实际入口守卫

- [统一根路径门](../src/filesystem/host_boundary.rs)由 Config 解析、DataRoot 打开和初始化共用：拒绝相对路径、卷根、设备/UNC 命名空间、点组件、设备名/ADS/尾点尾空格和歧义字符。保守拒绝 Windows 常规系统/程序目录树及 SystemRoot；Unix 拒绝设备/系统目录树。初始化在创建前另外验证已解析父目录得到的根路径，不因盘符/长路径别名跳过门。
- [初始化](../src/initialization.rs)只允许已存在的父目录；通过该父目录能力创建明确指定的数据根本身，不自动铺根外祖先。标记检查、布局预检查、目录创建和恢复使用固定根能力，不再依靠已检查的宿主绝对路径执行后续写入。标记读限于 magic 长度加一个字节。
- prepare_open 返回 DataRoot 与 InitState；[启动入口](../src/main.rs)直接沿用返回的能力，不在初始化后重新按路径授权。旧 prepare 保留兼容返回值。该策略不改变现有数据根，不认领非空未知目录，不清理失败后未知残留。
- 新建宿主文件仍受宿主默认权限/继承影响；虚拟 uid/gid/mode/ACL 不额外映射成宿主账号、Windows DACL 或 Unix chmod。目录setgid仅改变虚拟出生GID与子目录位；目录sticky仅约束虚拟命名，setuid和普通文件setgid仍拒绝，不能解释成宿主提权。

### 功能与允许的宿主影响

| 功能 | 允许的实际影响与禁止边界 |
|---|---|
| 权限、ACL、特殊位 | 只更新虚拟权限记录；不切换宿主账号、不修改宿主安全策略。 |
| 虚拟链接、inode | 虚拟对象/名称关系；解析必须留在授予的根/后端能力内，不跟随宿主链接逃逸。 |
| 文件锁、rename、unlink | 会占用、移动或删除根内真实文件；不锁宿主整卷，不使用复制删除回退掩盖失败。 |
| 临时/缓存治理 | 只删除账本中已证明归属和删除条件成立的对象；未知、替换、损坏、额外数据保留，不全扫宿主或虚拟 tmp。 |
| 内存 FS、自有缓存 | 消耗进程内存，写回产生根内 IO；未来需独立容量/写回上限，不能冒充整机资源隔离。 |
| 自有格式、分配、日志/COW、修复 | 只接受根内、已授权的普通镜像文件能力；格式化/修复针对镜像内部，不接受 PhysicalDrive、块设备、卷句柄或原始宿主路径作为替代入口。 |
| VFS 挂载/卸载 | 内部后端注册、虚拟挂载点及繁忙检测；不调用宿主卷挂载/卸载，不映射任意宿主目录。 |
| 快照、压缩、加密、去重 | 处理本系统授权的数据/镜像，产生有界协议开销；不自动处理、加密或压缩整个宿主盘。 |
| 网络文件系统 | 需明确端点、访问范围与独立授权；不自动建立连接或接管宿主网络盘。 |

表中尚未实现的镜像/VFS/高级/网络后端，以及一般锁/虚拟链接/内存 FS/全局配额，仍按开头账本推进，不在本增量提供伪格式化或挂载命令。现有 IO、句柄、目录、catalog、事务和日志限额是局部上限，**不等于总磁盘配额、总内存限额或整机不受影响保证**。宿主资源耗尽、其他进程直接修改数据和首次能力授权前的敌对路径竞态不由本增量完全消除。

### 证据、反例与状态

- [新增根/宿主权限/精确回收测试](../tests/filesystem/host_boundary.rs)：纯路径校验不实际打开设备；虚拟 chmod/ACL 后 std::fs::Permissions 不变（Windows 仅验证只读属性，不声称完成 DACL 审计）；未知 tmp 与根外兄弟哨兵保留。
- 初始化新增缺父目录不落盘、点组件根提前拒绝、沿用能力、有界坏标记拒绝，以及父目录已检查后、子目录实际创建前的替换对照。普通宿主路径能读取根外哨兵；能力写入必须拒绝且不得在外部创建 bin/lib；摘掉能力 IO 改用 ambient create 的正向对照在测试中要求合成外部夹具出现 bin；此对照已在后续217/217库矩阵中执行通过（213.43s）；不是只编译结论。所有模拟目标只在 target/test-data。
- [真实进程测试](../tests/host_boundary_cli.rs)：错误根配置不得创建数据根；实际命令/任务退出保留兄弟哨兵、只读配置和未知 tmp。后续真实CLI2/2通过（3.37s）；此前首次缺密码提示空行的夹具失败及修复见default ACL记录。
- 起步编辑出现反斜杠字符字面值错误（编译 E0762）和一次 Python 字符串解码失败；后者未执行写入。改为确定字符编码，移除旧根检查留下的 unused import，未加 lint allow。中间严格检查 12.80s 与 4.57s 通过只属于当时快照。调整替换注入时点，避免父目录后置链接检查让不安全的实现也通过判据；当时运行对照尚待测试权限；后续库矩阵已通过。
- 该阶段全目标 cargo clippy --offline --all-targets --target-dir target/fs-build -- -D warnings **6.39s、exit 0**；新增 Windows 库测试 9 项、真实 CLI 2 项只通过编译检查，**执行测试和默认构建仍需 Bash test/build 权限，未宣称通过**。
- 该阶段 src/tests 集合 103 个 .rs，SHA-256：f77f7239e2e165cc17b99ac393901f2e1473535382b3e9c49d7ea919a69f4393。按前文相同路径+NUL+原始字节算法，仅定位编译检查快照；没有提交/推送，没有改实际 .env、权限配置、真实数据根或宿主系统配置。
- 最终静态复核：五份入口/原则文档 120 个本地文件与锚点引用全部可解析；git diff --check 无格式错误（仅 LF/CRLF 提示）；编译后 src/tests 指纹未变。静态复核不替代运行验收。


<a id="default-acl-2026-11-09"></a>
## 第一层增量：default ACL 继承（106文件快照378项已验收）

来源：用户确认按九层顺序开发；本增量只完成第一层中的 default ACL 接入，**不把第一层或九层全部标为完成**。宿主影响硬边界保持不变；没有操作实际数据根、权限设置、设备、分区、挂载或网络。

### 官方依据与语义

- 2026-11-09 核对 [acl(5)](https://man7.org/linux/man-pages/man5/acl.5.html) 的 object creation/access check/validity，以及 [setfacl(1)](https://man7.org/linux/man-pages/man1/setfacl.1.html) 的 default entries、显式 mask 与自动 mask 规则。只实现下列字面子集，不声称整个 Linux 工具或 OS 权限模型等价。
- 父目录有 default ACL：复制成新对象 access ACL，owner/other 受 requested mode 对应位限制；有 mask 则限制 mask，无 mask 则限制 owning-group。named entries 保留原值，由 mask 限制有效权限。此分支忽略 umask；普通文件 requested `0666` 不会因此获得执行位。
- 无父 default ACL：会话创建分支继续扣 umask；显式持久 API 的 Exact mode 保留既有契约，不额外扣一次 umask。内部 CreationMode/CreationAccess 分别明确 Requested/Exact 与 Inherited/Umask/Explicit，不能把已扣 mask 的 mode 当作继承输入。
- 新目录另外原样继承父 default ACL，普通文件只有 inherited access ACL。修改/删除父模板只影响未来出生对象，不改变父目录当前 access mode/ACL，也不修改既有子对象或撤销已有 FD。
- default ACL 含独立 owner/other 与完整 owning-group；named entries 要有 mask。模板只属于已验证的受管目录 ID；owner/root 可修改，文件对象拒绝。父模板在命名锁内经实际目录标记身份获取，不按路径拼写猜测 Windows Unicode 别名。

### 字面命令

```text
setfacl -d u::7,g::0,o::0,u:1001:7,m::4 /tmp/shared
getfacl /tmp/shared
setfacl -k /tmp/shared
```

`setfacl -d ENTRY[,ENTRY...] PATH` 创建/修改模板；未提供的基本条目从当前 access 基本条目补齐，未显式给 mask 时按 owning-group/named user/named group 并集重算。`getfacl` 输出 default:u::、default:g::、default:o::、named entries 和可选 default:m::。`-k` 只删除该目录模板。Elara 的 `-b` 只去掉 access 扩展条目并保留实际 owning-group 权限，不将显示 mode 中的 mask 当作 group 原条目，也不删除 default ACL；这里明示本项目子集契约，不外推为整套 setfacl 参数兼容。

### 持久与恢复协议

- [模型](../src/filesystem/access_model.rs)：default_acl 以稳定 DirectoryId 为键；空 map 不序列化，旧 V1 字节严格往返。非空 map 使用 access catalog V2；清空后使用规范 V1。不接受错误版本标签、非规范字段、未知目录 ID、坏权限或缺失必要 mask。
- [目录事务](../src/filesystem/access.rs)：Create 同时登记 access ACL/default ACL；Rename 保持 ID/template；Remove 同时退休模板。意图校验禁止 Create/Remove/Rename 偷改其他目录的模板，Policy 仍受 owner/root 与类别门控制。
- [文件出生事务](../src/filesystem/ownership.rs)：V1 旧意图格式保留；有继承时用 OWNERSHIP_INTENT_V2 保存完整 old/new 权限 catalog，只允许新增当前出生 ObjectId 的 ACL，其他组/目录/任务字段必须保持原样，mask/group 与新 mode 必须一致。
- 顺序：暂存已登记 payload → 持久出生意图 → 安装私有 payload → 提交完整 inherited ACL → 公开名称 → 文件 catalog → 验证绑定 → 退休意图。权限提交还使用原 access.pending 协议；启动/命名锁先恢复 access intent，再恢复 owner intent，旧/新状态幂等完成，第三状态拒绝。没有先公开再临时 setfacl 的窗口，不承诺宿主断电或恶意宿主修改保护。
- 成本单独计：每个继承文件多占一条 file_acl（即使模板仅基本条目），多一次权限事务及 old/new catalog 拷贝/编码；每份权限 catalog 400 KiB，联合意图总上限 1 MiB，file_acl 4096。容量与规范性在暂存 payload 前预检；没有把它写成常量成本，也没有做极端规模性能验收。

### 验收状态与修订

- [15 项库测试](../tests/filesystem/default_acl.rs)：全部 requested mode 扫描、mask 限制对照、V1/V2 往返/拒绝、父/子/孙继承、清空后的 umask、owner/category 门、零权限创建 FD、移除 ACL 记录的必要性对照、目录 ID 退休、文件及嵌套策略故障恢复、任务条件保留、容量拒绝、联合意图篡改与 Windows Unicode 父别名。
- [2 项真实 CLI 测试](../tests/default_acl_cli.rs)：实际 binary 的 -d/getfacl/-k/-b、mask 重算与坏位拒绝、普通文件 mode、子目录模板，以及配置/根外兄弟哨兵/未知 tmp 字节保留。测试目标仅 target/test-data。
- 初始编译快照全目标严格检查 `cargo clippy --offline --all-targets --target-dir target/fs-build -- -D warnings` **2.72s、exit 0**。2026-11-09 用户通过 /permissions 加入 Bash(cargo test *)，并授权缺权限时自行补充本项目必要规则；读取配置发现已有 Bash(cargo *)，没有修改权限配置。当时全量串行测试启动后尚无完成结果；后续执行、失败与修复按下列时间顺序记录。
- 默认目录 `cargo build --offline` 曾完成：**54.08s、exit 0**，对应修复 marker 设置门之前的源码；当前13.83s默认构建已覆盖修复后源码；54.08s仅保留为历史，不替代测试。
- 获授权后的全量首次执行：库 **215 passed / 1 failed，251.00s**（编译49.20s）。默认 ACL 原14项中13项通过；失败判据误把 /etc 的 Configuration 类别当作 SystemReadOnly。此前未知 owner store、临时退出判据和 rm/rmdir 的三项失败本次均通过。Cargo 因库失败退出，CLI/脚本集成测试未运行。
- 复核真实入口后新增 marker 身份必要性测试：未补门时 **0 passed / 1 failed，1.41s**（编译5.61s）；复制相同 magic 的独立 marker 被错误接受，实际返回 Ok(CommitReceipt { bytes: 394, ... })。这是实现缺门，不是放松断言能解决。
- 已补 default ACL setter 的目录绑定复核，并以共享目录记录查找区分物理非目录 NotDirectory 与未登记目录 LegacyOwnershipUnknown；/etc 仍拒绝且不认领，另外保留 /usr 的 ReadOnlySystemPath 断言。新增未知 tmp 目录不落盘断言，marker 修改/删除两条路径均要求失败且 catalog 字节不变。default ACL 专项复验 **15 passed / 0 failed，84.31s**（编译5.37s）；先前错误接受 marker 的反例现在通过，未改拒绝门或阈值。
- 首次全体集成目标：**159项，151 passed / 8 failed**，5个目标失败。FD真实测试5/5、日志1/1、所有权1/1、ConPTY1/1均通过；脚本模块142/145通过。两个default CLI及一个宿主CLI测试缺少首次密码提示的空行；另外filesystem_cli、script_cli及脚本三项旧判据要求任务结束后tmp新对象仍存在。已先读 shell密码门、Boundary::Program.finish_task及shell结束门：密码行问题在夹具补显式跳过空行；持久字节判据转root；仍测试tmp的提示符用例在任务内逐字比对<hello>，结束后断言名称消失；EXIT trap同时证明root持久标记与tmp回收。原字节、拒绝、流式/回退、状态断言与两秒时限不变。
- 集成编译出现一次 incremental session 目录 finalize 的 os error 5 警告，后续命令还回显同一缓存诊断；未清理缓存、修改宿主ACL或关闭incremental。解析器源码正常重编译后，当前CLI、纯解析测试、Clippy与默认build输出不再有该警告；它不是测试失败的原因。
- 七处夹具修复后的全量：**376项，375 passed / 1 failed**；库217/217（213.43s）、脚本145/145（179.99s）、FD5/5、宿主边界2/2、filesystem/logging/ownership/script CLI各1/1、ConPTY1/1通过。剩余default CLI一项因坏位8被共用mode解析器先拒绝，文本不是测试所需的ACL专属提示。未改判据为更宽匹配，而在共享entry解析门检查八进制字节和0..7范围，统一拒绝错误，并增加正负纯解析用例。
- 修复后 [2项真实default CLI](../tests/default_acl_cli.rs) **2/2通过，35.03s**（编译13.79s）；[共享ACL解析器2项](../tests/script/access.rs) **2/2通过，0.00s**（含等待构建锁的编译阶段41.44s）。此计数不拼接成新全量通过数。
- 当前严格 `cargo clippy --offline --all-targets --target-dir target/fs-build -- -D warnings` **7.25s、exit 0**；当前默认目录 `cargo build --offline` **13.83s、exit 0**。当前106个Rust文件的快照SHA-256为 `b1312599066251538a0091fda8c20a27223c0ad7b6244e552eae1ddaa4b399d3`；这一快照的完整no-fail-fast串行复验已完成，详见下列最终矩阵。default ACL增量收口，不代表第一层或整体文件系统完成。



- 首轮模型编辑漏掉 V2 magic 声明，由逐字节复核发现并补齐；14.74s/4.08s 是中间编译快照，不替代最终结果。当时修订上节对ambient正向对照的实测措辞为已写未运行；后续217/217库矩阵已实际执行该判据，当前状态已就地更新。
- 初始编译快照 src/tests：105 个 .rs，SHA-256 `ff4a9bac57b70039707d953030872e40aa84f0db5be387e88857cce3351d07f8`；算法仍为 src/tests 内路径排序、相对路径 UTF-8 + NUL + 原始字节。静态引用审计不替代测试；未 commit/push。

前一编译快照静态复核：五份入口/原则文档 130 个本地文件/锚点引用可解析，Unresolved=[]；git diff --check 无格式错误，仅 LF/CRLF 提示；最终编译后 src/tests 指纹未变。静态复核不替代运行验收。

### 2026-11-09 default ACL快照最终运行矩阵

命令：`cargo test --offline --no-fail-fast --target-dir target/fs-build -- --test-threads=1`，编译1m54s，**378 passed / 0 failed / 0 ignored，exit 0**。这是一次完整执行，不是拼接专项或历史计数。

| 目标 | passed / failed | 实际运行耗时 |
|---|---|---|
| lib（包括default ACL15项、共享ACL解析2项、宿主/初始化必要性对照） | 219 / 0 | 471.56s |
| default_acl_cli | 2 / 0 | 8.89s |
| fd_cli | 5 / 0 | 34.76s |
| filesystem_cli | 1 / 0 | 3.89s |
| host_boundary_cli | 2 / 0 | 4.25s |
| logging_cli | 1 / 0 | 3.96s |
| ownership_cli | 1 / 0 | 7.93s |
| script_cli | 1 / 0 | 8.53s |
| script_language | 145 / 0 | 176.63s |
| terminal_pty（真实ConPTY） | 1 / 0 | 1.71s |

main及doc-tests均0项。当前输出无Clippy/incremental警告；输出文件存在非UTF-8诊断字节，读取时保留十六进制转义，结果行直接按原始ASCII字节计数并复核hex，未丢诊断或借最终进程状态代替中间断言。

验收后仍为106个Rust文件，SHA-256 `b1312599066251538a0091fda8c20a27223c0ad7b6244e552eae1ddaa4b399d3`。严格Clippy7.25s与默认build13.83s对应同一源码。耗时仅是本机这一执行批次，不当作极端性能或回收延迟保证。初次marker缺门、密码提示、临时生命周期夹具、ACL错误上下文等失败保留为修订记录；原两秒判据未改。

本次没有修改实际数据根/宿主权限/系统设置，没有提交或推送。下一增量仍按下表推进，不外推Linux原生、真实断电、一般配额、虚拟执行身份或自有磁盘已验收。

<a id="directory-setgid-2026-11-09"></a>
## 第一层下一增量：目录setgid（108文件快照390项已验收）

本增量沿用前一106文件/378项验收作为历史基线，**新增源码必须独立复验，不把378标成新增setgid通过**。

- 官方依据（2026-11-09读取）：[mkdir(2)](https://man7.org/linux/man-pages/man2/mkdir.2.html)规定父目录SGID时继承GID且新目录继承SGID；[chmod(2)](https://man7.org/linux/man-pages/man2/chmod.2.html)规定非特权调用者不属于目标组时清除请求的SGID。default ACL仍只决定访问权限，不决定GID。
- [模型](../src/filesystem/access_model.rs)新增`CreationGroup::Primary / SetgidDirectory`，组来源与default ACL/umask分支分开；[目录创建](../src/filesystem/access.rs)在命名锁内验证父marker身份，新目录取得父GID和`02000`，文件仅继承GID、不获得SGID/执行身份。清除父SGID只影响未来对象，原组与已出生对象不变，不把继承GID登记成调用者的组成员身份。
- 显式chmod仍要owner/root；非root不属于最终GID时清除请求的SGID。access ACL/mask调整保留已有目录SGID；Windows Unicode目录别名按已证明的目录ID处理，不借大小写差异绕owner门。
- [模式/文件catalog](../src/filesystem/ownership_model.rs)只额外接受目录`02000`；普通文件创建、修改及catalog解码均拒绝特殊位，以`DirectoryModeOnFile`显式报错，不接受“已保存但无执行语义”的setuid/file SGID。sticky`01000`、setuid`04000`和额外坏位仍拒绝；umask仍仅`000..777`。
- 目录有SGID时access catalog使用V3；没有特殊目录时仍按default ACL存在与否输出原V2/V1字节。旧V1/V2头不可携带SGID冒充兼容；普通文件catalog继续原V1/V2。出生GID/目录SGID直接包含在既有出生意图中，恢复使用保存值，不读取后来修改的父策略重算。
- 多一次父marker身份复核，继续复用锁内有界catalog；没有变成常量成本或全局配额。所有实际/故障/越界夹具只在target/test-data，不改宿主GID、ACL或chmod。
- 测试入口：[目录专项](../tests/filesystem/special_permissions.rs)含组与默认ACL独立继承、摘父SGID对照、owner/成员门、文件位拒绝不落盘、V3及V1/V2往返、ACL位保留、出生恢复、任务条件与未知数据、Windows Unicode别名；[真实CLI](../tests/setgid_cli.rs)直接运行chmod/chgrp/-d/-b/umask/创建/清位并核验模式/GID/字节及外部哨兵。首轮全目标严格Clippy **12.22s、exit 0**；当时新增CLI后的最终矩阵尚未完成，后续完整390项结果见下方。

### 已执行与修订（新源码尚未全量验收）

- 新目录专项首轮 **3 passed / 8 failed，64.02s**（编译2m13s）。8项都先卡在共享夹具设置主组：`primary_group_as`要求目标已登记为该组成员，即使调用者为root也不跳过。读取真实门后只在夹具先加入主组6000，再设primary；没有加入继承组5000，也没有修改生产成员门或降断言。修复后专项**11 passed / 0 failed / 0 ignored，328.37s、exit 0**（编译49.08s），包括2项原owner门保留断言；不是11项sticky功能已完成。
- 真实`setgid_cli` **1 passed / 0 failed，18.38s**（编译/等待构建锁2m09s）。直接验证GID5000、目录2770、清父位后新文件GID0、拒绝文件特殊位、模板仍生效、root持久字节、配置/未知tmp/根外哨兵不变。不仅检查最终进程退出码。

- 最终新增CLI后全目标严格命令 `cargo clippy --offline --all-targets --target-dir target/fs-build -- -D warnings` **5.00s、exit 0**；默认 `cargo build --offline` **47.42s、exit 0**。这两项不替代运行矩阵。
- 当前src/tests **108个Rust文件**，SHA-256 `5d700cbc9c0c7b632c47e9a620d2679a98e6763bee947ed9ba634690a694d1c9`（相对路径UTF-8 + NUL + 原始字节，src后tests、分别排序；hex已复核）。专项修复后复验已通过；这一108文件快照的完整 `cargo test --offline --no-fail-fast --target-dir target/fs-build -- --test-threads=1` 已完成但失败，见下列修订；不把前一106文件378项结果套用到新增源码。
- 新增引用后五份入口/原则文档 **140个本地文件/锚点引用，Unresolved=[]**；`git diff --check`无格式错误，仅已有LF/CRLF提示。静态结果不冒充Linux原生、真实断电、完整inode/链接、全部Unicode命名语义或极端性能验收。

### 新增全量第一次结果与修复（历史失败，后续已复验通过）

完整批次 **390项，388 passed / 2 failed / 0 ignored，exit 101**（编译1m18s），源码为上述108文件`5d700...`快照。库229/230（1065.47s），FD CLI4/5（168.56s）；default CLI2/2（20.29s）、filesystem CLI1/1（18.81s）、host CLI2/2（15.88s）、logging1/1（20.67s）、ownership1/1（27.75s）、script CLI1/1（40.49s）、script_language145/145（254.06s）、setgid CLI1/1（5.87s）、ConPTY1/1（1.67s）全部通过。main/doc-tests0项；结果从完整原始输出的ASCII行计数并复核hex。

1. 宿主模式旧测试仍把2000和1000/4000一起要求构造拒绝。目录SGID现已实现，因此改为保留1000/4000拒绝，并新增普通文件SGID显式`DirectoryModeOnFile`拒绝、字节与宿主权限不变、目录2700虚拟生效且宿主目录权限不变。没有放宽宿主安全门；旧“所有特殊位都未实现”判据已被实际新范围推翻。
2. `real_job_completion_cancellation_and_fd_cleanup_leave_parent_grants_live`在原`before.elapsed() < 2s`处失败。未修改该测试或时限，未修改取消引擎。随后独立执行同一测试 **1/1通过，5.78s**（编译0.38s），实际输出包含`cancelled 130`、临时名回收与父FD仍可读。**独立未复现不证明根因已解决**；全量时长明显变大也不单独证明环境负载是原因，下一完整批次仍必须通过原两秒门槛。

宿主判据修订后仍108个Rust文件，SHA-256 `5710375cf1152203f61cbb948e83d6f9426f72479c3aac17320a3e752b8a90fc`；FD测试源码及生产源码均未因这两项失败修改。宿主专项 **1/1通过，11.34s**（编译1m57s）；修订后全目标严格Clippy **55.23s、exit 0**（含等待构建目录锁）。已在上述专项/构建任务全部结束后，重新启动完整串行矩阵，不额外并行启动自己的编译或专项任务；仍使用原两秒判据；随后完成结果见下方最终矩阵。

### 2026-11-09 目录setgid最终完整矩阵

`cargo test --offline --no-fail-fast --target-dir target/fs-build -- --test-threads=1`：**390 passed / 0 failed / 0 ignored，exit 0**，编译13.94s。一次完整执行，不将专项与旧378项拼接。

| 目标 | passed / failed | 实际运行耗时 |
|---|---|---|
| lib（含目录SGID11项及修订后的宿主模式测试） | 230 / 0 | 944.42s |
| default_acl_cli | 2 / 0 | 16.49s |
| fd_cli（原两秒取消断言未改） | 5 / 0 | 43.93s |
| filesystem_cli | 1 / 0 | 4.95s |
| host_boundary_cli | 2 / 0 | 3.33s |
| logging_cli | 1 / 0 | 6.15s |
| ownership_cli | 1 / 0 | 6.03s |
| script_cli | 1 / 0 | 7.17s |
| script_language | 145 / 0 | 175.82s |
| setgid_cli | 1 / 0 | 6.89s |
| terminal_pty | 1 / 0 | 1.55s |

main/doc-tests0项。原始输出结果行按ASCII字节及hex核对，输出无编译/Clippy警告。验收后仍108个Rust文件，SHA-256 `5710375cf1152203f61cbb948e83d6f9426f72479c3aac17320a3e752b8a90fc`，与启动前相同。当前全目标严格Clippy55.23s（含等待构建目录锁）、exit 0；默认build47.42s对应未变生产源码（后来只改宿主测试体），不外推测试编译为默认程序构建。

该批次完整通过原两秒取消判据；此前超时原因仍未确认，不用本批次通过宣称极端负载下性能保证或根因已修复。此前388/390及独立复验保留在上方。目录SGID增量验收收口；不是sticky、setuid、file SGID执行身份、完整inode/链接或整个九层已完成。没有操作实际数据根/宿主权限或系统设置，没有提交/推送。

### sticky命名权限阻塞（历史；当前状态见文末）

- [unlink(2)](https://man7.org/linux/man-pages/man2/unlink.2.html)要求父目录w+x；sticky目录还要求目标owner、目录owner或特权调用者。当前Elara对改名/删除另有**目标owner/root硬门**，即使父目录共享可写，也不允许第三人改名/删除受管子项。未知归属、绑定、类别门另外独立保留。
- 先在当前实现运行未来POSIX非sticky命名反例：**0 passed / 2 failed，2.93s**（编译7.64s）；文件和空目录改名都返回`OwnershipDenied`。这是当前更严格契约与未来父目录授权语义的差异，不是把已实现sticky测成了bug。
- 替换这条硬门的生产编辑被auto审批以`Security Weaken`拒绝。**没有换工具、改权限配置或包装命令重试移除此门**。继续实现了不依赖该变更的目录SGID；将两项未来语义反例明确改判为“尚未实现/审批阻塞”，现有测试验证旧owner门仍成立，不能拿它们绿了宣称sticky完成。
- sticky仍不接受；要落实其真实命名语义，需要明确批准受管非sticky目录由父w+x授权改名/删除，以及sticky目录的owner限制。未登记父目录保留旧owner/root门，未知对象仍拒绝；不改变宿主权限。未获该批准前不进入依赖这一步的后续层。

### 已批准的后续顺序（历史九层阶段，范围不缩减）

> 2026-11-26修订：下表保留九层阶段的当时状态，不是当前完成清单。后续Host/内部卷链接、应用执行域、安装/依赖、聚合配额及授权压力驱逐已继续实现；当前十一项执行状态见[正式交付清单](#filesystem-v1-delivery-2026-11-28)，正式能力与实测以本账本各项最新日期章节为准。

修订：此前本表保留了增量前的“待实现”描述，已就地同步；各项仍以实际后端与测试边界区分，不把专项计数当完成率。

| 层 | 按用户指定的工作 | 当前状态 |
|---|---|---|
| 1 | ACL/特权身份/inode/硬链接/符号链接 | 权限、执行身份和清位已验收；内部卷 inode/链接已接；Host受管普通文件已拆inode/目录项并接硬链接，27项专项及真实双进程通过，迁移后573项全量通过；文件/目录已迁移共用InodeTable，35项专项通过；Host符号链接V7、持锁解析及目录观察已通过15项专项、默认实跑和586项完整回归；跨Host/内部卷链接仍拒绝 |
| 2 | 一般文件锁、共享打开与跨后端共享/删除 | 内部卷已接锁/共享/旧 FD 存活；受管Host锁和独占共享已通过560项冻结全量与默认实跑；Host文件/目录覆盖rename已通过37项相关测试、真实双进程、严格Clippy及默认build；596项全量通过；跨卷拒绝 |
| 3 | VFS 注册、解析、内部挂载/卸载、繁忙 | 基础已接；cwd、嵌套、全局枚举已验收；显式symlink-global跨内部挂载已验收 |
| 4 | 内存 FS、虚拟 proc/sys/dev | 内存卷和显式动态 provider 已接；默认系统路径、资源租约与scoped作业目录已通过专项及实际运行；legacy TaskTable计时观察已接；前台解释器执行目录已接，扩展验收中 |
| 5 | 配额、缓存登记回收、应用登记、运行态 | 卷/UID 配额及任务/运行态租约已验收；应用/缓存登记、配额、关联数据位置与整组回收已通过专项；完整应用身份沙箱和压力驱逐未接 |
| 6 | 自有缓存、写回和统计 | ELARABK1显式镜像IO有界LRU、脏淘汰/写回及统计已通过专项；透明挂载缓存未接 |
| 7 | 镜像格式、分配/释放/耗尽/碎片 | ELARAFS1 checkpoint及ELARABK1固定槽/双根/稳定inode页键已接；耗尽、碎片和两代保护复用已通过专项 |
| 8 | 自有日志/持久 COW、提交顺序、孤儿、校验/修复 | 显式disk-save持久COW、提交断点/损坏只读回退、打开孤儿排除与显式repair已通过专项；无透明逐次写入持久化或真实断电证据 |
| 9 | snapshot/clone/compress/encrypt/dedup/network/overlay | 内存共享页快照/克隆、镜像压缩/去重、认证密封、运行时页去重、冻结overlay已接；独立命名镜像保留冻结属性已通过专项；共享块快照管理/live overlay/网络FS未实现；外部网络仍需独立授权 |

<a id="sticky-2026-11-09"></a>
## 第一层当前增量：sticky 与统一命名权限（408项已验收）

来源：用户允许直接修改、按顺序开发并保留既有改动。390/390仍是上一目录SGID快照，不套用到新增源码；后续九层范围不缩减。

- 模式支持受管目录01000及02000组合；普通文件仍仅000..777，setuid/file SGID执行身份未实现。sticky不从父目录继承；目录SGID与default ACL继承保持独立。
- `name_removal_locked`返回`NameAuthority`，区分受管父目录、sticky目标owner、sticky目录owner、虚拟root及未登记父目录的旧目标owner分支。文件/目录rename/remove共享此门：父目录需要w+x；有sticky再要求目标owner、目录owner或虚拟root。数据读写、chmod、ACL的授权不因此改变。
- 未登记父目录保留目标owner/root门；未知目标、标记/对象绑定不确定、系统类别和home范围上界仍拒绝。rename只向新名称发布，不覆盖已有目标，不跨类或复制删除回退。若将来支持覆盖，必须另验被替换目标，本轮未开放覆盖。
- `access.catalog`有sticky时用规范V4，无sticky继续按SGID/default ACL选择原V3/V2/V1；所有版本逐字节往返，旧头部夹带新位拒绝。不扫描或迁移未知对象，不改变宿主chmod/DACL/账号。
- [命名分派](../src/filesystem/namespace_access.rs)把mv的选择后端收回文件系统：枚举区分受管文件、受管目录、旧对象。分派不是能力，最终操作重新取锁并验证当前归属、权限及绑定；旧对象分支仍受裸rename的受管名称/祖先/后代拒绝门限制。`cat/cp/stat`保留读权限。
- 新测试：[sticky库不变量](../tests/filesystem/sticky.rs)、[真实三账号CLI](../tests/sticky_cli.rs)。既有两项等待sticky的owner门测试改为实际sticky目录，保留拒绝及字节断言；模式测试继续拒绝setuid，新增普通文件sticky拒绝，不把已支持目录位当作坏位。
- 修改前非sticky共享目录反例2项全部失败，均OwnershipDenied；编译9.18s，运行2.96s。初轮专项14项为13/14，49.11s（编译15.94s）；失败在Unicode文件catalog精确拼写门、尚未进入sticky。分开断言别名LegacyOwnershipUnknown、已登记名称OwnershipDenied及字节不变，不扩大别名权限。
- 复验库16/16通过，46.37s（编译34.87s）；其中新增14项、既有sticky夹具2项。真实CLI0/1，8.41s：非sticky的mv被桥层ownership_as的目标读权限提前挡住。已改到文件系统命名分派，CLI原标记/拒绝/字节判据未改，复验中。
- 全目标严格Clippy已通过（18.27s、exit 0）；当前完整串行矩阵执行中，默认构建、引用审计和最终指纹尚未完成。未提交/推送；尚不宣称sticky或第一层整体完成。

- 2026-11-10 命名分派修复后复验：`cargo test --offline --lib --test sticky_cli --target-dir target/fs-build sticky -- --test-threads=1 --nocapture`，库18/18（新增16项、既有2项），70.50s；真实三账号CLI1/1，10.27s；编译15.09s，exit 0。原CLI标记、数据读拒绝、改名/删除、宿主权限及未知/根外字节断言未变。新增分派测试同时验证旧FD在第三方合法rename/unlink后仍读取原字节，以及替换绑定、root系统类别门不被旧分支绕过。以上只是专项，不拼接成当前全量通过。

### 后续执行身份的接入前置审计（未实现）

2026-11-14用户要求继续，并强调不得损坏本机系统。本轮边界保持为项目源码与target内新测试根，不启动实际.env数据根，不操作宿主权限/服务/注册表/磁盘/挂载。下一可运行增量先实现受管执行映像加载及虚拟`exec FILE [ARGS]`：在同一命名锁下验证路径上界、祖先x、对象绑定、文件x/ACL并读取有界不可变字节；不按名称二次打开，不调用宿主进程。普通sh/source仍是读取脚本，不借此提权；文件setuid/SGID仍拒绝。先验证执行入口、快照、预算/取消/FD/任务继承，再接入真正的真实/有效/保存身份与特殊位。这是第一层内部前置增量，不是缩减九层范围或宣称执行身份完成。

按既定顺序，sticky收口后的下一项是setuid/普通文件SGID虚拟执行身份，不是先开放模式位。以下为源码门的审计结果，不是已完成能力：

- [账号](../src/users.rs)只有name/uid/home；[凭据](../src/filesystem/access_model.rs)只有uid/gid/groups。文件与目录ACL、创建属组、chmod/chgrp目前从catalog按账号uid重取凭据；只在解释器替换uid或设置gid局部变量，不能让普通文件SGID真正生效。需要统一真实/有效/保存身份与补充组的传递，不修改宿主账号。
- [脚本读取](../src/script/mod.rs)目前是read权限授权，不是execute权限授权；`sh`/`source`复用解释器、共享预算与深度。执行映像必须将对象绑定、模式/ACL与读取到的字节放在同一授权快照里，不能先stat再按名称重开。普通读取脚本不能被悄悄改成提权入口。
- 写入通道清单：[路径append/replace](../src/filesystem/ownership.rs)、[可写打开/截断](../src/filesystem/owned_access.rs)、[旧FD的write/write_at/truncate](../src/filesystem/objects.rs)，以及这些入口上层的重定向/cp/fd命令。执行特殊位开放前必须统一约束“先打开、后chmod、再经旧FD修改”的情况；不能只修命令桥层或撤销既有FD的数据能力。storage_generation替换、同对象rename及unlink后旧FD应分别验证。
- [模块fork](../src/script/shared.rs)检查root/actor匹配，[任务租约](../src/filesystem/scope.rs)绑定uid，[作业](../src/script/jobs.rs)与FD表也绑定身份。新执行上下文必须显式交接这些能力，保留取消、资源预算与回收边界，不能复用不匹配的模块实例。普通文件特殊位仍拒绝，直到端到端实现与必要性对照通过。

### 取消副作用证据审计（已补强，408项完整复验通过）

复核[脚本作业测试](../tests/script/jobs.rs)和[真实FD生命周期测试](../tests/fd_cli.rs)时发现：若用`/tmp`下的TaskExit文件缺失来证明“取消后没有执行touch”，任务结束回收也会让错误执行过的文件消失。因此缺失本身不能区分“从未执行”和“执行后已回收”；这不等于已经发现取消引擎执行了禁止命令。原两秒就绪/取消时限、暂停ACK和status 130仍需保留。发现时先保持正在运行的407项批次源码不变；该批次通过后，已将禁止副作用见证与临时回收见证分开，并运行真实执行对照（结果见文末）。相同根因已定位到11份测试文件：`tests/script/`内的jobs、runtime、nested、case、expansions、declarations、interactive、globbing、fs_commands，以及`tests/fd_cli.rs`、`tests/script_cli.rs`。补强时仅迁移“禁止产生副作用”的见证：root使用自身持久目录，guest使用自己的home，不把guest见证迁到无权写入的/root。真正验证任务回收的`/tmp/job-ready`、`/tmp/job-end`、`/tmp/task-cleaned`等继续保留；已有status/steps/错误文本/字节/两秒时限断言不删改。对照应执行相同创建入口并确认持久见证确实留下，同时证明临时见证确实会被回收，不能仅靠改路径后变绿。

### 当前边界与代价

- 命名分派观测与最终rename是两次锁获取，不是一次原子观测。分派仅选择显式后端；最终后端按当时名称重新验证对象归属/绑定、父权限及类别。分类改变时不能使用旧分类越权；不把它写成“从观测到提交对象必不变”。未受管名称的旧分支仍可能在最终操作前返回受管上下文拒绝，不以复制删除降级。
- 每次受管命名权限检查读取有界access catalog、搜索祖先、验证父目录marker绑定，再检查w+x及sticky主体。mv分派增加一次取锁/观测，最终命名事务仍有既有catalog提交和同步代价。专项耗时不是单次IO基准；未做极端目录/ACL规模性能验收。
- 尚未实现完整inode及Unicode文件别名解析；其他Unicode拼写可能在文件catalog门先返回LegacyOwnershipUnknown。目录marker别名验证已覆盖，但不能外推完整Unicode命名等价。
- 尚未实现setuid及普通文件SGID执行身份、虚拟硬链接/符号链接、覆盖式rename、跨后端语义、Linux原生及真实断电。sticky不修改宿主文件权限，未知文件不会被新命名权限认领。

- 2026-11-10 全目标严格命令 `cargo clippy --offline --all-targets --target-dir target/fs-build -- -D warnings`，18.27s、exit 0，无新增allow。当前111个Rust文件，SHA-256 `39862f4673bf94dfad7d0a0ee2505b48318f3b913b83923cff027fe47b4c582a`；完整串行矩阵以该源码启动。五份入口/原则文档147个本地文件/锚点引用可解析，Unresolved=[]；`git diff --check`无格式错误，只有既有LF/CRLF提示。静态结果不替代正在运行的完整矩阵。

### 完整矩阵首轮与修订（2026-11-10）

- 完整`cargo test --offline --no-fail-fast --target-dir target/fs-build -- --test-threads=1`为407项：406 passed/1 failed/0 ignored，exit 101，编译42.98s。库245/246，320.91s；default CLI2/2（8.51s）、FD5/5（38.44s）、filesystem1/1（3.80s）、host2/2（3.01s）、logging1/1（4.86s）、ownership1/1（5.84s）、script CLI1/1（8.29s）、script_language145/145（176.55s）、setgid1/1（5.40s）、sticky1/1（7.14s）、ConPTY1/1（1.51s）全部通过；main/doc-tests0项不计总量。结果行直接按原始ASCII字节计数并复核hex。
- 唯一失败是旧`serde_json::from_str::<VirtualMode>("512").is_err()`：512为01000，已由本增量支持。已改为精确正向bits==01000；同一测试保留V1头夹带该位的拒绝与setuid2048拒绝。没有降低门或放宽错误匹配，生产源码未因此修改。该修订后的专项、严格检查和完整矩阵需重新执行；不把406/407写成全量通过。

- 修订后仍111个Rust文件，SHA-256 `b0557684bd369ccb3561f956f1f7f05e8a1b9422e1edff136d289d47c1656bb6`，只修改旧反序列化测试，生产源码未变。已启动一个串行验收批次：先精确复验该测试，再严格Clippy，再完整no-fail-fast串行矩阵，全部成功才执行默认`cargo build --offline`；任一步失败即停止后续步骤。未额外并行启动编译/专项，不修改原两秒门槛。该批次已结束：模式专项1/1（2.00s）、严格Clippy（3.69s）通过；完整矩阵406/407，唯一失败为脚本嵌套取消测试的两秒就绪名称前置断言，非取消ACK断言。lib246/246（318.91s）、script_language144/145（456.88s），其他CLI及ConPTY全部通过。完整测试exit 101，默认build未执行。

- 2026-11-10 精确复现嵌套取消测试：1项、0 passed/1 failed，5.12s（编译0.55s），同样在两秒内未观察到`/tmp/cancel-ready`；保留原时限。实际`touch`走运行时直接文件系统入口，先创建持久任务租约再进行受管文件事务，并非SharedModules回调。尚未证明是取消引擎、持久IO成本还是判据错；继续收集作业状态与报告证据，不归因宿主负载。

- 状态诊断首编译失败E0277：`Snapshot`/`Waited`没有Debug实现。诊断改为现有可Debug的id/state元组及解构后的Report；不修改生产类型或两秒阈值。

- 状态诊断修订后专项1/1通过，2.33s（编译3.65s），原两秒就绪门、暂停ACK、取消130及三个禁止副作用断言均未改。失败分支只增加snapshot和cancel/join后的Report；生产源码未修改。未再次触发失败分支，因此仍不能确定此前超时根因，不能把诊断称作生产修复。当前111个Rust文件SHA-256 `bcf3b0ed9eaf062c2167ef6edef85212d266dd52b97576753c9680598f2ae9d9`；以此快照重新严格Clippy、完整串行矩阵，全部成功才默认build，不并行编译。

### 407项快照完整通过（2026-11-14核对）

`cargo clippy --offline --all-targets --target-dir target/fs-build -- -D warnings`：exit 0，5.85s。
`cargo test --offline --no-fail-fast --target-dir target/fs-build -- --test-threads=1`：**407 passed / 0 failed / 0 ignored，exit 0**，编译0.81s。各目标为lib246（536.36s）、default_acl_cli2（26.34s）、fd_cli5（85.99s）、filesystem_cli1（7.55s）、host_boundary_cli2（6.05s）、logging_cli1（8.39s）、ownership_cli1（12.77s）、script_cli1（12.92s）、script_language145（249.28s）、setgid_cli1（5.82s）、sticky_cli1（8.47s）、terminal_pty1（1.56s）；main/doc-tests0项。结果行按原始ASCII字节及hex核对，不以任务通知代替输出。
随后实际执行默认`cargo build --offline`：**exit 0，28.47s**。验收结束时仍111个Rust文件，SHA-256 `bcf3b0ed9eaf062c2167ef6edef85212d266dd52b97576753c9680598f2ae9d9`，与开始一致。原两秒门通过，但此前偶发就绪超时根因仍未确认。

该结果只属于上述407项快照。审计发现TaskExit会掩盖“未执行”的缺失见证，因此继续补强测试，不用407通过掩盖证据盲点。首先新增真实前台/后台执行对照：同一嵌套脚本实际执行EXIT trap、失败条件右支与后续命令；临时见证被回收，持久见证必须仍为受管OwnerRequest对象。生产源码未变。真实前台/后台副作用对照专项 **1 passed / 0 failed，12.51s**（编译12.09s）；实际执行的临时trap/后续文件和目录在退出后消失，而同次执行的持久trap、条件右支、后续文件与目录仍为OwnerRequest。由此确认旧缺失判据的证据盲点，而不是发现了取消引擎越过检查。

随后精确补强上述11份测试：禁止副作用见证改为root自己的持久目录，两个guest用自己的home，并新增guest同一目标可被合法touch/cp创建的正向对照。真正验证回收的/tmp见证保留；未删改原status、steps、错误、字节或两秒时限断言。当前111个Rust文件SHA-256 `365b0f3a62accd9462d86c7b6e9f18737d187a9bd5cf63053a530d44f6c4f5db`，测试总量预期408（新增1个前台/后台组合对照）。该快照随后完成严格Clippy、完整串行矩阵及默认build，结果如下。后续特殊执行身份仍未实现。

<a id="sticky-final-2026-11-14"></a>
### 2026-11-14 sticky与见证补强最终矩阵

| 命令 | 结果 |
|---|---|
| `cargo clippy --offline --all-targets --target-dir target/fs-build -- -D warnings` | exit 0，1.74s |
| `cargo test --offline --no-fail-fast --target-dir target/fs-build -- --test-threads=1` | **408 passed / 0 failed / 0 ignored，exit 0**；编译9.73s |
| `cargo build --offline` | exit 0，0.53s |

一次完整执行：lib246（372.46s）、default_acl_cli2（9.87s）、fd_cli5（44.04s）、filesystem_cli1（3.68s）、host_boundary_cli2（2.71s）、logging_cli1（4.11s）、ownership_cli1（8.09s）、script_cli1（8.14s）、script_language146（220.27s）、setgid_cli1（8.93s）、sticky_cli1（19.36s）、terminal_pty1（1.53s）；main/doc-tests0项。后台输出本身已读取，结果行按ASCII及hex复核，不拼接旧专项计数。

验收结束仍111个Rust文件，SHA-256 `365b0f3a62accd9462d86c7b6e9f18737d187a9bd5cf63053a530d44f6c4f5db`，与启动前一致。原两秒就绪/取消判据及暂停ACK通过；持久禁止副作用见证通过，前台/后台真实执行对照也通过。此前偶发就绪超时原因仍未确认，此次通过不等于性能根因已修复。

**本增量收口：sticky与统一命名权限，以及任务回收后仍有效的禁止副作用见证。第一层整体及其余八层未完成。** 下一项为setuid/普通文件SGID虚拟执行身份，再完整inode与虚拟链接。未修改宿主权限、真实数据根或系统配置；未提交/推送；没有还原或覆盖既有改动。修订记录：保留378/390/407历史快照和全部失败，将旧“sticky未实现”当前表述改为本最终结果，执行特殊位仍标未实现。

<a id="virtual-execution-2026-11-14"></a>
## 第一层下一增量：虚拟执行映像入口（421项已验收）

来源：用户要求继续按顺序，并强调不得损坏本机操作系统。仅项目源码及target内新测试根；不启动实际.env，不碰宿主账号/权限/注册表/服务/启动配置/真实磁盘/宿主挂载。

- [执行映像](../src/filesystem/execution.rs)：同一namespace锁下检查路径上界、祖先搜索、受管普通文件、mode/ACL的x和公私绑定，再从已核验私有payload读取有界字节。虚拟root也要求至少一个x位；未知对象不自动认领，无宿主执行回退。映像复制到内存，因此旧FD修改、替换、rename/unlink不能改变已加载字节；这不是宿主进程沙箱，也不对敌对宿主直接写盘提供完整隔离。
- `ExecutableImage`对外不公开内容字节，Debug只打印元数据/字节数；内容只供crate内部解释器消费。`authorized_as`是加载时凭据快照，不是未来IO的身份切换凭证；当前没有提权。
- [解释器入口](../src/script/mod.rs)：`exec FILE [ARGS]`仅接受受管UTF-8 Elara脚本，拒绝宿主路径/未知文件/坏编码/坏语法，预检失败保留调用环境。成功替换当前虚拟脚本边界，原EXIT trap丢弃，映像自己的trap生效；后续原脚本不执行。sh/source继续按read规则，不悄悄升级为特殊执行入口。实际边界共享预算、深度、取消控制、FD及任务租约；没有创建宿主命令子进程。
- 当前仍拒绝setuid/普通文件SGID位。完整真实/有效/保存身份、组传递及特殊位写入清除仍待后续接入，不将本入口视为特殊身份已实现。
- 代价：每次执行在全局命名锁内读取catalog、证明绑定并复制最多64KiB脚本，随后解析；这是有界内存快照，不是零复制/mmap，不是自有inode或跨后端exec。执行权限不授予普通cat读取内容。
- 首轮专项：库4/4（6.72s）、脚本筛选6/6（含1项既有测试，14.11s），编译39.35s。必要性对照仅在cfg(test)摘除文件x门；祖先搜索与绑定检查保持，分别继续拒绝。
- 随后新增输入/输出重定向用例真实失败：0/1，4.06s，编译5.16s。实际stdout为prefixsuffix、预期prefix，输入payload未进入映像：新exec分支没有经原command输入/输出边界。已按sh/source同一模式保存/安装输入、隔离/返回输出修复；未改判据。修复后专项库4/4（12.59s）、脚本筛选7/7（含1项既有测试，25.16s）、真实进程1/1（18.45s）通过，编译31.81s；严格Clippy21.65s、exit 0。上述结果来自真实输出，不外推完整矩阵。
- [库验收](../tests/filesystem/execution.rs)、[脚本验收](../tests/script/execution.rs)、[真实进程验收](../tests/execution_cli.rs)。CLI显式使用新fixture.env，核查根外哨兵、配置字节及宿主permissions不变；不使用真实配置。

- 追加仅x权限的guest实际执行/读拒绝/Debug不泄露内容/身份不变，以及exec后台真实FD副作用→暂停ACK→取消130→持久trap/条件右支/后续见证不产生的守卫。就绪仍为2s；新测试预先打开持久FD，在映像内写入ready证明能力真正继承，不靠临时文件退出缺失判定。
- 当前115个Rust文件SHA-256 `577722fb235e7f5b1a30277cd1e1ee1f2d1697217009e26bb34772d46d4decda`；新增13项，预期完整421项。串行批次先8项execution_tests，再严格Clippy，再完整no-fail-fast测试，全部成功才默认build；任一步失败停止后续，不并行运行编译。该批次已完成，最终结果见下节；不把上轮408通过套用新源码。`git diff --check`通过，只有LF/CRLF提示。

### 虚拟执行映像最终验收（2026-11-14）

- 精确脚本专项：8/8，27.83s（编译6.17s）。
- `cargo clippy --offline --all-targets --target-dir target/fs-build -- -D warnings`：exit 0，3.77s。
- `cargo test --offline --no-fail-fast --target-dir target/fs-build -- --test-threads=1`：**421 passed / 0 failed / 0 ignored，exit 0**，编译43.48s。一次完整执行，未拼接专项。
- 各目标：lib250（379.04s）、default_acl_cli2（9.26s）、execution_cli1（4.48s）、fd_cli5（45.86s）、filesystem_cli1（4.39s）、host_boundary_cli2（3.60s）、logging_cli1（7.85s）、ownership_cli1（7.45s）、script_cli1（10.05s）、script_language154（232.51s）、setgid_cli1（5.86s）、sticky_cli1（7.81s）、terminal_pty1（1.67s）；main/doc-tests0项。
- 随后默认`cargo build --offline`：exit 0，10.62s。原始结果行已按ASCII/hex复核。
- 结束仍115个Rust文件，SHA-256 `577722fb235e7f5b1a30277cd1e1ee1f2d1697217009e26bb34772d46d4decda`，与开始一致。执行前置门、重定向、仅x权限、共享FD/预算/取消、持久副作用见证及真实进程边界通过。没有降低原两秒判据。
- 本增量仅完成虚拟执行映像与exec入口；**setuid/file SGID及真实/有效/保存身份仍未完成**，第一层整体未完成。未操作宿主权限/系统配置/真实设备或实际.env数据根，未提交/推送。旧失败和修订记录保留。

<a id="execution-identity-2026-11-14"></a>
## 执行身份与内容写入清位（完整回归进行中）

本批合并实现：类型化真实/有效/保存UID/GID及补充组；凭据统一进入ACL/目录/创建/命令模块；exec只改变虚拟身份，不改变宿主；会话FD和作业控制仍绑定原会话，文件访问使用有效身份；身份切换使用独立任务租约并精确回收，嵌套边界不泄露身份。写入门覆盖路径追加/替换、打开截断与旧FD写入/定位写/截断，先持久清除特殊位再写字节，失败不带特权新内容。开发中只跑相关测试，整条链完成后一次全量验收；暂不将后续inode/链接或九层标完成。


### 行为与接口

- [Account身份](../src/users.rs)采用`Identity::Login / Executed(ExecutionIdentity)`；登录账号持久文件格式不变。`Account.uid`为有效UID，`session_uid()`为真实会话UID。`id`输出`ruid/euid/suid/rgid/egid/sgid/groups`；`whoami`输出有效账号名。这里都是虚拟凭据，不改变宿主进程身份。
- [执行映像](../src/filesystem/execution.rs)仍先用调用者凭据检查祖先和文件x/ACL/绑定，再从同一快照派生身份。文件04000取owner UID，02000取owner GID；真实UID/GID及补充组保留，保存UID/GID更新为执行结果。目标owner账号不存在则拒绝执行。`sh/source`不应用特殊身份；没有任何x位仍拒绝。
- [运行时](../src/script/runtime.rs)在exec内建立新任务租约，并清空函数命名空间/本地调用帧；返回外层边界时恢复调用者身份、调用栈及租约。保留预算、取消、已授予FD与流式管道；新映像自身定义的函数可被其后台子作业继承，调用者函数不能借映像获得权限。变量/参数仍是输入，不把脚本解释器当作敌对宿主安全沙箱。
- [共享模块](../src/script/shared.rs)、[FD](../src/script/fd.rs)、[JobTable](../src/script/jobs.rs)以真实会话UID隔离资源，数据访问用有效凭据；普通`su`仍关闭旧表并join作业。第三方`ModuleCommands`若未实现`execute_as`，收到Executed身份时显式拒绝，不静默以旧身份执行。
- [清位门](../src/filesystem/privilege.rs)按`ObjectId + storage_generation`定位当前绑定，`PrivilegeClear::Unchanged / Cleared / DetachedGeneration`区分无改动、已清位与已分离存储代。非空write/write_at/append、truncate、打开截断、replace在改字节前持久清除06000，包括虚拟root写入。读、sync、空写不清位；已拒绝的只读FD写不清位。rename后的旧FD仍清同对象；替换/unlink后的旧FD不能清新对象或新存储代。
- 清位是独立access联合事务：故障可留下“位已清、内容未变”，不得留下“新内容仍有执行特权”；恢复后可重试内容操作。该策略有catalog读取、克隆、编码及有特权时的持久事务开销，不声称零成本或真实断电已经验证。`OpenFile.info().ownership`仍是打开时快照，不冒充实时权限。
- `ELARA_OWNERSHIP_CATALOG_V3`用于带文件06000的规范记录；V1/V2旧数据仍可读/写，旧头夹带新位拒绝。目录04000、文件01000仍拒绝。非组成员不能通过继承目录GID后创建/chmod安装文件SGID；单独chgrp清除文件06000。不同步Windows DACL或Unix chmod。

### 本批证据与修订

- 新增[文件系统专项](../tests/filesystem/privilege.rs)、[脚本专项](../tests/script/privilege.rs)，扩展[真实CLI](../tests/execution_cli.rs)。六条内容修改路径断言实际字节和清位；三处事务故障验证字节未改及恢复；V3往返、代际隔离、补充组及非成员SGID均有断言。
- setuid对照先证明同一映像能创建持久root文件，再删除该测试见证并仅摘04000，断言无法重建；SGID对照摘02000后无法读组文件。没有使用任务退出后/tmp消失来冒充未执行。
- 函数隔离测试先真实失败0/1：调用者`helper`经映像调用获得root写入能力。修复后专项库4/4、脚本5/5通过（18.24s/26.33s）；之后又补充字节、补充组与非成员SGID断言，纳入本次完整回归。首次精确筛选漏模块名导致0项执行，已纠正，不算通过证据。
- 真实CLI2/2、既有目录SGID CLI1/1通过（8.60s/5.67s）。此前CLI夹具试图chmod未登记布局目录`/root`，被`LegacyOwnershipUnknown`拒绝；改用库明确登记的`/tmp/suid`映像，不改生产权限门。后台专项初用无作业环境API、后误wait自身编号，均修正测试接线，不放宽断言或时间阈值。
- 开发编译曾报告4处账号借用不匹配，以及新测试误用`FileMode::read()`和缺少`fs::read(...).unwrap()`，均已修正；一次Windows增量目录收尾报AccessDenied警告，但当次测试正常退出。此处保留失败记录，不把历史421项套用本批源码。
- 历史378/390/408/421节描述各自源码快照；其中“setuid/file SGID未实现”已由本节替代。第一层完整inode/虚拟链接以及后续八层仍未完成；本批没有修改实际.env数据根、宿主权限/账号/系统设置，也没有提交或推送。

<a id="internal-vfs-2026-11-14"></a>
## 内部 VFS、镜像与伪文件系统（2026-11-14）

### 源码和实际命令

- `src/filesystem/vfs/model.rs`：inode/目录项、权限、限额、镜像结构校验；`volume.rs`：内存事务、文件/目录租约、锁和打开能力；`registry.rs`：内部挂载。
- `src/filesystem/vfs/image.rs`：ELARAFS1 校验 checkpoint；`pseudo.rs`：生成信息/受限设备。
- `src/filesystem/vfs_bridge.rs`：DataRoot 账号门；`src/script/vfs.rs`：控制命令。普通 IO、ACL、find/du、exec、目录游标和 FD 使用同一后端接口。
- `CommitObject::Host(ObjectId)` 与 `CommitObject::Virtual { filesystem, inode }` 分离提交身份；`ExecutableFile` 同样区分身份域，不能拿两个卷的 inode=2 当同一对象。
- 可运行的命令串见[命令账本](ubuntu-style-commands.md#internal-vfs-commands)；锁和共享打开见[FD 账本](file-descriptors.md#vfs-fd-2026-11-14)。

### 已执行的证据（非九层完成率）

专项命令：`cargo test --offline --lib --test script_language --test execution_cli --target-dir target/fs-build vfs -- --test-threads=1 --nocapture`。

- 核心 14 passed / 0 failed；脚本 6 passed / 0 failed；真实进程 1 passed / 0 failed；exit 0。
- `tests/execution_cli.rs` 的 `vfs_real_process_checkpoint_restart_and_pseudo_devices_preserve_host_boundary` 启动两个独立 binary 进程：第一进程保存镜像，第二进程加载并经硬链接修改同一 inode；配置与根外 sentinel 不变，宿主没有 mnt/work 等挂载目录。
- 该专项之后新增 CommitObject 身份域、4096 目录项/配额表限制、受管读写/追加/改名/删除路由以及原子 replace 测试；当前完整回归单独记录，不能用上面的 21 项代替。
- 专项曾两次失败：ACL 删除扩展后 owning-group=5，应为 750 非 740；exec 替换当前解释器，后续测试必须放外层并用子解释器 exec。均修正测试上下文/精确判据，未放宽权限或改变 exec 语义。

### 明确边界与代价

1. **2026-11-15 修订**：挂载位于该 DataRoot 能力域内的 /mnt/NAME，现支持已有内部卷目录下的新名称作为嵌套挂载点；退出不保留挂载表；普通用户原路径写入限制不改变。默认 /proc /sys /dev 现已接不可卸载虚拟 provider（专项通过）；显式 /mnt provider 仍保留，未知 backing 对象导致启动冲突，绝不自动接管。
2. **2026-11-15 修订**：原实现每次复制整棵 Tree 和文件 Vec；现已改为复制元数据／页索引、共享不可变 4KiB 数据页，写入时只 detach 受影响页。不是磁盘 COW；复杂度及实测见下节。
3. 配额统计 payload/链接目标字节和 inode；硬链接不重复计 payload，但目录项另限 4096。BTreeMap/Vec 实际分配与元数据物理大小未计量。
4. 镜像最大 1MiB，解码 payload 最大 8MiB；卷 payload 最大 64MiB 不表示每个合法卷都能保存。4KiB 内容块去重与 RLE 只发生在镜像编码，不是运行时压缩。
5. 普通写入仅内存可见；FD sync 明确 Unsupported。vfs save/seal/disk-create/disk-save显式生成或更新根内受管镜像，并原样报告目录 durability（Windows 可能 Unconfirmed），不假称断电持久。
6. 校验不是加密认证。两份块中一份校验失败则只读加载，两份坏或头/结构坏则拒绝；不能直接取消只读。显式 clone 或导出新镜像是新对象，不是原地 repair。
7. 快照只保存具名对象，打开后已 unlink 的对象随最后租约释放；动态 provider 不允许 snapshot/image，不能把动态节点序列化成普通持久文件。
8. **2026-11-15 修订**：运行态任务登记与精确回收已接；应用/缓存登记、配额及关联回收专项通过；显式块镜像缓存/分配/持久COW/修复、认证密封与冻结overlay已接。透明持久挂载、live overlay与网络FS仍未实现。仍按九层计划推进，不将上述跨层基础记为九层全部完成。

### 历史记录修订

执行身份阶段实际完整回归为 432 passed、严格 Clippy 和默认 build 通过；源码为 118 个 Rust 文件，SHA-256 `5e3873d3abbecdda146bc38636a9fba1e588ce533ab0c25ac68e0d6f3ff419f1`。此前 README/本页写“进行中”未同步，现改判为该历史快照已通过；新 VFS 源码与该指纹不同。

<a id="runtime-cow-2026-11-15"></a>
## 运行态生命周期与共享数据页（2026-11-15）

### 运行态：真实进程链路

- 新 `/run`、`/var/run` 文件及目录必须传入同 DataRoot 能力域、同 UID、仍有效的 TaskScope；无 scope 新建拒绝。Shell 的 mkdir/touch/重定向/owned 复用现有任务 scope，不增加独立回收命令或定时器。
- `OwnedStorageClass::RuntimeState` 使用文件 catalog V4；带 TaskExit 的运行态目录使用 access catalog V5。旧版本 OwnerRequest 运行目录保留原编码和归属，不升级为自动删除对象。文件、目录和任务元数据均有编码往返测试。
- 正常退出释放租约后精确回收；启动检查登记锁的存活证据，回收已死任务的确切对象；活任务保留，未知名称不扫描，绑定被替换或混入未知子项时 deferred。跨类别 rename 拒绝，不能把运行态改名成永久用户数据来绕生命周期。
- 已存在文件的普通 open 是已有能力授权，不要求创建新 scope；创建新文件仍强制 scope。内部卷的 `/mnt/x/run` 按全局路径分类，不能误套宿主 `/run` 生命周期。
- `cargo test --offline --lib --test host_boundary_cli --target-dir target/fs-build runtime_state -- --test-threads=1 --nocapture` 是本批运行态入口。
- 已执行核心 2/2（6.39s）；真实进程 1/1（10.41s）。CLI 测试先验证正常退出，再只终止测试自己启动的 binary，确认运行文件遗留，最后启动新 binary 触发恢复；未知 `/run/unknown`、根外 sentinel 和 fixture.env 字节不变。最新重跑核心 3/3（6.96s），真实进程 1/1（7.24s），含旧 catalog 兼容性测试，均通过。

### 数据页：消除整份 payload 克隆

- `src/filesystem/vfs/data.rs` 提供有界稀疏 4KiB 数据页，零页不分配，事务／快照／克隆通过 Arc 共享不可变页，修改只复制受影响页。元数据和 BTreeMap 页索引仍复制，因此不是 O(1) 全卷快照，也不称零成本。
- resize 缩短会清除尾页残留，重新增长读到零；释放页索引遵守 Arc 引用生命周期，快照／旧引用仍在时不会提前释放对应页。
- 保留 ELARAFS1 的旧字节序列 serde 格式：新编码仍可反序列化为 Vec<u8>，旧镜像可读；没有悄悄改变磁盘格式。镜像编解码仍是全量 checkpoint，不能把内存页 COW 叫作磁盘写时复制。
- `vfs stats` 新增 `allocated_data_bytes`（该卷引用的非零数据页分配量，不含元数据）、`shared_data_pages`（与本卷其他页或其他卷／快照共享的页引用）、`cow_copied_bytes`（成功变更时 detach 的数据页字节数）。跨卷相加会重复计共享页，不能当宿主进程 RSS 或磁盘物理用量。
- 对照测试直接检查 Arc::ptr_eq：克隆共享所有页，改一个字节只打断对应页共享，其他页继续相同；序列化再解码的独立副本作为不共享对照。卷级测试检查 16KiB 四页文件跨页写两字节仅复制 8192 字节，快照原文不变；本轮已实跑通过；包含 20 项 VFS 核心、6 项脚本和 1 项真实进程测试，均为 0 failed。

### 全量失败修订记录

上一批完整回归：449 passed / 6 failed，严格 Clippy 通过；因测试失败默认 build 未执行。根因为原始接口在路径校验之前调用 VFS route，把 InvalidPath 包成 Vfs(InvalidPath)。统一调整 ownership_requires_actor 校验顺序，六项旧测试逐项通过，不改预期或放宽路径门。随后为补旧运行目录兼容性主动停止一次未完成验收批次；该批次只确认 Clippy 通过，未完成测试，不能算完整验收。

### 本批专项结果

- VFS/COW：20 核心 + 6 脚本 + 1 真实进程 = **27 passed / 0 failed**；运行态：3 核心 + 1 真实进程 = **4 passed / 0 failed**；顺序执行批次 exit 0。
- 共享必要性对照、只复制受影响页、尾页清零、镜像字节往返、运行目录旧记录保留、异常进程重启恢复均在本批实跑。
- 修订后的严格 Clippy → 完整 no-fail-fast 测试 → 默认 build 已重新启动；执行期间冻结 Rust 源码并核对前后指纹，结果未返回前仍不标完整验收通过。

<a id="namespace-2026-11-15"></a>
## 命名空间增量（469 项完整回归通过）

- 工作目录用 search-only 租约，不要求目录 read；clone 共享租约，最后释放后才解除 Busy。内部目录使用物理规范路径，删除原 symlink 不改变 cwd。与 POSIX 可重命名 cwd 不同，本实现明确拒绝重命名/删除仍作为 cwd 的目录及祖先。
- 内部挂载可位于 /mnt/NAME 下的新名称；嵌套父目录必须已存在且不经过 symlink。注册时持有父目录租约；子卷存在时父卷不能卸载。解析检查每一级父卷 search 权限，不能绕过私有父目录进入公开子卷。
- 账号目录游标合并底层目录项与直属挂载项，有总条目上限；快照持有其列出的子卷。refresh 成功才更换快照；被删除的旧目录不会附着到同名新目录的挂载项。ls/find/du/glob 共用此目录门。
- 此节历史快照的Host cwd仍为路径语义；当前改动见[Host cwd生命周期](#host-cwd-2026-11-16)，尚未完成新全量验收。卷内 symlink 仍不跨挂载，父卷 snapshot/save 不包含另行挂载的子卷。
- 新测试覆盖：无租约可改名/删除的负对照、克隆最后释放、search-only 目录、symlink cwd、嵌套父权限拒绝/放行、目录快照 Busy、find/glob/CLI 与根外哨兵。

命名空间专项命令：`cargo test --offline --lib --test script_language --test execution_cli --target-dir target/fs-build vfs -- --test-threads=1 --nocapture`。实际 23 核心 + 2 真实进程 + 8 脚本，共 33 passed / 0 failed；编译 39.80s，测试分别 1.22s、16.72s、21.07s。编译出现一次既有 Windows incremental finalize AccessDenied 警告，不是测试失败；没有清缓存或修改宿主权限。随后统一四种挂载入口的命名锁内最终检查/发布，已启动严格 Clippy → 完整回归 → 默认构建及源码指纹复核。

命名空间最终完整结果：严格 Clippy 15.24s；281 核心 + 167 脚本 + 21 其他真实进程/PTY = 469 passed / 0 failed；默认 build 27.16s。129 个 Rust 文件 SHA-256 `c0425d640dedba2b14256f776d52f9cd06aaa3e984b4349cdefdaefd19fe4b85` 前后相同。随后才开始以下默认 provider 改动。

<a id="system-providers-2026-11-15"></a>
## 默认特殊后端（474 项完整回归通过）

- DataRoot 启动检查 /proc、/sys、/dev 的固定能力目录；三处都必须为空。任何既有对象导致 SystemProviderConflict，保留原数据并拒绝启动，不自动认领、删除或隐藏未知对象。
- 默认挂载返回明确 System(Proc)/System(Sys)/System(Dev) 类型，用户卷为 User；vfs mounts 如实展示。系统 provider 不允许 unmount，不能借卸载退回宿主目录。
- /proc/identity 按打开者有效凭据生成，/sys 提供版本和配置上限；不枚举宿主任务。默认 /dev/null、zero、full 只提供受限虚拟字节 IO。
- 设备写只开放已确认的系统设备句柄，包括 guest；不改变全局 permissions::check，不开放系统目录命名、普通创建、替换、chmod、删除。设备打开仍验证 mode/ACL；full 非空写 NoSpace，零长度写成功；sync 不冒充持久化。
- Windows 系统前缀 ASCII 大小写别名统一路由到 provider，不能用 /PROC 绕回宿主 backing。无 actor 的 raw 读拒绝伪造身份；raw /sys 写保持 ReadOnlySystemPath 旧契约。
- 本批新增核心身份/设备/未知对象保留对照、guest 脚本和真实进程测试；完整任务目录尚未接入，不声称 proc 已覆盖完整进程模型。

默认 provider 专项：`cargo test --offline --lib --test script_language --test execution_cli --target-dir target/fs-build system_providers -- --test-threads=1 --nocapture`，3 核心 + 1 CLI + 1 脚本通过；随后 VFS 23 核心 + 2 CLI + 9 脚本以及原 policy 3 项通过。去掉两轮重复执行的一项脚本，共 41 个不同测试全绿。之后补强普通权限门仍拒绝、同名宿主设备文件不变及 /PROC 不读取宿主秘密的对照；已冻结并启动全量 Clippy/test/build，未提前报告最终通过。

默认后端最终验收：严格 Clippy 14.30s；284 核心 + 168 脚本 + 22 真实进程/PTY = **474 passed / 0 failed**；默认 build 22.69s。131 个 Rust 文件 SHA-256 `734fdb66786d0744b96c3defac3ee94d5eb80d9a3d50d25bd222e195a0611f05` 前后相同。

<a id="resources-2026-11-15"></a>
## 应用与缓存资源链（独立资源489项全回归通过，关联增量专项通过）

源码入口：[资源模型](../src/filesystem/resource_model.rs)、[持久资源服务](../src/filesystem/resources.rs)、[命令接口](../src/script/resources.rs)。测试：[核心](../tests/filesystem/resources.rs)、[脚本](../tests/script/resources.rs)、[真实进程](../tests/execution_cli.rs)。

- root 在 `/opt`、`/srv` 下登记 Application，或在 `/var/cache` 下登记 Cache。必须创建全新目录，已有内容不认领；同一资源不能嵌套。ResourceId 取不可复用目录 ID，与目录出生在同一个持久事务提交。AccessCatalog V6、文件 catalog V5 保留旧编码往返，不全量迁移已有数据。
- DeleteCondition::ResourceDelete(ID) 让文件/目录归属于资源，不因发起 shell 的任务退出而删除。逻辑字节和注册对象配额包含根目录；最多64个资源，每资源64MiB逻辑数据、4096对象，既有单次IO/事务1MiB限制不变。
- 创建、目录新增、路径append/replace、open截断、FD write/append/write_at/truncate 在已有跨进程命名锁下检查；先检查额度和状态，再清特权位、写字节。拒绝不留新名字/部分数据；FD按ObjectId+generation验证当前记录，不按旧打开路径重新认领。
- 旧代资源FD即使宿主仍保留打开数据，也不能再写，返回 ResourceDetached；Removing/Evicting 中返回 ResourceInactive。UserData旧FD语义不变。同资源文件/子目录可改名，禁止跨资源移动和资源根改名。
- 卸载先持久进入 Removing，再只遍历登记对象，核验原对象绑定并逐项回收；未知对象、额外内容、替换/无法确认绑定保留并计deferred，登记保留供下次启动恢复。命令遇deferred返回状态1，不冒充卸载成功。
- cache clear 先持久进入 Evicting，回收已登记子对象，完成后回Active且保留原资源ID/根目录；未知cache文件从不自动纳入额度或删除。这是明确登记缓存的生命周期操作，不是全盘扫描清理工具。
- 本节原独立资源配额仅计**已登记payload的逻辑字节**，其489项历史证据不覆盖暂存峰值、catalog/标记、未知对象、宿主分配块及已删除但仍打开的旧代。2026-11-26修订：后续应用Aggregate预算已纳入旧代/归档及候选副本峰值，见[应用聚合配额](#application-quota-2026-11-26)；它仍不是物理磁盘上限或全系统配额。每次资源写仍有界扫描登记对象和读取大小，尚无增量空间账本或性能保证。
- 本节原阶段的Application/Cache/ApplicationData仅是管理员资源记录。2026-11-26就地修订：后续已接应用执行域、安装/更新、[自包含依赖](#dependency-integration-2026-11-26)及[授权压力驱逐](#cache-pressure-2026-11-26)，撤回此处“尚无依赖/执行身份/压力驱逐”的当前状态表述；原独立资源证据不能外推这些后续功能。自有读缓存/写回属于另一层，不能把磁盘缓存生命周期记作页缓存已完成。

首次专项6/7通过；唯一失败是测试把Windows平台名等同于deny-delete共享模式。读取实际打开门确认未要求该模式，实际旧FD存在时也可删除。修订为先确定性进入Removing验证拒绝，再按实际删除结果分别验证Inactive/Detached，仍断言旧字节不变和最终登记清空。额外加入旧代替换、同名再注册ID不复用、宿主替换保留、跨DataRoot并发预算、缓存驱逐重启测试。


### 应用关联位置增量

- 独立资源链最终完整验收：严格Clippy16.36s；295核心 + 171脚本 + 23其他 = **489 passed / 0 failed**；默认build30.59s。136个Rust文件SHA-256 `3aaf424586c0f265546d83b5d4360839e1e4fe16c935fec07f01df757107e513` 前后相同。
- `app cache APP PATH BYTES OBJECTS`、`app data APP PATH BYTES OBJECTS` 将全新缓存或home/root下的新数据目录，在同一创建intent中绑定应用ResourceId；`app locations APP`查询明确位置。ResourceAssociation是Independent/Application(ID)枚举，旧独立记录保持V6字节往返，带关联使用AccessCatalog V7。关系不能重新指向同名新应用，不认领已存在目录。
- `app uninstall`一次策略事务将应用及所有关联位置置Removing，包含尚未完成Evicting的关联缓存。然后先回收子资源；任何子项deferred则父应用保留、全部拒绝新写；重启按组续办，避免重复回收/计数。无关home文件和未关联缓存不受影响。关联位置仍分别计配额，不伪称应用总额度合并限流。
- ApplicationData使用UserData存储类别、ResourceDelete删除条件；普通UserData保持OwnerRequest。裸写和跨资源改名不能跳过登记、额度或生命周期。当前登记/回收仍管理员控制、资源所有者为root，不是普通用户应用沙箱；应用身份、指定`/var/lib/elara/apps`视图、依赖管理和完整包安装仍未完成，不将P4改判全部完成。
- 关联首批验收：15核心、4脚本、1既有真实进程 = **20 passed / 0 failed**。额外加入关联真实进程跨重启、数据裸写/跨边界改名/Windows别名负对照；需下一批实际输出才能计为通过。


<a id="block-store-2026-11-15"></a>
## 自有块存储、缓存与持久COW

入口：[块存储](../src/filesystem/vfs/block_store.rs)、[inode分页](../src/filesystem/vfs/block_volume.rs)、[受管镜像桥](../src/filesystem/block_images.rs)、[测试](../tests/filesystem/block_store.rs)。只操作授权根内受管普通UserData/OwnerRequest文件，不操作裸盘、分区或宿主挂载。

- ELARABK1固定4KiB槽，8..65536槽（32KiB..256MiB）。逻辑键为类别/inode/page，文件页不受其他文件长度改变影响；inode、目录和卷级索引单独分页。清单最大32768条，两代根及其全部引用保留；删除后须等旧代退出才复用槽，允许非连续孔洞分配。
- 写入按数据/清单→sync→另一超级块→sync发布。未变记录逐字节核对后复用；单页数据变化专项验证恰好3×4096字节实际写入（数据、清单、根），不是整镜像rewrite。清单每次整体重写，未宣称B树级增量元数据。
- 缓存预算1..512页，LRU+脏页写回。stats报告命中/未命中、实际读写字节、writebacks、cached/dirty页、allocated/free槽、largest_free_run、generation。槽占用不是宿主文件物理分配块；记录集/解码Tree另占内存，不计为该页缓存预算。
- 两根和清单/数据均SHA-256校验；坏最新根/数据回退为RecoveredReadOnly，所有可选根失效拒绝；共享数据损坏可令两根都失效，COW不是备份。disk-repair仅验证并重发幸存代，不恢复损坏代已丢失的修改。
- 命令：`vfs disk-create MOUNT IMAGE SLOTS CACHE_PAGES`、`disk-save MOUNT IMAGE CACHE_PAGES`、`disk-load IMAGE MOUNT CACHE_PAGES`、`disk-stat IMAGE CACHE_PAGES`、`disk-repair IMAGE CACHE_PAGES`。默认不自动写回；disk-load完整载入内存卷，退出/卸载前未显式保存的修改会丢失。
- create只接受全新路径；容量预检在新对象创建前。未知镜像不认领，不覆盖已有文件；运行中底层IO失败可能保留已登记但未完成的镜像供诊断，不承诺任意IO故障完全无残留。调用期间使用已有跨进程命名锁，受管对象绑定仍验证，写前清虚拟06000。
- 9核心专项全部通过（7.02s），包括碎片复用、容量拒绝、缓存1页、每个写入/同步断点、根与数据损坏、显式修复、稀疏长度/打开孤儿排除、跨重启往返。同批脚本1项和真实进程1项通过；包含容量预检失败不创建空镜像的断言。真实断电、Linux原生、透明持久挂载与外部设备均未验证/实现。

<a id="sealed-images-2026-11-15"></a>
## 认证加密checkpoint

入口：[AEAD封装](../src/filesystem/vfs/sealed.rs)、[密钥与镜像门](../src/filesystem/sealed_images.rs)。使用离线已有ring0.17.14的ChaCha20-Poly1305、系统随机256bit密钥与96bit随机nonce；不是自制密码算法。

- `vfs keygen KEYFILE`仅新建root受管0600密钥文件；`vfs seal MOUNT IMAGE KEYFILE`；`vfs unseal IMAGE MOUNT KEYFILE`。不通过命令文本传密钥，不输出密钥。seal/unseal前核对密钥归属、OwnerRequest、权限和绑定；错误密钥或篡改在加载/挂载前返回Crypto。
- 加密现有ELARAFS1压缩/去重checkpoint，整个信封≤1MiB，随机nonce每次不同；相关缓冲使用Zeroizing。不宣称所有序列化中间副本都已安全擦除，也不抵御恶意宿主/内存读取；密钥和镜像保存在同一根不是离线密钥隔离。
- 此能力不是透明块加密，不支持密码派生、自动轮换、回滚防护或加密网络FS。认证成功仍须验证内部格式；失败不附加挂载、不输出解密明文。
- 1核心+1脚本+1真实进程专项通过；覆盖正确往返、不同nonce、错误密钥、头/nonce/密文/tag篡改和截断、权限拒绝、失败挂载不存在与密钥不出现在输出。真实进程跨重启回读且stdout/stderr/log均不含原始密钥。

<a id="dedup-overlay-2026-11-15"></a>
## 运行时去重与冻结叠加视图

入口：[去重](../src/filesystem/vfs/dedup.rs)、[稀疏页](../src/filesystem/vfs/data.rs)、[叠加合并](../src/filesystem/vfs/overlay.rs)、[核心测试](../tests/filesystem/vfs.rs)、[命令测试](../tests/script/vfs.rs)。本节取代此前“overlay完全未实现”的描述，不取代尚未实现的live overlay承诺。

- `vfs dedup MOUNT`：管理员显式处理一个可写普通卷。SHA256仅分桶，完整4096字节相等才合并Arc引用；无后台任务、无跨卷全局池、无磁盘数据改写。硬链接按inode计一次；尚被FD持有的孤儿仍参与；全零稀疏页不占实体页。
- `DedupStats`区分页引用、前后独特页数、重定向引用数及独特引用字节减少。其他快照仍可能持有原Arc，因此数字不等于实际释放内存、RSS下降或磁盘空间回收。逻辑配额/内容/元数据/时钟不变；后续写入仍按页COW。处理时锁住卷，临时桶和指针集合与实体页数成正比；不是恒定额外内存算法。
- `vfs overlay LOWER UPPER DEST [WHITEOUT...]`：分别冻结两个卷根，upper同名覆盖，目录递归合并，硬链接组保留；whiteout仅隐藏lower。路径须卷内绝对路径，拒绝根、空组件、`..`、反斜杠/冒号/NUL，不跟随symlink。使用upper限额和UID配额，合并后图验证失败不挂载。
- 新视图拥有独立元数据、共享不可变页，修改不写回源卷；源卷后续修改不传入新视图。两个源快照不是联合原子快照；没有长期upper写回、动态whiteout或live overlayfs语义。保存/重载的是flattened tree，只保留合并结果，不保存可变层关系。
- bi6f8lxpj：去重2核心+1脚本、overlay2核心+1脚本，6 passed / 0 failed。去重包含伪造hash桶负对照与真实Arc指针断言、幂等、旧FD、快照COW隔离；overlay包含重载whiteout精确NotFound。随后新增稀疏尾页/硬链接/打开孤儿和密钥准入专项另行验收，不挪用旧结果。

<a id="persistent-snapshot-2026-11-15"></a>
## 快照只读属性持久化

入口：[归档标记与访问状态](../src/filesystem/vfs/archive.rs)、[卷序列化](../src/filesystem/vfs/volume.rs)、[块记录](../src/filesystem/vfs/block_volume.rs)、[实际进程测试](../tests/execution_cli.rs)。

- 旧实现的明确缺口：snapshot只读状态仅存在内存，保存Tree后重载会变可写。b8vrjwupe两个真实进程分别验证checkpoint与块镜像重载后能写入，配置和根外哨兵不变；该对照是缺口证据，不是快照验收通过。
- 新增ELARASN1前缀，只用于显式冻结快照。普通卷沿用原Tree JSON字节；旧无标记档案按普通checkpoint读取，不能推断为冻结快照。未知版本拒绝，旧读取器无法将带标记档案误读为可写Tree。
- checkpoint payload和块镜像卷元数据共用该规则；标记纳入现有校验，密封checkpoint还受AEAD认证。`vfs snapshot`得到的卷经`save/load`、`disk-create/disk-load`、`seal/unseal`保存恢复后保留冻结状态。
- `vfs stats`的access为ReadWrite、FrozenSnapshot、RecoveryReadOnly、FrozenRecoveredReadOnly或VirtualProvider。用户冻结不伪装成损坏恢复；虚拟设备仍只开放原先定义的字节IO，不因状态类型化新增宿主操作。
- 修改冻结内容须显式`vfs clone SNAPSHOT DEST`，副本可写，源保持不变。一个持久快照名字就是调用者选定的根内镜像路径；不同镜像不共享磁盘块，不提供自动快照目录、保留策略或跨进程常驻挂载。管理员仍可按原归属规则显式删除/替换镜像文件，不声称宿主不可变属性。
- basetogdg严格Clippy15.19s通过；27项VFS核心、3项页存储、14项VFS脚本、11次块存储执行、5次provider执行和1项快照双进程均通过，共61次通过、59项不同测试（2项脚本重复执行）。新增快照2核心+1双进程已包含；b20ceb8u0补充块镜像repair冻结守卫，3核心+1双进程通过；两批共60项不同测试通过，严格Clippy16.55s与默认构建28.26s通过，前后源码/Cargo指纹一致。一次Windows incremental finalize AccessDenied仅为编译警告，未修改宿主权限或清缓存。

<a id="cross-mount-links-2026-11-15"></a>
## 跨内部挂载链接

入口：[逐组件解析](../src/filesystem/vfs/resolution.rs)、[账号桥接](../src/filesystem/vfs_bridge.rs)、[命令](../src/script/vfs.rs)。

- 保留`vfs symlink TARGET DEST`的卷根相对语义；新增`vfs symlink-global TARGET DEST`，TARGET必须绝对虚拟路径。GlobalSymlink与旧Symlink在镜像中是不同变体，旧解码器拒绝新变体，不靠字符串前缀猜测链接种类。
- 仅跨内部已注册挂载解析；目标落到Host或目标挂载不存在时返回CrossDevice，不打开Host对象、不跟随宿主链接。目标挂载重新出现后可重新解析，路径链接不是固定卷身份引用。
- 普通读写、FD打开、exec、ACL与cd跟随最终链接；unlink、rename、readlink、lstat、独占创建只解析父目录。跨卷rename和硬链接仍拒绝；普通卷内链接也能经过嵌套内部挂载。全链最多40次链接展开。
- 每个目录先验证search再处理`..`；重新检查展开目标的账号路径门与写类别，不能借/mnt别名写/sys。已访问卷在解析期间保留Arc，最终目标在返回路由中继续被pin。解析和后续单卷操作不是跨卷原子事务，不宣称跨卷一致快照。
- 修订记录：首批脚本遗漏mv的两条durability警告，已改为逐字完整stderr；独占创建的最终单卷门曾错误跟随链接，已修复并覆盖普通悬空/循环/全局链接。bj33xeqvt跨挂载4核心+1真实进程+2脚本通过；含既有VFS/provider/快照共60项不同相关测试通过，严格Clippy与默认构建通过，源码前后指纹一致。b9kqefv0r另覆盖命名、执行权限及资源通道。默认cargo run实跑读写、cd、删链接保留目标、Host拒绝成功，根外哨兵与配置不变。

<a id="proc-task-leases-2026-11-15"></a>
## proc任务租约目录（专项及默认实跑已验收）

入口：[租约只读观察](../src/filesystem/task_status.rs)、[动态目录发布](../src/filesystem/vfs/volume.rs)、[核心测试](../tests/filesystem/system_providers.rs)。

- `/proc/tasks/ID/status`使用不复用的TaskScopeId，不是宿主PID或脚本JobId。字段为`task_scope_id`、`owner_uid`、`lease_state`、`kind: resource-lease`。不读取宿主进程、环境变量、命令行或密钥。
- `LeaseHeld`仅表示协作租约锁被持有，不等于任务Running；`Recoverable`表示正确marker且锁当前可取得；`MissingLease`表示登记存在但marker缺失；`Unconfirmed`表示读取/锁/格式不能确认。只读观察不调用recover_tasks、不清理、不自动认领孤立marker。
- 列表可见登记ID；各任务目录0500、status0400，仅owner/root可读。目录及文件都是内部节点，不在Host的proc目录创建对应文件。任务结束后新查找看不到旧名称；打开status的FD保留打开时字节，已打开目录保留被引用后代，关闭后可回收。
- 默认proc命名空间访问时刷新，登记快照与视图发布处于同一命名锁区间，避免旧快照覆盖新快照；一次最多64个登记，动态树上限4096 inode/1MiB payload。旧打开引用占用预算，耗尽明确拒绝刷新；不是无限缓存。独立显式pseudo proc不自动绑定某个DataRoot的任务登记。
- 这是资源租约视图，不是完整运行任务模型：暂停/恢复/取消/退出码仍由脚本jobs接口管理，尚未投影到proc。首批测试因OsString/String比较编译失败，已修正测试类型；bg2bjzouc严格Clippy与3项核心通过，但真实进程失败：测试误将纯读取脚本当作已有资源租约。已读Context::creation的惰性登记门，改为创建临时对象后观察，并增加纯读取不产生登记的反例。b8h79ru19严格Clippy、76次测试执行（去重64项）、默认构建通过，前后源码指纹一致。默认cargo run两进程实跑成功，生成LeaseHeld视图、会话退出后临时对象回收、重启无租约条目，配置与根外哨兵不变。

- 生命周期细化：独立script::run结束释放本次资源租约；交互shell的嵌套sh可共享外层Context，因此子sh返回后租约仍可见，直到最后持有者结束。默认实跑在子sh返回后观察到`1/`，会话退出并重启后列表为空；不将子sh边界误写为独立租约边界。

### 全量回归异常与复验（2026-11-15）

- bpfe51g21：严格Clippy通过，核心测试326通过/1失败。失败是缓存注册的目录原子发布返回Windows PermissionDenied（os5），包装为AccessCommitPending；并非proc状态或缓存驱逐断言失败。该批后续集成测试和默认构建未执行，该批不能标全量通过；后续完整结果见本节末。
- 同一测试在三个独立新夹具中复验均通过，尚不能稳定复现，根因未确认；没有添加盲重试、复制覆盖回退或修改宿主权限。原失败夹具保留pending intent与精确owner marker，公开目标未出现。
- 新增测试专用BeforeDirectoryPublish注入，覆盖发布被拒后由原持久intent恢复同一资源ID、登记与可写目录。bficeg0h1已完成严格Clippy（8.61s）、该守卫（1.93s）、全目标538项（328核心+181脚本+29其他，0失败）及默认构建（9.32s）。守卫额外先跑1次，不计为第539项。前后源码指纹均为0d60dfca0fbdaeb76de9c0a235570b190e4b5e6225e1c1f0a04703b14e345251。旧520项为历史完整基线；一次全绿不等于已定位先前偶发os5的根因。

<a id="proc-runtime-jobs-2026-11-15"></a>
## proc作用域作业目录（全量及默认实跑通过）

入口：[弱引用观察源](../src/filesystem/runtime_jobs.rs)、[真实作业状态](../src/script/jobs.rs)、[状态与生命周期测试](../tests/filesystem/system_providers.rs)。

- `/proc/jobs/OBSERVATION_ID/status`独立于`/proc/tasks`资源租约。目录ID在同一DataRoot观察域内单调分配，跨JobTable同号`%1`不会覆盖；字段`job_id`仍是所属JobTable的局部ID，不能拿观察ID直接发`kill %ID`。重启后观察域重新建立，不是持久任务ID或宿主PID。
- 状态来自实际作业Control和完成记录：Running、PauseRequested、Stopped、Resuming、Cancelling、Cancelled、Exited(code)、Panicked。Stopped要求全部已登记worker确认暂停；发出暂停请求不等于已经暂停。worker异常展开用退出守卫记录Panicked；不通过持锁租约猜状态。
- legacy `TaskTable` 的前台/后台 `sleep` 使用独立 `AtomicI64` 观察源，发布 `task_id` 与 `TaskExited(i32)`，不抢表锁、不消费 Receiver；身份切换在 `tasks → files` 锁序下退休旧任务记录，ID 不复用。它不是宿主进程观察，也不代表一般前台命令已全部纳入。新增兼容/隔离/容量守卫正在验收，不挪用scoped历史全量。
- root/所属会话UID可读status（目录0500、文件0400），列表只公开观察ID；不输出命令正文、参数、环境变量或私密输出。身份归属使用session_uid，保留既有setuid与共享会话的作业授权语义。
- DataRoot持Weak，不延长JobTable/worker生命周期；每域最多256条活观察登记，死源在登记或读取时移除。scoped作业wait/reap后新路径消失；legacy终态保留有界历史，身份切换或表释放时消失；旧FD保留打开时字节，旧目录引用沿用proc退休引用规则。克隆文件域共享视图；独立DataRoot即使打开同一磁盘根也不假装拥有另一个进程的线程视图。
- 这是只读投影：控制仍由jobs、kill、bg、fg、wait处理；不会读取宿主进程或发送宿主信号。当前接scoped脚本作业与legacy TaskTable计时任务；前台解释器调用现由独立/proc/executions观察，尚非宿主进程目录。没有通过proc写入控制接口。
- bwdwziz7g严格Clippy通过，核心2通过/1失败：同ID状态改变后旧FD错误读到新字节。open已经捕获generated且stat使用快照，read_at的Content::File分支却绕过快照。已修共同读取入口并补定位/分段/clone偏移/EOF/长度守卫；btx1x39ni严格Clippy8.90s、98次执行/83项不同测试及默认构建26.43s通过，前后源码指纹f7afb0d492f77c54dc064763a5635d1566cafe81074c32ab0364ab49706dc558一致。538项完整基线属于本增量之前的源码；blt0r8j6f当前源码全量已通过，详见本节末。
- 修订先前proc租约快照证据边界：旧测试验证退出移除名称后FD保留内容，但未验证同ID状态变化；不能据此前测试声称动态内容更新时快照始终正确。本次失败作为修复前反例保留，不修改Running预期去迁就Panicked。

- 默认cargo run实跑已完成：sleep内部worker确认Stopped，打开/proc/jobs/1/status，取消并wait后列表为空，旧FD仍读出Stopped；配置和根外sentinel不变。输出含既有取消诊断`Error: execution cancelled`，对应主动取消，不声称本次stdout零Error。返回DEFAULT_PROC_JOBS_SNAPSHOT_OK，不读取真实.env、不创建宿主proc文件。

- 完整验收blt0r8j6f：严格Clippy0.47s；all-targets --no-fail-fast共543 passed / 0 failed / 0 ignored（331核心、182脚本、30其他），默认构建0.58s。前后源码指纹均为f7afb0d492f77c54dc064763a5635d1566cafe81074c32ab0364ab49706dc558，FAILURES []、PROC_JOBS_FULL_VALIDATED。完整作业测试模块已包含，不再依赖jobs子串命中数。该结果不等于九层全部完成，也不消除历史偶发Windows os5的未定位根因。

<a id="opened-identity-2026-11-15"></a>
## 已打开对象身份（专项及默认程序通过）

入口：[对象实现](../src/filesystem/objects.rs)、[短时身份探针](../src/filesystem/binding.rs)、[核心守卫](../tests/filesystem/binding.rs)、[FD命令守卫](../tests/script/fd.rs)。

- `fd same LEFT RIGHT`经过真实表和代际门，不重开opened_path。dup同描述为SameObject；独立Host FD使用正/冲突/释放锁对照，读权限或外部锁使结果不确定时返回Unconfirmed，绝不按路径/同字节猜同一对象。内部卷比较volume_id+inode；跨后端DifferentObject。
- bksabmgxl：严格Clippy11.23s、3核心+1脚本新测试、9项binding回归全部通过（10项不同测试），默认构建14.22s。增量编译收尾曾报告Windows os5警告，不称宿主问题已解决。
- bi3vv0v2j默认cargo run实跑：改名保持同一身份，替换后旧新generation不同；unlink后FD仍分别读old/new，stale token拒绝。3次SameObject、2次DifferentObject、DEFAULT_FD_IDENTITY_OK，配置和根外哨兵不变。目录同步PermissionDenied警告原样保留。
- 这不是Host硬链接创建或统一Host inode模型。当前正在接入的长期锁使用独立租约，不复用此payload探针；543项全量属于之前源码。

<a id="host-locks-2026-11-15"></a>
## 受管Host协作锁（V3全目标560项与默认实跑通过）

入口：[持久租约](../src/filesystem/host_locks.rs)、[全通道守卫](../tests/filesystem/host_locks.rs)。

- 以ObjectId+storage_generation登记独立打开；dup共享同一租约。跨DataRoot/进程以namespace锁串行协调，独立OS文件锁只证明租约存活，不占用payload/owner marker，不改宿主ACL。
- 根内私有open.catalog为有界256条、128KiB文本协议。V3按Pending→Held→Retiring登记：先登记未授予的出生，再在最终私有位置创建容器、原子发布owner/payload并链接witness，最后加锁提交Held，不依赖目录rename。Held租约payload/witness是同一OS对象的两个名称；活锁必须两见证均冲突，失活必须通过正/冲突/释放身份对照及精确字节核验才退休。缺失Held、同字节单见证替换不认领、不删除；旧V1/V2非空拒绝自动升级，空catalog保留next升级。没有cron或清理命令。
- 受管FD读/定位读/写/定位写/截断/同步、路径读/追加/替换、执行映像、复制源、块镜像及密钥读取接同一锁门。普通open不读字节，锁冲突由实际IO检查；truncate-open在截断前检查。独占共享与锁分别表达Busy和LockConflict。名称rename/unlink不撤销旧FD；新generation不继承旧generation锁。
- 代价修订：原实现每次namespace扫描全部租约，实测0/16/64活租约下每次cat约20.066/46.188/127.868ms。现改为All/One/Io/Open显式扫描选择：IO读取权威catalog并只探测自身/相关冲突，Drop仅自身，启动及容量满时全量；无mtime缓存或进程内授权替代。新版默认程序0/16/64活租约实测15.850/27.578/17.218ms每次cat（每组20次，存在波动，不作延迟保证）；登记/锁变化/退休仍有原子文本发布及同步成本。不是OS级安全沙箱，不宣称真实断电/Linux验证完成。
- bgoyk0v0a：严格Clippy16.77s；6项Host锁核心279.49s（含256租约耗尽）、真实双进程1项10.72s、既有owned_open10项68.08s、身份比较4项均通过，共21项不同测试；默认build33.29s。前后源码指纹0f1748643cff3aa61430997649fd3f0855d9be5cfe01f19433d620e0dcdb769f一致，HOST_LOCKS_RECOVERY_TARGETED_OK。该批属于V1历史实现，后续发现同字节替换缺陷，不能据此声称完整替换保护；全目标批次已停止，不据此把第二层标完成。
- 真实进程守卫：第二进程的路径读、追加、FD读精确LockConflict；只终止夹具内第一子进程后，后续进程恢复登记、独占打开并成功写入。配置/根外哨兵保持不变，正常释放后无lease残留；这是进程终止恢复，不是真实断电。

- 默认cargo run批次bvxdm9m8u已读：DEFAULT_HOST_LOCKS_OK；4次预期LockConflict、1次预期Busy，dup在原FD关闭后仍持锁，unlock后读到original，独占描述写后读到changed!；SameObject探针不受长期锁影响。退出后无open-*.lease，配置和根外sentinel不变；目录durability PermissionDenied警告保留。

### 租约身份缺陷与性能修订

- bcvncva4s真实反例：持锁进程仍活着，将原lease移走，在原路径写同字节新文件，另一进程读到protected，替代物还被误删。原因是V1仅验证内容与当前路径锁，不证明仍是原来的锁对象。之前的未知内容测试不覆盖此情况；已就地收紧上方结论。原全量b1dhcqs7l已停止，不能报通过。
- V2修复bxurhhexy：严格Clippy14.93s，同字节替换payload/witness（活/死两态）、Pending/Retiring及未知/缺失恢复3核心通过，真实双进程1项通过18.22s，默认build25.18s；HOST_LEASE_WITNESSES_VALIDATED。双见证不能抵抗能重写整套私有协议的恶意宿主管理员，不外推OS级防护。
- 后续按冲突恢复新增结构性对照：共享锁不会阻止读取，因此其损坏见证不应导致无关全域扫描；同对象写入、自身解锁和显式启动恢复仍必须检查并fail-closed。新增V1升级/容器暂存/退休部分删除测试，由bgst48bl7单独验收，不能挪用上一批计数。

- bgst48bl7：Clippy24.04s通过，11核心10通过/1失败；容量组在新租约容器目录rename处os5，未进入容量断言，后续CLI/默认build未执行。bxpwq97gb独立同门再次失败，不把它解释成容量阈值问题，不靠重复跑到绿。V3从协议上取消该目录移动依赖，保留一般目录rename故障未定位事实。
- V3的Pending从未授予FD，允许逐步恢复空容器/精确owner/owner+payload/完整pair；存在文件必须逐项验证，非空时必须有owner，witness不能单独存在。Held必须完整，Retiring允许已验证退休后部分删除。所有文件暂存仍经/tmp原子发布；五个出生边界的确定性PermissionDenied故障守卫检查原payload未截断、next不回退及重启恢复。basmt6xhc已通过独立验收，详见下条。

- basmt6xhc当前V3验收：严格Clippy23.81s；Host锁12核心291.64s、真实双进程1项11.59s、recovery命中16项28.66s全部通过（2项重复，共27项不同测试），默认build23.64s。前后源码指纹8ea268dcbe63cadfccd55a705332cb038bcb2bed6e3bec21a0460371e60693ae一致，HOST_LOCK_BIRTH_AND_SELECTIVE_RECOVERY_OK。容量断言未改；出生五边界、部分退休、未知内容/同字节替换、独占共享、全IO门及按冲突扫描对照均包含。V3默认程序成本/替换对照bax5kv2dh已通过；完整回归buutghn5h已通过，见下述冻结证据。

- bax5kv2dh实际默认程序：0/16/64活租约20次cat分别15.850/27.578/17.218ms每命令，exit0、ERRORS=[]，正常退出无lease残留。64组比旧127.868ms下降约86.5%；16组高于64组，不据单次测量承诺稳定延迟，也不把压力测试总时长当单次IO成本。
- V3默认双进程同字节替换对照：payload、witness分别替换，持锁进程仍活；第二进程均exit2并拒绝启动，未读出protected；catalog、替代物和移走原见证保留，配置/根外sentinel不变。DEFAULT_HOST_V3_COST_AND_IDENTITY_OK。这是相关身份门的实测，仍不抵抗整个私有协议被宿主管理员重写。

- V3完整验收buutghn5h：严格Clippy0.37s；全目标560 passed / 0 failed / 0 ignored（核心346项883.86s，脚本183项375.62s，其他31项），默认build0.53s。SOURCE_BEFORE与SOURCE_AFTER均为8ea268dcbe63cadfccd55a705332cb038bcb2bed6e3bec21a0460371e60693ae；FAILURES []、HOST_LOCK_V3_FULL_VALIDATED、exit0。该冻结证据不代表Host硬链接/符号链接/覆盖rename或九层整体完成。

<a id="host-hardlinks-2026-11-15"></a>
## Host受管普通文件目录项与硬链接（27项专项及573项全量通过）

- 名称表只存path→ObjectId；OwnedInode保存唯一owner/mode/代际/生命周期，OwnedFileInfo仅查询投影，不是另一个授权来源。V1–V5单名称记录保持规范字节往返；多名称使用V6单份inode和名称表，拒绝悬空引用、孤儿、非法ID及不规范编码。
- 命令入口沿用`vfs link SOURCE DEST`。已接同Host受管普通文件；未知归属不认领，创建目标不覆盖，只允许对象所有者或虚拟root扩展名称。源与目标必须同存储类别、同资源域；跨Host/内部卷仍CrossDevice。
- 普通FD写入共享payload；atomic replace按既有旧FD保留旧代契约，将该对象全部登记名称切到新代，不仅替换一个别名。协作调用者由namespace事务隔离；不承诺外部宿主原始观察者看到多名称同时变化。
- 所有别名共享ACL、特权清位、锁和独占打开门；资源字节/对象按inode计一次，名称表仍限4096。删除最后名称才回收私有payload及ACL；旧FD能力不因unlink撤销。
- 模型首步严格Clippy及4项契约已通过。Host入口缺失负对照b9en8dbdm为0通过/3失败，均在hardlink_as返回CrossDevice；后续V6、完整名称事务及Host分派已接，专项bo86al6be严格Clippy12.69s、4项模型0.01s、3项端到端12.35s全通过，HOST_HARDLINKS_INITIAL_VALIDATED。此前560项是修改前冻结证据，不能覆盖本节。

- 扩展批次bfwirr81z：link三阶段、replace五阶段（含一新一旧名称混合）恢复、陌生目标保留、共享ACL清位/目录rename/TaskExit、授权/跨后端、V6畸形图及真实双进程测试已通过。严格Clippy9.36s；7项核心38.15s、真实双进程1项9.98s、ownership19项18.60s（含5模型），共27项不同测试；默认build36.21s。前后源码指纹0a5ae20814ccfffc24d9b9826253d41e6a293f3333c7c68f2530df486b26a5d9一致，HOST_HARDLINKS_RECOVERY_VALIDATED、exit0。全目标b678239dm已通过573项，详见下述冻结证据；默认程序独立实跑bjwctj7sv已通过。Host目录元数据仍在既有AccessCatalog，不将普通文件inode拆分称为目录/符号链接统一完成。

- 默认程序bjwctj7sv：target/debug/elara-host.exe在全新显式fixture.env根启动两次，均exit0。第一进程输出SameObject、OLD=original、NEW=changed!；重启后删除/改名/最后unlink，旧FD仍输出UNLINKED=changed!。直接检查V6中两个名称引用同一ID，关闭后无租约残留，fixture.env和根外sentinel逐字不变；DEFAULT_HOST_HARDLINKS_ROUNDTRIP_OK。保留Warning: committed; directory durability unconfirmed: PermissionDenied，不将其表述为已确认宿主目录同步或断电持久性。

- 完整冻结验收b678239dm：严格Clippy0.27s；all-targets --no-fail-fast共573 passed / 0 failed / 0 ignored（358核心858.76s、183脚本369.22s、32其他），默认build0.50s。SOURCE_BEFORE、SOURCE_AFTER与完成后重新计算的当前源码指纹均为0a5ae20814ccfffc24d9b9826253d41e6a293f3333c7c68f2530df486b26a5d9；FAILURES []、HOST_HARDLINKS_FULL_VALIDATED、exit0。目录inode统一、Host符号链接、Host覆盖rename及九层其余缺项未被本验收宣布完成。

<a id="host-symlinks-2026-11-15"></a>
## Host虚拟符号链接与目录共用模型（15项专项及默认程序实跑通过）

- 修订：此前“Host目录统一模型未接”已被共用InodeTable迁移取代。文件与目录仍有不同ID域和持久catalog；目录只允许一个名称，不将其描述为全部对象持久协议合并。byxaq1hn2严格Clippy及35项相关测试通过，旧目录JSON字节兼容。
- Host链接是V7 inode的typed Symlink与字面target，物理载体仍为虚拟根内普通文件；不创建或放行宿主原生symlink/reparse point。普通单名V1–V5、多名V6字节兼容；V7可规范往返，链接不允许硬链接别名。
- 读、写、FD、执行捕获、ACL与目录路径使用同一namespace锁内逐段解析。rename/unlink/readlink/stat不跟随最终名称，目录父路径仍解析；Exclusive open不跟随最终链接。相对target以链接所在目录为基准，绝对target以虚拟根为基准；dot在展开过程中处理，预算40次。本节历史版本Host与内部挂载之间仍CrossDevice；后续跨后端增量见[共享解析与统一元数据](#cross-backend-2026-11-16)，不把后续能力追记为本节旧验收结果。
- 目录观察区分Symlink与BlockedLink；固定目录游标刷新在自身根能力持锁期间核验普通载体与私有payload身份，不凭相同字节或路径认领链接。镜像及密钥直读也在既有锁内解析并重验资源、策略与协作锁。
- 已实测：原未实现版本3项均在Vfs(Unsupported)处红；接入后首轮3项通过15.56s。扩展批次严格Clippy通过、7项6通过/1失败，失败为初次目录投影拿原根guard验证克隆根导致InvalidRoot，现已按实际guard门修复，未放松根身份检查。
- bbrk9hop5最终验收：严格Clippy10.78s，8项Host行为78.60s、真实双进程1项12.31s、6项编码契约0.01s全部通过，默认build34.50s；前后源码指纹2115a79cd1bbcb8521d0c54f58b92b98bf17b64f5c2caa23cffc2e052347c86a一致，HOST_SYMLINKS_RECOVERY_VALIDATED、exit0。编译增量目录曾报PermissionDenied/os5警告但编译成功，不隐去该环境问题。
- bc4fpwdgz默认程序独立实跑：两次启动均exit0，OLD=old/NEW=new、TARGET=dir/data、RESTART=new、SURVIVES=new、LINK_EXEC_OK成立；目录链接cwd显示/root/d，配置和根外sentinel不变，链接载体不是原生symlink。DEFAULT_HOST_SYMLINKS_ROUNDTRIP_OK；directory durability PermissionDenied仍明确报告，不声称真实断电持久性。
- bi5fvsqhd完整回归通过586项（370核心905.26s、183脚本368.79s、33其他），0失败/0忽略；Clippy0.43s、默认build0.55s。前后及完成后重算源码指纹均为2115a79cd1bbcb8521d0c54f58b92b98bf17b64f5c2caa23cffc2e052347c86a，FAILURES []、HOST_SYMLINKS_FULL_VALIDATED。解除冻结进入Host覆盖rename；该586项基线不覆盖后续源码。

<a id="host-rename-2026-11-15"></a>
## Host覆盖rename（37项相关测试及真实双进程通过）

- `vfs rename SOURCE DEST` 接入受管Host文件、虚拟符号链接与目录；普通 `mv` 仍不覆盖。最终名称不跟随链接，父路径解析；源/目标同inode为经验证的no-op。未知目标、不同对象类型、非空目标目录、目录自包含、跨后端、跨存储类别或资源域仍拒绝。
- 文件用V3双对象intent精确描述源对象移名与受害对象失去一个名称，禁止附带修改第三对象/元数据/计数器。单次宿主文件rename后提交catalog；只有受害对象最后名称消失才退休payload/ACL。双方其余硬链接和已打开旧目标FD保留，不拼接独立unlink事务。
- 目录使用显式RenameReplace联合事务：先将有身份见证的空目标移入私有retired位置，再移动整个源子树，提交文件与目录catalog，最后回收退役目标。协作观察受namespace锁及恢复门隔离；不承诺外部原始宿主观察不到中间空名，也不是已证明的断电原子性。操作不修改宿主权限、挂载、磁盘或实际数据根。
- 负对照：文件2项在CrossDevice处失败；目录1项在LegacyOwnershipUnknown处失败。首轮严格Clippy13.68s、7项通过37.16s，覆盖两侧别名/旧FD、no-op/链接、四点文件恢复、同字节未知目标、sticky/资源/跨后端拒绝、V3精确图验证及目录基本覆盖。
- bg2maq4wl完整输出已核实：严格Clippy9.43s；覆盖rename9核心55.22s、真实CLI双进程1项11.66s、access兼容27项111.78s全部通过，共37项不同测试；默认build21.14s。目录退休间隙/双catalog四点恢复及陌生目录保留均包含在内。前后及完成后源码指纹3e9bef2975a244bbe7f9eeb242961154b6f024bcc146142ce372074fbd93154d一致，HOST_RENAME_RECOVERY_VALIDATED、exit0。
- 随后仅更新程序help的Host link/symlink/rename说明，再冻结源码启动b4oqm7h1i：严格Clippy→默认build→默认程序独立双进程实跑→all-targets完整回归。该批已完成：596 passed / 0 failed / 0 ignored（379核心、183脚本、34其他），Clippy10.71s、默认build9.48s；默认双进程验证NEW=new、OLD_FD=old、OLD_ALIAS=old、TREE=payload及重启数据保持。前后/完成后指纹f4a7aa564bf50fa72f9976a9ff50414a55efddeb1683e6ffc57f09184d1e1d46一致；HOST_RENAME_FULL_VALIDATED。后续legacy任务观察改动不由此基线覆盖。


<a id="proc-foreground-2026-11-15"></a>
## legacy任务与一般前台执行观察（专项通过，全量测试通过但冻结失败）

入口：[legacy任务表](../src/tasks.rs)、[前台观察源](../src/filesystem/runtime_executions.rs)、[解释器入口](../src/script/runtime.rs)、[真实进程守卫](../tests/execution_cli.rs)。

- `/proc/jobs`新增`kind: legacy-task`，局部编号为`task_id`，终态为`TaskExited(i32)`。proc直接读独立原子状态，不拿TaskTable锁、不抢完成Receiver；scoped作业仍用job_id及原有控制状态。公开观察ID不等于这两种局部ID。
- 计时任务在开始前登记Running；结束/异常Drop更新状态。成功与Failure(0)内部编码分离，保留旧API枚举语义。历史有界；身份切换与会话结束退休旧记录并通过取消通道唤醒长计时线程，不让反复切换累积3600秒线程；编号checked_add拒绝耗尽，不回绕复用。独立前台计时保留1席，不与后台capacity抢同一槽；这不是完整QoS调度器。
- `/proc/executions/ID/status`是当前活跃前台解释器调用。普通交互Program与独立脚本共用execute_entry；同步sh/source/exec沿用当前调用，scoped后台不重复注册。显示execution_id、owner_uid（session_uid）、Running、foreground-execution；不泄露命令/参数/环境，不查询宿主PID。认证/UI会话控制不是解释器调用，不伪造对应执行记录。
- 前台观察有独立32项容量，后台256条作业满额不占此池。登记失败在执行副作用之前返回status2/steps0；正常完成、错误和Rust展开均释放强引用。这里不留退出历史；旧status FD仍是打开时快照。下一次读刷新移除死行，目录权限0500/status0400，owner/root可读。
- 三类proc动态目录用stride8的互斥inode对，避免新执行ID与资源租约/作业ID碰撞。克隆文件域共享观察，独立DataRoot/重启不共享进程内执行状态；只在内部卷发布，不生成宿主proc文件。
- legacy专项b6exoev2b：严格Clippy15.37s；9任务核心、3观察核心、1真实双进程、2脚本及整个16项job_tests通过（去重29项）。前台缺失对照bz66mg4ku因NotFound失败；首轮b3sgl4x3c严格Clippy16.44s及1脚本1.45s通过。扩展bzld09lwe严格Clippy7.35s；前台2核心、1真实双进程、2脚本通过，全部provider13项与全部job_tests18项通过，去重32项。默认程序独立实跑成功（DEFAULT_RUNTIME_OBSERVATIONS_OK）；brxnlaiyq全目标611 passed / 0 failed / 0 ignored（388核心、187脚本、36其他），但末尾前后源码原始字节指纹不一致，最终exit1，冻结验收失败。期间切分支重写文件，不能据此升级完整冻结基线；复验bpddn18zb为继续开发主动停止，本次Host cwd增量后重新冻结。

<a id="host-cwd-2026-11-16"></a>
## Host当前目录生命周期（620项全目标冻结回归及默认实跑通过）

入口：[Host锚点](../src/filesystem/host_cwd.rs)、[租约协议](../src/filesystem/host_locks.rs)、[事务命名门](../src/filesystem/access.rs)、[核心守卫](../tests/filesystem/access.rs)、[脚本守卫](../tests/script/vfs.rs)、[真实双进程](../tests/execution_cli.rs)。

- 受管目录按search-only授权，固定目录ID、已开marker和跨进程租约；clone共享同一租约，最后引用释放后才可删除或重命名。与内部卷一致，活跃cwd阻止自身/祖先改名、删除与覆盖，不承诺目录移动后仍按旧文本路径继续访问。
- 在命名空间锁内比较候选事务的名称→ID，统一覆盖一般目录操作、TaskExit及资源回收。Busy在发布access.pending之前返回，不留下等待当前进程自行释放的pending死锁。
- open.catalog V4区分File/Directory ID域，复用原双见证和Pending→Held→Retiring恢复；旧V3文件记录仍可读，旧实现不识别V4应拒绝，不能无条件降级。原文件payload锁不作cwd长期锁。目录和文件共用256项登记上限，满额明确失败。
- Protected分支只用于既有不可删除/改名的布局目录；未知普通Host目录明确LegacyOwnershipUnknown，不接管、不伪造身份。该分支没有额外cwd租约持久写入；受管分支承担原租约登记/退休IO成本。
- 解释器每次进入pipeline时复验同路径锚的身份与search权限，防止旧快路径把权限撤销或不同marker当作原目录。此保护依赖协作协议，不抵抗宿主管理员整体篡改私有catalog/移植marker，不是宿主OS沙箱。
- 负对照bxvz4qf6r：1项失败，独立DataRoot删除被钉住目录没有返回Busy。扩展专项bhdw4870r已通过：Clippy19.15s，4核心24.26s、1真实双进程9.88s、1脚本5.41s、12项旧Host锁267.46s，共18项。随后补V3活跃租约升级、TaskExit延期回收及共享满额守卫，并将后代检查收敛为一次相关集合扫描；收口专项bzxqr3r9c通过：Clippy7.41s，6核心27.88s、1真实双进程10.46s、1脚本6.42s、1共享容量470.64s，共9项，0 failed/0 ignored。全量bqnmhrxmt：默认build40.38s及默认两进程占用/释放/重启实跑通过；618 passed / 1 failed，唯一失败为tilde语法测试以宿主API创建未知目录而被新cwd门拒绝。修改前指纹与启动一致；修订夹具为受管创建，原stdout断言保留并增强status/stderr，新增未知目录拒绝且不接管守卫。复验b5laf7dv6已通过，见下方独立验收记录；保留本次失败和夹具修订依据。

- 最终冻结复验b5laf7dv6：严格Clippy1.48s；全部glob专项8项11.29s；all-targets共620 passed / 0 failed / 0 ignored（394核心938.66s、189脚本374.18s、37其他）。前后166个src/tests/Cargo文件指纹均为e516688bb017b442b89b09ec893a6744a6c486f2a9abc37ecb1b9b5aba425fd4，FAILURES []、HOST_CWD_FINAL_ALL_TARGETS_VALIDATED、exit0。默认程序双进程已在bqnmhrxmt验证相同生产代码，输出DEFAULT_HOST_CWD_VALIDATED；后续仅修订测试。此620项为当前完整冻结基线，不代表跨后端链接、live overlay、网络FS或其余九层缺项已完成。Windows目录同步PermissionDenied与Linux/真实断电验证缺口仍保留。

<a id="cross-backend-2026-11-16"></a>
## 跨后端解析与统一元数据（627项全目标冻结回归及默认实跑通过）

入口：[共享逐段解析](../src/filesystem/namespace_resolution.rs)、[Host解析门](../src/filesystem/host_symlinks.rs)、[统一元数据](../src/filesystem/metadata.rs)、[行为守卫](../tests/filesystem/host_symlinks.rs)、[元数据守卫](../tests/filesystem/metadata.rs)、[真实进程重启](../tests/execution_cli.rs)。

- DataRoot门面现在共用逐段walker；Host虚拟链接和内部全局链接可双向跳转，整个解析共享40次预算。普通内部链接仍以卷根解释绝对目标，不通过`..`越过卷根；Host绝对目标以虚拟根解释。dot先检查当前目录/搜索权限再归约，禁止file/../x或denied/../x绕过。
- 原始Host路径及落到Host的跨卷别名，均在真正读写/改名的namespace guard内重新解析、复验身份；先前分派观察不授予修改权限。纯Registry没有Host能力，仍拒绝Host目标，不偷偷打开宿主路径。挂载对象在本次walk期间保持引用，目标卷由返回Route持有。
- 最终名称nofollow语义保留：unlink/readlink/rename/Exclusive create操作链接本身，普通读写与cwd跟随。hardlink/rename使用解析后的同卷路径，Host分支再走原事务；不同卷或Host↔卷拒绝CrossDevice，绝不复制删除。
- proc任务刷新改为接收已有guard，避免共享walker下递归获取命名锁；jobs/executions仍使用原观察源。内置系统写策略与身份搜索门保持，跨后端不授予额外权限、不放行宿主原生链接。
- `vfs inode PATH`返回InodeMetadata：身份为HostFile(ObjectId)、HostDirectory(ID)、Virtual(filesystem,inode)、ProtectedLayout或Unknown。Host数字ID仅在同一数据根协议内可比，不是OS inode、不是跨数据根全局ID；Unknown/ProtectedLayout不是对象相同的证据。
- 元数据权限为Managed(owner,mode)、ProtectedLayout或Unknown；名称计数Known仅统计登记的公开名称，不把payload/marker私有硬链接计入。Host时间为真实Timestamp/Unavailable，内部时间为Logical mutation ticks；不伪造宿主uid、nlink或统一wall-clock。Host元数据投影复用原stat身份/未知别名门，在同一guard内完成，不接管未知对象。
- 证据：b9zr1i6iw旧实现两项行为负对照失败；接入后b4866h4zy严格Clippy与两项跨后端测试通过，脚本1通过/1失败（系统写拒绝错误类型变更，已恢复原Denied映射，未降低断言）。bvnhnf390的Host inode负对照在Unsupported处失败。扩展专项bhugbemf1通过：严格Clippy14.72s；cross_backend核心4项22.13s（含原跨后端硬链接拒绝测试）、真实CLI重启1项9.92s、统一inode3项4.41s、跨挂载脚本2项5.46s、原Host链接8项63.32s、系统provider13项8.22s，共31项，0失败，CROSS_BACKEND_METADATA_TARGETED_OK、exit0。Windows incremental finalize os5警告仍保留。b2simxdmq已启动默认构建、默认程序两进程和all-targets前后源码指纹冻结验收，完整结果为626通过/1失败，167文件前后指纹一致；唯一失败为旧真实进程测试仍期待未挂载目标CrossDevice，新行为为NotFound，后续挂载读写正常。已修订该历史预期，保留错误数量和精确数据断言并增加无Host影子目录检查；生产代码未改，复验前不升级620项完整基线。
- 本节验收时未完成文件/目录持久catalog迁移；后续实现与证据见[联合账本](#joint-catalog-2026-11-16)。跨数据根持久统一身份协议仍未完成，不宣称原第2项全部完成。设备写例外仍仅限既有内置dev入口，不将路径链接当作新增设备写授权。其余应用隔离、自动缓存驱逐、透明写回、空间总账、共享磁盘快照、live overlay、透明块加密/全局去重和网络FS继续在原计划内。

- 最终复验bjlbvnect：Clippy1.55s、修订的真实重启守卫1项4.23s；all-targets627 passed / 0 failed / 0 ignored（400核心1079.86s、189脚本387.37s、38其他），前后167文件指纹f8649b1e812880ec47aff4177cd8b56e8867dff6727949d15de9f7bbc6e5384d一致，FAILURES []、CROSS_BACKEND_FINAL_FULL_VALIDATED、exit0。默认程序在b2simxdmq已验证相同生产代码双进程往返，DEFAULT_CROSS_BACKEND_VALIDATED；只修测试预期后全量复验通过，保留历史626/1失败。目录同步PermissionDenied和incremental os5警告未宣称解决。

<a id="joint-catalog-2026-11-16"></a>
## Host持久联合账本（专项通过，最新完整回归645通过/3失败）

入口：[迁移与联合发布](../src/filesystem/namespace_catalog.rs)、[文件账本门](../src/filesystem/ownership.rs)、[权限事务](../src/filesystem/access.rs)、[核心守卫](../tests/filesystem/namespace_catalog.rs)、[真实双进程](../tests/execution_cli.rs)。

- root执行`vfs catalog-upgrade`，在原跨进程命名锁内恢复旧pending后迁移。返回`CatalogUpgrade::Migrated`或`AlreadyCurrent`，都携带`DirectoryDurability::Synced/Unconfirmed`，CLI直接打印；不能把原子可见当作断电耐久。V1保持兼容读取，不自动接管未知文件；V2以`namespace.catalog`为文件/目录/ACL/资源/任务信息的单一持久权威。`store.owner`升级为`ELARA_OWNERSHIP_STORE_V2`，旧版本按原V1门拒绝继续操作；不支持手工改回marker降级。
- 迁移日志保留旧文件、权限账本的原始字节，并明确区分权限账本缺失与存在。联合封套按有界长度前缀保存两个规范分量；文件、权限各400KiB，联合与迁移日志都受1MiB上限。新内容由旧内容确定性派生，不把同一快照重复存两遍导致有效容量减半。原revision、文件ID、目录ID和策略不重编号；身份仍带File/Directory域，不是跨数据根全局ID。
- 发布次序为迁移日志→联合账本→V2 marker→精确退休旧文件账本→精确退休旧权限账本→移除迁移日志。已发布且字节匹配的联合账本可复用；切换前必须存在全部原有文件，切换后允许已完成的退休步骤。每次先验证所有残留旧文件，再删除任何一个；未知marker、未知账本、篡改和不匹配状态保留并拒绝，不覆盖、不吞IO错误。缺失的V2主账本不能回退重建V1。
- 文件创建/替换、覆盖rename、目录联合事务、policy和初始化全部通过显式`CatalogComponent`发布门；通用协议发布函数不按文件名截流。旧AfterFiles/AfterCatalog检查点保留，未完成事务仍需日志恢复，不能把“单文件权威”误称为所有公共名称与策略一次物理写入。普通命名门和直接启动恢复门都先恢复迁移。
- 升级不关闭或撤销活跃FD、cwd、任务lease。其独立open.catalog、任务锁和对象payload继续由原协议管理；不是把所有协议文件打成一个大文件。旧进程按V1 marker门拒绝新操作；升级不替宿主撤销既有OS文件句柄。
- 证据：命令缺失负对照bxeneuuat失败；接线后b2jt0btlu编译27.94s成功，但原测试把两次cat输出拼接，受到既有rename目录同步PermissionDenied告警干扰。改为两次独立读取标记并断言最终文件原始字节，保留无Error与告警。bdrk5cp13在新测试缺少文件内容参数处编译失败，已补实参。bk972ecpj专项12核心90.04s及真实双进程1项10.75s全部通过（编译81s），包括V1～V7往返、迁移五断点、篡改拒绝、旧pending/V2事务恢复、活跃FD/cwd及同号跨域。扩展b2bod3kbp已验证：摘除直接恢复门后1项按预期失败（NotFound，1.32s），finally恢复源码原字节；严格Clippy23.66s通过，16项核心130.51s、1项真实CLI重启9.83s通过，JOINT_CATALOG_TARGETED_VALIDATED、exit0。16项核心含1个子进程入口；父测试分别在五个发布阶段骤退子进程并从独立DataRoot恢复。容量拒绝及V2缺账本无回退守卫通过。bthoxixep实测Clippy0.63s、默认build25.54s、默认程序双进程DEFAULT_JOINT_CATALOG_VALIDATED通过；all-targets在416核心、2 default_acl_cli、22 execution_cli和4 fd_cli通过后，于既有fd_cli取消+清理小于2秒断言失败，后续目标未运行。169文件前后指纹394feb920cc7a7059cdf9f1eff4675f4a89151039615960ab4778e1cfcd436e0一致。原测试隔离复验bjo6qmpit通过（7.43s），不据此抹去全量失败；只补实际elapsed诊断，2秒阈值及清理断言不变，后续并发矩阵及归因修订见下文。完整冻结基线暂仍627项。
- 边界：这是同一虚拟根内Host协议升级，不提供跨根全局身份、不迁移内部卷镜像格式，不是完整应用隔离或宿主OS沙箱。只写测试/配置指定虚拟根，不改宿主磁盘、挂载、账号或权限。Windows目录同步PermissionDenied、Linux原生及真实断电验证缺口仍保留；进程中断恢复不等于断电耐久。

- 取消清理性能修订记录：默认并发3轮稳定失败（2.164/2.610/2.139s）；上一提交同机2轮通过（1.795/1.613s），临时对照后当前源码原字节恢复。合并marker读取后仍有2轮超时（2.103/2.147/1.935s），未降低2秒阈值。现将同锁migration/access/owner恢复合并为一次目录验证，保持检查顺序与失败保留，后续复验见下文；该读取优化不能单独解释或消除全部时限失败。

- 取消测试准备门修订的实证：分段计时显示等待命名锁仅约1.8ms，持久回收/退休约645/931ms；不能把所有延迟归为目录重复打开。原测试用宿主exists观察公共名字，三轮均实测此时owner pending仍存在。改为经程序自身读取确认提交，再计时TERM+wait+完整清理，保留原2秒门；三轮1.433/1.608/1.445s全部满足，证明未完成创建曾污染取消计时。该批第一轮另一个进程恢复测试初始化遇Error但旧断言未输出文本，后两轮全过；已补错误诊断并复验，不把该独立失败标为已定位。

- 最新FD复验bk4og0k97：三轮均5 passed / 0 failed，取消+完整清理1.799/1.535/1.438s，原2秒门保留，准备同步前owner_pending三轮均true。独立初始化错误未再复现，保留历史记录而不宣称已根治。随后完成的bes6zemrr完整冻结结果见下一条，不用本批三轮结果替代全量结果。

- 最新完整冻结bes6zemrr：Clippy9.64s、默认程序双进程DEFAULT_JOINT_CATALOG_FINAL_VALIDATED通过；all-targets --no-fail-fast共640 passed / 4 failed（416核心，186/189脚本，38/39其余）。169文件前后指纹d30d12f6835c8139473487bac444c10225054f806bb9d8c5f34e0323c892b569一致，耗时1224.86s。失败为FD取消清理2.0775208s及三个脚本作业时限守卫；准备信号修订和读取去重不足以保证完整负载下通过。保留原2秒门及默认并发。后续b8stugzd2完成上一提交完整脚本/FD目标两轮对照：FD两轮均5/5通过（1.4631957s、1.8053931s），脚本两轮均186/189，同三个时限守卫失败；原工作区按字节恢复。因此三个脚本时限失败在旧版当前环境也可复现，不能全部归为联合账本新增回归；当前FD负载下偶发超时仍未收口。未提交、未推送，不升级627项历史完整通过基线。


### 持久发布固定标记复用（专项通过，完整回归645通过/3失败）

入口：[事务发布](../src/filesystem/transaction.rs)、[恢复](../src/filesystem/recovery.rs)、[守卫](../tests/filesystem/transaction.rs)。

- 分段插桩bgwckkxx0：18项作业专项15通过/3时限失败；归属标记创建、写入、同步约56–644ms/次，数据同步另有成本。插桩已原字节恢复；这不是正式吞吐基准，不宣称所有耗时都来自标记。
- 事务私有目录增加不可变`replace.owner`。首次先在普通stage写入并`sync_all`，再用硬链接发布完整种子；后续逐次核验普通文件类型及精确字节，以硬链接建立`transaction.owner`。不跨锁缓存、不共享可变payload、不减少数据文件同步，也不改变目标原子发布协议。
- `MarkerPublication`显式区分`Seeded`、`Shared`、`Independent { link_error }`。链接不可用时独立创建、写入和同步标记，不能把回退路径算作已节省同步。损坏/目录/链接种子拒绝使用且不覆盖；恢复只略过已验证种子，未知事务内容仍保留。
- 专项包含真实别名验证（复制相同字节不能通过）、两种种子状态下的强制回退、损坏种子与旧payload保护、未知stage归属禁止覆盖；负对照摘除共享分支。bx0m8ercp已验证：新增4项0.76s通过；摘掉共享分支后别名守卫按预期失败（AlreadyExists，0.42s），原源码逐字节恢复；严格Clippy22.21s通过，事务10项2.50s、恢复4项0.80s通过。bmmc1nowf已完成默认程序双进程及完整冻结回归，结果见下一条；不宣称全部时限已解决。

- bmmc1nowf最终证据：默认build25.09s、两次默认程序启动均exit0/stderr空，DEFAULT_JOINT_SHARED_MARKER_VALIDATED；全目标645 passed / 3 failed（420核心、186/189脚本、39/39其余），包括execution_cli22/22、fd_cli5/5通过。169个源码文件前后SHA-256均为e5038d19e11f8631d81423b876776fac27ab0d40aeabe306f01d48746499cca0。失败仍为job_tests下cancellation_prevents_later_effects_and_wait_reports_observed_cancellation、exit_cancels_and_joins_unfinished_jobs_instead_of_leaving_detached_work、cancellation_crosses_nested_sh_source_and_conditionals_without_running_traps；上版同环境两轮亦失败，保留问题，不提高阈值、不隐藏或跳过测试。627项仍是历史全绿基线。
- 修订：上一条“FD负载下未收口”是bes6zemrr时点的判断；本批FD全过只能证明本批满足原门，不能证明所有负载下保证两秒。联合账本及固定标记协议按专项和真实程序证据独立保存，三个脚本时限、Windows目录同步、Linux原生及断电验收继续列为未完成。


## 应用执行域（实现中，尚未完成安全验收）

入口：[运行域](../src/filesystem/application.rs)、[前台入口](../src/script/application.rs)、[资源命令](../src/script/resources.rs)。

- `app run APP EXECUTABLE [args...]`从已登记应用及关联cache/data生成运行域；应用内容只读，关联位置可写。根外、其他应用、未授权路径和管理员操作拒绝；祖先搜索不授予列表读取。域绑定当前DataRoot能力，不是宿主账号，也不是宿主进程沙箱。
- 使用独立变量、函数、FD和作业表；子脚本继承域，退出先取消并join子作业再回收。当前只支持前台启动，后台`app run`明确拒绝，避免把未联动的取消路径伪装成可用。
- 当前证据：全目标编译检查7.33s通过；b28fw8e7o核心5项9.02s、真实CLI2项11.70s通过（含新增域边界和真实应用运行）。扩展批bytfecj8s曾因测试误用Limits::default编译失败，已改显式容量；该失败批未执行负对照，后续负对照见下。新增原始文件句柄、克隆和legacy读句柄在namespace锁内验证域快照，内部卷持锁覆盖IO；bj2yz1qmm已通过：核心8项9.68s、真实CLI2项13.17s、脚本1项1.70s，0失败。随后补目录read/seek/refresh与cwd撤销门，应用句柄identity比较明确拒绝；bwv6c1zzw后续专项10核心12.33s、2CLI13.68s、1脚本1.70s通过。b7jopqi20摘除路径门、Host句柄绑定、目录绑定分别在目标断言失败，源码逐字节恢复。b1z787ktw严格Clippy发现句柄按值携带身份引起两个large_enum_variant错误，已从源头改为Arc共享；bsycyospg严格Clippy25.63s通过。自然EOF的EXIT trap改用独立Application边界，调用方join后清退任务；b3ftyd4kq 10核心20.93s、2CLI19.93s、1脚本3.35s通过；bulnno2w8资源代次回归27核心41.79s、2CLI22.47s、5脚本18.94s通过，配额改回与缓存回到Active均被持久代次挡住。新增 copied marker 物理绑定守卫和同UID跨应用上下文隔离测试。byr2t6lar应用全专项13核心18.93s通过（含copied marker和上下文隔离）；cwd重置到根上后同UID跨应用变量/函数不泄漏。严格Clippy bfna7dbxc 19.31s通过；完整回归bqibluh13实测657 passed / 3 failed / 660（见应用执行域末条），默认程序双进程见下条。
- 未完成：打开对象撤销边界的完整验证、安装/更新事务、依赖管理、聚合配额、后台启动的取消联动。自动缓存驱逐、透明持久挂载、空间/IO总账、共享块快照、live overlay、透明块加密/全局去重及网络FS仍在原任务范围内。

- 撤销语义待补：当前资源记录快照比较无法区分“配额变更后又恢复原值”或“缓存Evicting后恢复Active”的ABA；后续将用持久单调资源代次，不能把快照比较宣称为不可复活撤销。

- 持久代次：资源记录新增 generation 字段，零值兼容V6/V7旧字节；首次变更升级V8，每次 commit_access_intent 统一推进，溢出返回 OwnershipIdentityExhausted 且不发布。pending 意图校验要求非零代次单调+1。配额改回原值、缓存Evicting后恢复Active不再复活旧身份。

- 应用域切换重置cwd：prepare_identity 在应用域变化时将cwd设为新应用home，旧域的cwd pin不保留；同UID跨应用变量/函数/trap不泄漏。
- bqibluh13完整回归（本轮源码）：all-targets --no-fail-fast 共 657 passed / 3 failed / 660。分解：429 核心、188/191 脚本、其余 40/40（main 0、default_acl_cli 2、execution_cli 23、fd_cli 5、filesystem_cli 1、host_boundary_cli 3、logging_cli 1、ownership_cli 1、script_cli 1、setgid_cli 1、sticky_cli 1、terminal_pty 1）。失败仍为 job_tests 三项既有 2 秒时限：cancellation_prevents_later_effects_and_wait_reports_observed_cancellation、exit_cancels_and_joins_unfinished_jobs_instead_of_leaving_detached_work、cancellation_crosses_nested_sh_source_and_conditionals_without_running_traps；未提高阈值、未跳过、未隐藏，且与 b8stugzd2 对旧版源码的对照复现一致。严格 Clippy bfna7dbxc 19.31s 通过。该批命令只包含 cargo test，未带内打印 SOURCE_BEFORE；修订证据分级：文件mtime不能证明批次运行期间源码字节不变，本轮不标为前后指纹冻结验收；随后默认程序验收bzqmt7vul的配对指纹只覆盖该默认程序批次。657 通过不等于全绿，也不把三个时限失败改判为通过。
- 默认程序双进程验收bzqmt7vul：默认`cargo build`成功（33.25s，在首跑批次完成；后续复跑命中缓存0.09s）；两个独立进程共用同一DataRoot。进程一`app register /opt/demo`、`app data /opt/demo /root/demo`，写入并chmod应用镜像后`app run`：父进程`PRIVATE=parent`未被继承，应用输出`APP_SMOKE:unset`、状态0，应用只写入关联data路径，父进程随后仍可写`/root/parent-data`。进程二重开DataRoot后`app locations`读到`ApplicationData`及`generation: 0`，`app uninstall`返回`ResourceRecovery { resources: 2, files: 2, directories: 2, deferred: 0 }`，应用目录与关联data均被移除，`.env`与根外哨兵字节不变。SOURCE_BEFORE与SOURCE_AFTER均为171文件a0f10b836eb22bcb17dae69e29691370c5168319889f259e729407a165f5b87a（169个src/tests Rust文件加Cargo.toml、Cargo.lock；较bmmc1nowf的169个多出两个应用模块）。
- 验收夹具错误记录（非引擎缺陷）：首跑把应用镜像62字节登记在32字节配额下，写入按配额拒绝；第二、三跑因外层printf格式含`%s`无参和Python转义层把`\n`变成真实换行，分别得到`printf has unused arguments`与`script byte 7: unclosed quote`，重定向留下的未登记文件随后被chmod以Legacy ownership拒绝。最终改用4096字节配额和`chr(92)`字面换行后通过；未修改源码、阈值或产品路径。三次失败夹具目录保留在`target/test-data/app-default-*`，不写入项目根。


<a id="application-install-2026-11-18"></a>
## 应用安装事务（2026-11-18，已通过本机验收）

- 入口：`app install SOURCE TARGET BYTES OBJECTS` → `DataRoot::install_application_as`。仅管理员；SOURCE为虚拟根内已受管Host目录树，TARGET为`/opt`或`/srv`下全新应用根，不能覆盖、嵌套或重叠已有资源。不是下载器，不执行宿主程序，不操作宿主挂载。
- 一把跨进程namespace锁覆盖源树捕获、持久意图、逐节点受管创建和提交；所有子事务走锁内入口。`install.pending`是canonical JSON，绑定不可复用ResourceId、目标及配额。移除意图是提交点；重开先完成嵌套事务恢复，再按精确ID回收未提交应用。ID、目录标记或公共对象身份不符时拒绝回收；未知内容保留，阻断时保留意图，不按路径盲删。
- 源树完整预检后才发布意图。只收普通受管文件/目录；拒绝mounted源、链接、未知对象、非UTF-8名称、源ACL/default ACL和特殊mode位07000。硬链接的每个名称复制为独立文件，不保留硬链接拓扑。文件字节和普通mode保留，owner/group使用目标创建策略；安装目录构造时清除继承ACL并在完成时恢复包目录mode。适用范围修订：当前公开接口不能给未登记的布局目录`/opt`、`/srv`设置default ACL；在已登记应用下嵌套安装则被资源重叠门拒绝。因此不宣称已验收“带default ACL父目录下安装成功”，实际守卫验证重叠拒绝且父策略不变，以及源default ACL在发布意图前拒绝。
- 捕获上限：配额最多64MiB/4096对象，单文件受1MiB事务上限约束，深度最多64。属于有界内存捕获，不是流式大包安装。配额同时包含根目录和后代。
- `InstallReceipt`返回resource、bytes、objects及DirectoryDurability/CleanupStatus。复制失败同步回滚返回`InstallRolledBack`；恢复阻断返回`InstallRecoveryPending`，须先恢复再重试。Windows目录同步PermissionDenied显式保留；子进程骤退恢复不等于真实断电耐久。
- 原始宿主读取可看到构造中的目录；锁保证的是遵守同一namespace协议的受管入口，不是OS安全沙箱，不承诺所有无锁诊断原子。
- 源码：`src/filesystem/install.rs`、`install/capture.rs`、`install/protocol.rs`；测试：`tests/filesystem/install.rs`和`tests/execution_cli.rs`。修正非法挂载夹具及未登记应用目录/未管理ACL测试判据后，安装核心12 passed/0 failed；摘除`recover_install_locked`后恢复断言按预期失败，原调用已恢复；真实双进程安装/重开/运行/卸载1 passed/0 failed；严格Clippy通过；`cargo build --offline`通过；全目标串行回归673 passed/0 failed（441核心、232其余）。这是Windows本机与进程故障证据，不代表Linux原生、真实断电或所有竞争负载已验收。冻结批次 `b2seygb0c` exit 0：严格 Clippy、同口径全量 673/0、默认 build、默认目标目录真实双进程 1/0。175 个 Rust/Cargo 文件批次前后 SHA-256 均为 `2ff8dedbe5df21276ffd926423d947f1b02ec9584a7986417c0983379467df5c`；该指纹只覆盖安装快照。
- 后续顺序不变：更新/回滚→依赖→聚合配额→后台取消→自动缓存驱逐→空间/IO总账→共享块快照/live overlay→透明加密/全局去重→网络FS/跨根身份→Linux/断电/Windows验收。网络仍需独立端点与范围授权。


<a id="application-update-2026-11-19"></a>
## 应用更新与回滚（2026-11-19，Windows本机冻结已通过；后续平台验收未完成）

- 命令入口：`app update SOURCE TARGET`、`app rollback TARGET`、`app version TARGET`。真实四进程 CLI 已通过；修后 Windows 本机冻结批次 `bbyykru8v` 完成全部配对门，结果见本节末尾。
- 当前修订目标：在已显式迁移的联合账本上构造完整私有树，持久预留候选 inode/目录 ID，先验证旧活动树与新候选树，再按根内目录项切换并以一次联合 `namespace.catalog` 发布作为版本选择点。提交前恢复旧树，提交后恢复新版。保留应用根身份和关联 data/cache；更新不覆盖 data/cache。
- Windows 不支持应用根目录在打开游标期间任意 rename，故切换尝试保留根目录本身、仅在锁内移动其登记子项。该路径不承诺对直接观察 Host 文件树的无锁调用者全程原子，也不等于真实掉电耐久；目录同步限制合并进显式 `DirectoryDurability`。
- legacy 分离 catalog 不静默改写；需先运行 `vfs catalog-upgrade`，并在 update 前拒绝其他状态。候选身份不得复用；撤回版本后也推进资源 generation。
- 专项证据：`bxpbvmm4t` 为 5 passed/0 failed、59.26s，覆盖八个整阶段故障点和 AfterApply 子进程骤退；该结果不覆盖后续新增守卫。`bkb4lx47l` 为 6 passed/2 failed、89.95s：旧 FD 打开时返回 Deferred/WouldBlock、保留 backup 见证，关闭后 rollback 重试回收已通过；同字节替换 backup marker 和陌生子项的前置阻断失败。修订为恢复前先核验 stage/backup 根 marker 物理绑定及成员后，`bqylaawum` 为 8 passed/0 failed、126.71s；两项保留对象判据由红转绿。未配对源码指纹，不充作冻结验收。
- 回执/容量旧快照：`b8i75fuk6`先证明联合提交后误报rolled back（0 passed/1 failed）；修订后新增`ApplicationUpdateCommitted { active, error }`保留错误链并提示do not retry，Preparing发布前预算最大Ready记录、ledger与manifest，decoder预算包含magic。`bpxc1ivuj`为12 passed/0 failed、114.47s，`bn9o3ptz7`严格Clippy通过，`bd3hfe9g2`真实三进程CLI为1 passed/0 failed、29.29s，`b253ae0fl`默认build成功。这些均为退休修订前快照，且无配对指纹。
- 退休/卸载负对照：`b78xrz820`为9 passed/4 failed、99.63s，实际暴露前缀认领陌生目录、卸载遗留归档/ledger、旧FD打开时丢失登记及同字节替换payload仍完成卸载。当前修订将归档版本显式登记在V2 ledger，以V3归档的独立硬链接见证验证owner/manifest/payload；不扫描前缀授予删除权。卸载门接在任何关联资源/应用根回收之前；Busy或身份不明保留登记并deferred。这四项负对照的修后复验结果见下一条，不以修复接线本身当作通过。
- 退休修订复验：`bop7t3wro`为16 passed/0 failed/0 ignored、167.85s，四项负对照全部转绿。扩大守卫后`bfzz5ep62`为20 passed/0 failed/0 ignored、327.20s：覆盖8阶段恢复后再更新/卸载、连续退休、owner/manifest/三个外部见证替换阻断与恢复、联合提交前后真实子进程退出；`b5fclpdaw`资源回归30 passed/0 failed、122.02s。`bej542yjo`真实四进程CLI为1 passed/0 failed、60.31s，实际data/cache与源包/配置/sentinel核验通过；`bcpb7csdp`严格Clippy通过，112s含构建锁等待。均未配对新源码指纹，不充作全目标/默认产物冻结验收；指纹包装及独立hash读取受工具安全分类器不可用阻断。
- 持久格式契约（实施中）：ledger V1保留旧字段规范字节往返；V2以`archive_format: "WitnessedV3"`和有界、严格递增的`archive_versions`明确授权，即使列表清空仍保持V2身份。manifest V1/V2继续可解码，但不因此取得V3的删除权限；V3 owner/manifest/payload分别与根内独立硬链接见证验证同一物理对象。pending V1可读，缺少新见证时阻断保留，不暗中认领；V2登记新协议意图。未知字段、非规范编码及超量记录拒绝。旧格式完整恢复迁移仍未通过验收。
- 恢复/卸载顺序（实施中）：联合提交前保留完整旧程序，已发布的旧活动归档写回明确登记；未提交候选仅凭pending精确撤回。提交后选择完整新版。卸载先退休旧树及登记归档，再回收关联资源和应用根；旧FD、绑定失败或未知对象使`ResourceRecovery.deferred > 0`，保留应用登记及根见证，不把目录前缀当作删除权。`app version`只读且不主动退休。
- 查询只读修订：`bo7gdyx19`在真实文件锁造成一次Deferred退休后解锁，再执行版本查询，实测0 passed/1 failed、12.48s——`NotAttempted`回执下仍隐式删归档。已将非必要的旧树/归档退休移至显式`recover_transactions`，普通namespace取锁只恢复pending一致性，不顺带退休；显式恢复遇Deferred返回带ErrorKind的错误而非悄悄报成功。修后恢复回归`br3ri992p`已实跑22 passed/0 failed、158.36s，严格Clippy`bxjr5lybq`通过、39.77s；`bu066uhqm`默认`cargo build --offline`通过、128s、exit 0，已读完整输出。应用专项`bvid9nijs`完整输出为21 passed/0 failed/0 ignored、563.37s，版本查询隐式删除负对照已转绿；默认产物四进程`bzxpht6ii`为1 passed/0 failed、95.67s；安装事务回归`b0tab27mt`为12 passed/0 failed、181.96s。均已读取完整输出、exit 0，但无配对指纹，不构成最终冻结。
- 私有对象退休切点：`b0p7hpid9`原实现负对照0 passed/1 failed、11.63s，确认backup已移除而旧私有payload/marker仍存时会误报完成并丢掉退休登记。已补统一完成后置条件：只有快照明确列出的旧私有payload、文件marker、非活动根目录见证均不存在才可Complete；缺少物理证明时保留对象和ledger，不按名字/marker字节猜删。新会话不沿用未收尾的 `b21o633z1`：重新执行 `cargo test --offline retirement_keeps_its_ledger_when_backup_is_gone_but_private_objects_remain -- --nocapture`，编译 1m40s，目标测试 1 passed / 0 failed / 0 ignored，11.89s。覆盖原始私有对象和同字节替换两种情况，验证保留退休登记、已提交版本仍可读、卸载延期；不是实际断电或冻结全量验收。
- 提交回执增量：`ApplicationVersion`成功切换提供`commit_durability`和`commit_cleanup`，版本查询两项为`None`，退休状态单列。聚合pending发布/移除、归档成员/见证/rename、ledger与tree reserve/build/detach/activate/catalog共11类来源。逐源注入正向1/1、19.05s；同时摘除新旧归档合并的负对照0/1、6.50s，在ArchiveMember断言按预期转红，恢复接线后通过。只证明回执传播，不证明实际掉电或各步均能产生真实清理故障。严格Clippy前一快照28.85s通过。最新`cargo test --offline filesystem::tests::application_update:: -- --nocapture`完整输出19 passed/0 failed、268.60s、exit 0；不含格式模块/真实CLI，也没有配对指纹，不是冻结验收。
- Unlink 及 legacy 准备态恢复补测：归档删除测试在真实 unlink 后中断，覆盖payload/manifest/owner成员和对应见证、归档目录删除；`archive_unlink_interruption_requires_physical_proof_before_retirement` 七切点 1 passed/0 failed、144.62s。payload/manifest 成员unlink分支由测试夹具从存活见证hard_link恢复原物理对象的名字后才验证恢复，并非生产自动重建；owner成员或manifest/owner见证已删时缺乏权威manifest/owner proof，保持Removing登记和 retired 目录，不猜删。目录删除后同字节payload witness负对照仍deferred；去除替代物后恢复完成并确认对象存储无app/archive/retired/stage/ledger残留。恢复门额外扫描格式允许的有界payload witness编号，仅作为残留阻断，不按名称回收。legacy V1 Preparing 意图在`AfterNewArchiveMember`真实切点构造，验证旧归档已发布、候选仅部分发布；修复前复现恢复清除pending但留下未登记旧归档并导致后续update失败。现恢复只有在旧归档未登记、pending digest匹配且V3见证及manifest均可验证后才移除；`legacy_preparing_update_without_tree_is_idempotent_and_keeps_updates_usable` 1 passed/0 failed、25.10s，重复恢复后旧版本完整、stage/候选/未登记归档清除，后续update与rollback通过。`application_update::format_tests` 七项 7/0；真实多进程更新回滚CLI 1/0、62.55s。以上专项不是最新配对指纹冻结；该快照之后的维护回执与全量状况见下方，不据此推断未构造的 legacy 字段组合。
- 已补逐子项恢复点：在多项旧/新包中分别于首个detach rename和activate rename后注入中断，重开后重复恢复两次，精确核对旧版本、资源generation、main/sidecar字节及stage/backup/pending消失。`update_recovers_after_each_partial_child_exchange` 1 passed/0 failed、18.70s；既有整阶段恢复矩阵在增加归档逐成员/rename、首个新树payload故障点后重跑`update_interruption_selects_tree_at_joint_catalog_commit`，1 passed/0 failed、106.19s。另加V1 pending缺失tree字段、旧ledger、V1无见证归档Ready恢复的真实隔离根守卫：移除旧见证、重放规范旧格式意图后，恢复两次落回旧程序，`legacy_ready_update_without_tree_restores_its_v1_archive` 1 passed/0 failed、16.59s。该旧Ready结果仅覆盖所构造的格式组合，不代表历史二进制原生快照；其与前述legacy Preparing及unlink专项互补，均不构成冻结全量。
- 维护回执：`ApplicationVersion.maintenance` 与 `ResourceRecovery.maintenance` 分别汇总版本退休与资源清理步骤。`NotAttempted` 表示未产生维护观测（例如普通 `app version` 查询）；`Observed { directory_durability, cleanup }` 独立保留首次 `Unconfirmed` 和首次 `Deferred`，后续成功不掩盖此前降级。`VersionRetirement` / `ResourceRecovery.deferred` 仍描述对象回收进度，不能替代目录耐久性。Windows 实测卸载可以同时出现 `deferred: 0`、`cleanup: Complete` 与 `directory_durability: Unconfirmed(PermissionDenied)`。提交回执与维护回执单列；显式 `recover_transactions` 保持原有返回接口。维护专项 3/0（57.76s），摘除 `ArchiveRename` 上报的负对照 0/1、精确命中来源缺失，接线已恢复；故障注入仅验证回执传播。
- 修后 Windows 冻结批次 `bbyykru8v`：`SOURCE_BEFORE 182 a2db4853b7ec91c638e00b97b354f825c9aeb88a6ddc81f3a1434106a9645468`，`SOURCE_AFTER` 相同，`FINGERPRINT_MATCH True`，`FAILURES []`。严格 Clippy exit 0、默认 build exit 0、legacy format 7 passed / 0 failed、卸载两个入口各1 passed / 0 failed、更新/回滚 CLI 1 passed / 0 failed；`cargo test --offline --all-targets --no-fail-fast -- --test-threads=1` 为 705 passed / 0 failed，exit 0。核心 474/0，`execution_cli` 25/0，`script_language` 191/0，其余目标通过。此前两条旧 `ResourceRecovery` 输出断言已改为精确匹配计数、`Observed` 和 `cleanup: Complete`，不绑定 Windows 目录同步错误。该冻结仅证明 Windows 本机及进程故障边界，不代表 Linux 原生、授权 VM/虚拟盘真实断电、网络FS或第3—10项完成。

<a id="dependency-recovery-2026-11-26"></a>
## 自包含依赖：恢复前校验候选（2026-11-26）（落盘前快照）

- 落盘前快照：依赖解析、内容锁、包组装、安装/更新/回滚候选当时未抄入仓库；当时只验证内存候选。后续用户明确授权直接落盘，当前状态改以[正式集成](#dependency-integration-2026-11-26)为准。
- 溯源：已实证读取2026-11-21最后一批输出文件及其mtime；历史更新/回滚两条摘线负对照均0/1，生产metadata通过，原版4/0。重建仅取已审阅会话候选并在内存组合当前真实库/安装/更新模块，写文件及子进程调用在重建阶段被阻断；编译产物只在target。
- 根因：旧候选先执行TreePlan恢复及stage清理，再校验保留归档的依赖锁。新守卫让外层manifest/pending摘要保持一致，只破坏依赖内容锁；旧候选严格编译通过，但实际恢复先移动/删除目录后才报依赖错误。对照1项0/1、24.42s，准确命中目录状态断言；前移校验候选同项1/0、14.87s。
- 本轮候选：用RecoveryDecision::KeepOld/KeepNew统一联合账本判定；先校验本次恢复需要保留的归档，再取得绑定同一UpdateIntent与NamespaceGuard的VerifiedRecovery；归档登记必须消费该凭据。未提交且应撤回的新候选不要求通过内层依赖锁，仍由原物理见证门授权撤回。Preparing阶段尚未发布的归档允许仍在其受管stage中，保留原stage归属检查，不能预先假定所有见证都不存在。
- 验收范围：Preparing、部分子项切换、提交后分支，重复失败不得改变opt及对象账本树；恢复正确归档后精确回到联合账本选择的版本，重复恢复幂等且后续卸载收敛。另单独验证坏的未提交候选能撤回，不重新解析原更新源；旧AfterDetach守卫从允许1或2修正为精确旧版1，依据真实catalog提交门。
- 本轮终态：最终候选严格Clippy测试构建通过（69.12s）；依赖更新/恢复7/0（205.29s）、真实DataRoot安装3/0（70.16s）、包组装12/0、manifest/lock格式11/0、原更新22/0（799.21s）、旧格式7/0（14.37s）、原安装12/0（65.91s），共74个不同测试通过，runner exit0；非测试严格metadata exit0。PowerShell直接执行恢复守卫1/0、32.35s，该重复项不另计。
- 可运行命令：`./target/elara-dependency-recovery-final-tests.exe filesystem::dependency_update_tests::recovery_rejects_bad_retained_dependency_before_moving_any_tree --exact --nocapture`。这是内存候选产物；默认cargo程序仍使用原有在库源码。
- 指纹：内存候选UTF-8 SHA-256 `8c930b8d868f8a50e7140054c705d47578d2a621efe2113b5dc025ea2da47e11`；本轮182个源文件前后摘要均为 `b56dcdb986f3cf64491f18e938cf390633ff8e01a1cc65ef3d077f7a7e8ec2d2`，FINGERPRINT_MATCH True（src/tests所有.rs与Cargo.toml/Cargo.lock；按相对路径排序后对[path,文件SHA-256]数组的紧凑JSON再SHA-256）。
- 真实候选程序：同一finalLib以非测试rlib严格编译exit0（29.64s），原src/main.rs链接为target/elara-dependency-host.exe，严格构建exit0（2.92s）。它不是target/debug下的默认Cargo程序；可执行文件SHA-256 `5a820a0a86b4a6f6a3868e796b28ab19a09a533760a136b365cd187853500c53`。
- 五个独立CLI进程：安装10.025s、更新4.091s、重启2.723s、回滚10.785s、卸载2.069s；均exit0、stderr为空、stdout无Error。真实命令app install/update/version/run/rollback/uninstall贯通；安装lock与独立JS整树指纹一致，更新后lock及payload转为新版；先破坏两个原安装源的manifest/payload，再回滚，原lock逐字节恢复且依赖为old。卸载deferred:0、cleanup:Complete，应用目录与归档/pending/stage/retired前缀残留检查为空。Windows目录耐久回执仍为Unconfirmed(PermissionDenied)，不改判为耐久已确认。
- 隔离验收根：`D:/develop/workspace/rust_workspace/elara_os/target/test-data/dependency-cli-verified-1795626051111`；配置fixture.env与外侧sentinel前后不变，只使用该测试根，未打开真实.env数据根。首次CLI夹具把printf格式中的转义换行变成真实LF，导致unclosed quote且安装退为Legacy，该轮明确不计通过；核对ord后改用char92+110，在全新根重新执行上述五进程并校验实际lock。一次内存文本检查因转义字符串解析失败，改为nl拼接；未执行生产变更。
- 本轮工具修订：Node子进程不继承PowerShell中的GNU工具链配置，首次调用rustup选到未安装MSVC；改显式使用已有GNU clippy-driver及原生库路径，未安装工具链或修改系统配置。首次分组包装把--groups直接传给libtest，0测试运行；改为逐组调用同一已编译产物。两次源码锚点断言只中止内存组装，无Rust文件影响。
- 边界：本轮是内存集成候选的74项相关回归及同候选真实CLI验收，不是已入库源码的Cargo全目标冻结；默认cargo程序仍未接依赖候选。历史705项仅属于原在库快照，不外推到本候选、Linux原生或真实断电。第3项尚待手抄入库及Cargo整体冻结，第4—11项保持pending；文件系统完成后再盘点其他模块。

<a id="dependency-integration-2026-11-26"></a>
## 自包含依赖正式集成（2026-11-26）

- 授权与修订：用户明确要求将上文全部代码写入文件，本次撤销手抄限制。前述未落盘结论仅描述候选快照，本节是当前执行状态。
- 溯源：集成来源为上一节SHA-256为8c930b8d868f8a50e7140054c705d47578d2a621efe2113b5dc025ea2da47e11的完整已验证候选。拆分为相对模块路径，保留现有工作区改动；新增6个实现/单测文件及tests/dependency_cli.rs，修改既有5个源码文件，未添加crate依赖。
- 正式入口：src/filesystem/application_dependencies.rs与其format模块提供有界解析/规范原锁验证；install/package_digest.rs和bundle.rs提供整树摘要、捕获包组装及stored验证；install.rs、application_update.rs/tree.rs与FsError接入安装、更新、回滚、恢复前凭据门。坏的保留依赖先拒绝再移动目录；应撤回的新候选继续走原物理见证门。
- 默认程序守卫：`tests/dependency_cli.rs`使用Cargo的`CARGO_BIN_EXE_elara-host`，独立固定摘要向量，覆盖安装→更新→独立重启→破坏源后回滚→卸载；核对原lock逐字节恢复、依赖payload、配置/外侧哨兵及归档残留，不打开真实.env。`cargo test --offline --test dependency_cli -- --nocapture`独立运行1 passed / 0 failed（25.88s），冻结全量中再次1/0（20.31s）；重复项不重复计入全量。
- 当前验证：正式集成Windows本机冻结批次 `dependency-landed-freeze` 已完成，runner exit 0且输出 `FREEZE_COMMANDS_OK`。`cargo clippy --offline --all-targets -- -D warnings` exit 0（冻结0.70s；首次57.62s）；`cargo test --offline --all-targets --no-fail-fast -- --test-threads=1` exit 0（2119.02s），15个Cargo测试目标汇总741 passed / 0 failed / 0 ignored：核心507（1337.89s）、脚本191（345.27s）、其他43。`execution_cli`25/0、`fd_cli`5/0，三项既有脚本取消/退出时限守卫均通过，未提高阈值或跳过。最终 `cargo build --offline` exit 0（53.91s）。
- 冻结证据与边界：189个 `src/**/*.rs`、`tests/**/*.rs`及Cargo.toml/Cargo.lock文件的验证前后SHA-256均为 `8ba9f36b4bff74a1cb87485f12d23445ee08c28b7a607bf5bdc9ca28965e50a8`，`match: true`；文档不计入源码指纹。测试编译有一条Windows incremental session目录收尾AccessDenied（os error 5）警告，编译/全部测试/默认build均成功，未删缓存或修改宿主权限。仅本机Windows及进程故障恢复；Linux原生和真实断电未验证，第4—11项仍按原执行账本保留。无提交、推送或宿主系统配置变更。

<a id="application-quota-2026-11-26"></a>
## 应用聚合配额（2026-11-26，Windows本机冻结通过）

- 当前状态：ApplicationQuota::PerResource/Aggregate、ApplicationUsage及app budget已正式落盘，第4项完成Windows本机冻结；结果只适用于192文件配对快照，不覆盖后续后台取消更改。
- 计量契约：应用根、所有关联data/cache、登记保留归档和存活退休树合计逻辑payload字节及文件/目录对象；根目录计一个对象，硬链接按ObjectId去重。协议元数据和见证链接不重复收费，独立缓存仍只受自己的局部限额约束；不是宿主物理空间总账。
- 分配门：局部limits先检查，再检查父应用聚合预算。路径/FD write、append、write_at、truncate、文件及目录创建、关联根登记均接入；replace按旧对象加新私有副本的峰值，update/rollback按候选树及尚未登记的归档预留峰值。现有跨进程namespace锁串行覆盖测量、预检、物化和发布；pending记录精确对象与提交选择，重开先恢复再接受下一分配，不另放可漂移的内存计数器。
- 更新独立数字：旧包3字节/2对象、data4字节/2对象，当前7/4；首次切换到4字节/2对象新包，新增旧归档3/2、新归档4/2、候选树4/2，峰值18/10，正常退休后15/8。已有两归档的rollback只新增旧候选树3/2，峰值18/10。旧FD保留时18/10继续计费；关闭后只读查询不退休，显式恢复完成才降为15/8。
- 格式与授权：Aggregate只允许Application记录，ACCESS V9规范往返；旧缺字段默认PerResource，旧格式字节不追加新字段，旧头不能隐藏新策略。设置/查询限管理员，降额低于现存用量拒绝，坏归档或身份不明拒绝后续分配。
- 新增守卫在tests/filesystem/application_quota.rs及tests/quota_cli.rs。修后专项核心12/0（125.09s）、真实默认程序五进程1/0（28.80s）；全目标冻结已再次执行这些用例，合计不重复相加。严格Clippy全目标-D warnings exit 0（41.86s）；cargo test --offline --all-targets --no-fail-fast -- --test-threads=1 exit 0（3555.34s），16目标实际754 passed/0 failed/0 ignored（519核心、191脚本、44其他）；cargo build --offline exit 0（52.36s）。192个Rust/测试/Cargo文件前后SHA-256均为8688b7eaf0fcfb8bb653408c7f1d2d533624f528b805bec362273f153e470037。
- 已实测的必要性：不验证退休私有payload与旧树绑定时，同字节替换反例0/1（7.64s），命中用量查询应拒绝断言；修后已通过。摘除父应用总额度拒绝门后0/1（11.42s），命中FD write_at超额断言；摘除更新峰值预留0/1（5.54s），命中预算17应拒绝断言。两次生产摘线均自动恢复且回读确认，最终原版上述13项全部通过。
- 判据修订：recover_archive_registration在KeepOld时保留已发布并验证的旧活动归档；因此AfterReady/AfterApply恢复的合计是10/6（活动7/4加归档3/2），不能误期望全部回到7/4。测试已按原协议同时断言registered、versions和total，未改预算阈值或恢复生产门。

- 额外真实进程竞额：在独立D:/develop/workspace/rust_workspace/elara_os/target/test-data/quota-process-race-1795631792234中先登记7字节/6对象并设置8/7预算，再并发启动两个默认程序分别向data/cache追加1字节。两个进程均exit 0，stdout恰好一次quota exceeded；实际payload为["old","abcX","z"]，合计8字节，无超卖；fixture.env及外侧sentinel不变。程序SHA-256 f6a7edba24395e4769e56debe40eee841f5eedf3e197c87c5b8b3e4606b5f151。该独立用例不计入Cargo全目标总数。

<a id="background-application-2026-11-26"></a>
## 后台应用与取消联动（2026-11-26，Windows专项及完整脚本回归通过）

- 正式源码：app run可由作用域worker执行；应用继续创建私有Context、Resources和JobTable，但runtime和模块调用接入调用者Worker。应用run租约覆盖解释器、私有作业shutdown/join及task清理的整个作用域。
- 取消模型：Control以Independent/Linked显式区分根与子控制，后代检查不可变祖先链；取消父任务传到后代，取消子任务不影响父或兄弟。仍保留管道局部Interrupt的独立语义；STOP/CONT只承诺指定control的合作式ACK，不宣称全树暂停。
- 锁与权限：SharedModules在取得caller任务/FD锁之前进入app run，避免join时反向等待这些锁；应用身份、路径、变量、FD及私有job编号隔离沿用原门，不因后台支持放宽。
- 原实现必要性反例：最终夹具cargo test --offline --test script_language application_tests:: -- --test-threads=1退出101，0 passed/2 failed（9.66s）；第一项在应用尚未进入时失败，第二项明确观察后代Running而不是Cancelled。两项断言均在关闭任务表之前取证，随后先cleanup再断言，避免失败测试泄漏60秒任务。
- 夹具修订：内存候选首跑1/1失败，最终更新被ApplicationUpdateRequiresJointCatalog拒绝；按已有update门补upgrade_catalog_as前置步骤后，候选2/0（25.40s）。曾发现内存测试变量字面值带NUL，正式反例前已修正并回读为${PRIVATE-unset}；正式验证不采用错误夹具结果。
- 正式测试：tests/script/control.rs五项控制守卫、tests/script/application.rs两项真实DataRoot握手场景，以及tests/execution_cli.rs新增实际程序后台取消/自然EOF trap/运行租约场景。前轮严格Clippy20.64s、script核心8/0、应用握手2/0及真实CLI3/0通过。本次接续重新执行cargo test --offline --test script_language -- --test-threads=1，193 passed / 0 failed / 0 ignored、332.14s、exit 0，收口前轮未确认的脚本终态。该结果对应本轮缓存策略接入前编译的后台应用快照，不外推后续缓存源码或Linux/真实断电。
- 工具边界：独立内存库最初因模块路径和Cargo编译环境包装失败，修正包装后严格全库metadata及独立集成程序编译通过；这不是正式Cargo冻结证据。自动衔接脚本在任务已启动后调用过期nodeRepl.write报exec context not found，后台Cargo仍有实际日志，已读取终态并手动继续；未丢弃或重置持久日志。

<a id="cache-pressure-2026-11-26"></a>
## 自动缓存配额压力驱逐（2026-11-26，Windows串行冻结通过）

- 入口：[压力策略与规划](../src/filesystem/cache_pressure.rs)、[统一写入门](../src/filesystem/resources.rs)、[持久策略](../src/filesystem/resource_model.rs)、[核心守卫](../tests/filesystem/cache_pressure.rs)、[真实程序守卫](../tests/cache_pressure_cli.rs)。命令为`cache policy PATH [manual|pressure]`；省略策略只查询。管理员显式授予Pressure，默认Manual，旧记录省略新字段并保留旧格式规范字节；含授权选择AccessCatalog V10，旧版本拒绝未知字段/版本。取消授权仍推进资源generation，不复用旧能力。
- 触发范围是受管Host资源的逻辑字节/对象配额，以及应用Aggregate总额度；普通用户数据永不作为受害者，不跨应用借用缓存。保留本地额度与应用副本峰值双门；替换一次规划同时检查净增长与副本峰值，避免先驱逐再发现峰值必然不足。未实现宿主磁盘剩余量水位、OS ENOSPC重试、页缓存压力或后台定时清理，不把这些计为已完成。
- 受害者必须是已授权且Active的Cache，先选择目标资源，再按ResourceId/ObjectId确定顺序；不是LRU或mtime推断。以完整inode及全部登记硬链接为一项计费；排除当前写入inode、被保护的更新源树、存活跨进程FD和cwd。优先普通文件，仍缺对象额度才选择可清空的非根目录。规划先证明有足够登记额度，证明不足则不驱逐；满足后停止，不整目录清空。
- 写入源头覆盖创建、追加、替换、打开时截断、FD顺序/定位写与truncate、目录创建、关联位置登记，以及更新/回滚峰值门。驱逐和最终写入共持跨进程namespace guard；创建/目录/登记重进入口重载快照，更新重建含全catalog的TreePlan。不能把驱逐前的旧快照提交回来。
- 每个受害者复用既有精确身份删除事务；不按前缀认领陌生对象。多受害者之间不承诺整体原子，已删除缓存不会因后续目标写入失败而回滚。维护自身中断返回`CachePressureBlocked { progress, error }`，progress明确给出已删除名称、已回收逻辑额度与MaintenanceStatus；保留错误链和DirectoryDurability/Deferred成本。成功写入没有新增持久维护统计，统一空间/IO总账仍待后续实现。重启恢复既有删除intent，目标写入不会由压力恢复自动重放。
- 必要性反例：仅接入持久授权、尚无驱逐时，正式Cargo两项1 passed / 1 failed、2.96s；失败精确落在已授权的新文件创建仍返回ResourceQuota。接线后首批8/0、20.62s；合并替换峰值及更新快照重载后扩大12/0、33.50s。大小门修订后最新核心专项16 passed / 0 failed / 0 ignored、45.08s、exit0，严格Clippy全目标-D warnings通过、15.19s。真实CLI两项2 passed / 0 failed / 0 ignored、17.17s、exit0，覆盖三进程FD/授权重启/切回manual拒绝，以及真实双进程竞额无透支、无旧catalog复活。
- 拒绝门修订：首轮全目标四线程验收在主动中止时未见失败，但未执行完，不能算通过。只读审查发现创建/替换的事务大小限制原先位于压力门之后；新增两项反例实跑0 passed / 2 failed、4.91s，均在请求正确返回IoRequestTooLarge后发现原缓存已不存在。修订将共用check_payload_size前移，并将文件创建ACL/intent容量、目录/关联位置intent容量、替换目标别名及代次溢出检查放在驱逐之前；后续目标IO仍可能失败，不承诺驱逐与目标写入整体原子。修后重新验收，不沿用中止批次或旧指纹。
- 四线程修后批次终态：核心540/0（1225.97s）、缓存CLI2/0（11.19s）、默认ACL CLI2/0（8.49s）、依赖CLI1/0（118.09s），execution_cli为25/1（404.59s），Cargo exit1并未执行余下目标。唯一失败在后台应用守卫15秒ready前置等待；输出显示取消先于嵌套sh进入，后续取消130、更新和自然EOF trap均有输出，不能据此宣称取消传播失败或四线程全绿。197文件前后摘要一致；原源码/断言/15秒阈值不变的精确单项复验1/0（49.07s）。正式冻结恢复此前串行全目标口径，开启no-fail-fast收齐所有目标；串行批次已于本次接续取回终态：cargo test --offline --all-targets --no-fail-fast -- --test-threads=1，exit 0；明确读到核心540/0（1735.73s）、脚本193/0（292.50s），其余目标亦由Cargo成功终态覆盖。最后一次日志读取的显示输出被工具截断，故不据不完整的逐目标行计算总项数。默认cargo build --offline exit 0（51.31s）。串行前、全量后和默认构建后197个Rust/测试/Cargo文件SHA-256均为adb8b569798d3c49be3853d9d04c096253e9d19a78142111be9db627217f037a。原断言及时限未改；四线程失败仍保留，不外推为并行全绿。
- 验收边界：上述均是Windows本机受管根、逻辑额度及故障注入证据，不是裸盘/系统盘清理、Linux原生或真实断电。所有运行夹具仅在项目target/test-data，未读取真实.env数据根；现有dirty基线来自已授权前轮，继续保留。

<a id="accounting-2026-11-26"></a>
## 统一空间与IO总账（2026-11-26，第7项实施中）

- 当前增量索引：Host payload、block image Device、log body/journal/metadata、shared transaction、namespace catalog、application version及lease共九个明确scope事件IO通道；空间现有受管载荷代/同family旧FD、显式镜像集合、挂载页样本及[当前Host命名空间控制记录](#accounting-namespace-control-space-2026-11-27)。最新空间增量221文件配对六组213/0/0；[lease 219文件/219项](#accounting-lease-protocol-2026-11-26)等旧批次保留各自源码边界，不累计或外推全目标/Linux/断电。

- 当前实现入口：[总账API与Host计量器](../src/filesystem/accounting.rs)、[挂载页采样模型](../src/filesystem/vfs/accounting.rs)、[真实DataRoot守卫](../tests/filesystem/accounting.rs)。本阶段提供管理员查询和明确范围的读数，不将第7项整体标为完成。
- Host载荷计量以单个DataRoot::open创建的进程内family为范围；能力clone及FD/dup共用，重新open和其他进程分别计数。记录实际成功传输字节、EOF/失败调用，不用请求长度或最外层Result推算；已写入而随后发布/游标确认失败的字节仍计入。计数饱和显式标Saturated。协议目录/marker/catalog、私有日志实现和持久块池IO不混入本通道；不是OS磁盘IO或跨进程持久总数。
- 空间保留原资源/应用计量门：资源视图与包含其关联资源/归档的应用视图重叠，不相加。Host物理占用继续显式UnavailableOnHostBackend，块池全局汇总为NotAggregated。挂载成员采样时固定，各卷分别取样，非跨后端同一时刻事务快照；只统计样本中挂载卷的页，排除未挂载快照及元数据。
- 共享页按Arc分配身份去重，采样使用Weak保留分配身份以避免地址复用，不增加strong_count，不人为把独占页变成共享页。分别报告observed_unique_data_bytes与referenced_data_bytes，前者不是全进程独占内存或宿主物理占用。
- 先做必要性对照：总账API已存在、Host实际字节边界尚未接线时，cargo test --offline --lib accounting_host_ -- --test-threads=1，0 passed / 2 failed（1.38s），精确命中路径应为5字节、写后游标失败应保留3字节而均为0。生产计量接线随后实施，正向结果待本轮实际终态。
- Host首次正向接线复验2 passed / 0 failed（1.19s）；扩大核心9/0（6.19s），含短IO后错误、计数饱和、并发能力clone、超限读取的实际消耗、发布失败已写字节、查询不驱逐，以及共享页/COW不重复收费且不污染strong_count。脚本fsstat入口1/0（1.17s），参数门及不可覆盖系统命令门通过；真实CLI及进一步边界正在验收，不外推第7项或当前全量完成。
- 进一步核心12/0（9.38s）通过，新增legacy FD/路径/截断/同步、应用与关联资源重叠视图、硬链接去重，以及挂载卷open orphan释放和未挂载快照排除。共享页必要性对照将unique字段错误接成引用字节和，精确用例0/1（0.32s），命中16384应为8192；finally逐字节恢复SOURCE_RESTORED True并回读。严格Clippy及真实CLI随后验收，不能把负对照快照用于正向结论。
- 首个202文件快照b87ba2953103693de32dcd799c0d2e614d84badfad217eb9deaa3b141ae4d54a已完成严格Clippy全目标40.33s、受影响回归115/0及默认build42.35s，前后指纹一致。115为本批明确分组的专项总和（新CLI1、命令适配9、总账12、对象9、IO10、open7、受管open10、事务10、VFS31、缓存16），不是all-targets全量。随后继续补块镜像Device独立通道；上述快照不外推后续源码。
- 块镜像第二通道：block_image_io使用同一family范围，在创建/保存/加载/检查/修复共用的Device入口计实际Read/Write字节，包含镜像header/index；与普通文件内容通道分开，Store每次open的缓存Stats不冒充全局驻留/空间。Seek/sync/resize直接委托，sync/resize失败不吞掉，也不以扩容长度伪造写入字节。未接线反例0/1（1.01s）精确命中已格式化镜像计数仍0。首轮接线14/1（9.41s），唯一失败为新夹具8192字节小于原Store::open最小8块而在Read前被正确拒绝；已读原门后保留该无IO前置分支，另加32768字节无有效header夹具验证读后Invalid。未修改原尺寸门或生产协议，修后专项15/0（10.91s）通过，后续配对验收见下。

- 块通道最终受影响批次accounting-final-relevant-freeze已读完整终态：exit 0 / ACCOUNTING_FINAL_RELEVANT_FREEZE_OK。严格Clippy全目标-D warnings通过（29.19s）；下列明确过滤组共145 passed / 0 failed / 0 ignored；默认cargo build --offline通过（44.27s）；5个新增文件定点rustfmt --check通过。该批不是all-targets全量测试，也不把首阶段115项重复加到145项中。

| 实跑命令/过滤组 | passed / failed | 测试耗时 |
|---|---|---|
| cargo test --offline --test accounting_cli -- --test-threads=1 | 1 / 0 | 24.73s |
| cargo test --offline --test script_language fs_command_tests:: -- --test-threads=1 | 9 / 0 | 17.20s |
| cargo test --offline --lib accounting_ -- --test-threads=1 | 15 / 0 | 8.69s |
| --lib filesystem::tests::objects:: | 9 / 0 | 1.02s |
| --lib filesystem::tests::io:: | 10 / 0 | 0.71s |
| --lib filesystem::tests::open:: | 7 / 0 | 0.47s |
| --lib filesystem::tests::owned_open:: | 10 / 0 | 53.58s |
| --lib filesystem::tests::transaction:: | 10 / 0 | 2.97s |
| --lib filesystem::tests::vfs:: | 31 / 0 | 0.95s |
| --lib filesystem::tests::cache_pressure:: | 16 / 0 | 55.69s |
| --lib filesystem::tests::block_store:: | 10 / 0 | 7.08s |
| --lib filesystem::tests::execution:: | 5 / 0 | 7.41s |
| --lib filesystem::tests::install:: | 12 / 0 | 66.40s |

- 上表后10行均为cargo test --offline命令，并同样指定-- --test-threads=1；按实际test result计数。202个src/**/*.rs、tests/**/*.rs及Cargo.toml/Cargo.lock在批次前后SHA-256均为5945fdff1815d26e281b6ce44c30333ef4173c4b4f3715eb5f8b8bcff4a4bfd8。CLI的1项测试实际启动4个默认elara-host进程：普通载荷/FD、重启后零计数、块镜像创建仅块写非零、另一个进程检查镜像仅块读非零；fixture.env、根外sentinel及原文件aXY逐字节核验。
- 测试编译报告incremental session目录收尾AccessDenied（os error 5），相关编译与测试仍成功；严格Clippy阶段没有该告警。未清理缓存或修改宿主权限。
- 145项快照之后仅修订vfs/accounting.rs顶部Weak注释：Weak短期保留分配身份，并非立即释放分配；运行逻辑未改，但原始字节指纹因此改变，以上145项冻结不冒称是修订注释后的同字节快照。
- 注释修订后的最终复验accounting-comment-final已读完整终态：exit 0 / ACCOUNTING_COMMENT_FINAL_OK；严格Clippy全目标-D warnings通过（22.98s）、总账15/0（13.08s）、真实四进程CLI 1/0（12.03s）、默认build通过（16.48s）、5个新增文件定点rustfmt --check通过。本次202文件前后SHA-256均为f10bdc1f7fd9d804aca9a564923c6cc95de677c64e6ae918e50e5959af0ea4f6。它复验了修订注释后的源码，145项受影响回归仍归属于上一个同逻辑、不同注释字节的快照。
- 收口审计：README、能力账本、命令表、设计原则及执行账本共308项本地链接/锚点missing []；git diff --check exit 0，仅既有LF/CRLF提示。第7项保持in_progress：Host物理占用、普通/私有协议全空间、跨进程持久IO、块池全局空间/驻留缓存未完成；第8—11项维持原范围，不用本增量替代。


### Host受管载荷空间增量（2026-11-26，Windows受影响验收通过）

- 入口：[空间模型与采样](../src/filesystem/accounting_space.rs)、[空间守卫](../tests/filesystem/accounting_space.rs)。新增host_managed_payload_space，scope为CurrentCatalogAndFamilyRetainedGenerations；catalog按当前受管文件catalog中的(ObjectId, storage_generation)计唯一载荷，family_retained按同一DataRoot::open family中仍存活、但已不在当前catalog中的文件代计量，两个集合互斥后合成total。所有数值为载荷逻辑长度与代数，不是物理分配、名称总数或整根空间。
- 目录、legacy/未知宿主对象、未由catalog列出的私有协议/归档及其他family/其他进程单独保留的旧代不在该空间范围。受管虚拟symlink若存在，计其存储载荷，不遍历目标。资源/应用视图与该视图重叠，不另加到total上。块镜像若作为受管普通对象存在，计完整镜像逻辑长度，不冒充块槽分配量。
- 样本复用原namespace/recovery门。每个公开别名都经过原物理绑定门，不能在去重后跳过后续别名校验；任一失败即不发布整份报告。family观察表仅保存文件能力Weak，取metadata不改变FD游标或载荷IO读数，且不把FileObject/OpenLease留活；避免在namespace守卫内释放最后一个租约导致重入。插入与采样时都剔除失效Weak，禁止长期open/close留下无限陈旧观察项。
- 首轮真实DataRoot空间守卫7/0（17.79s）：硬链接/多次open/dup去重、替换后旧代追加、稀疏删除后FD、最后关闭释放、family clone与独立open隔离、同字节替换后一个别名拒绝、重复open观察表收敛及溢出拒绝。初次cargo check全目标通过（34.25s），发现write_at局部mut已不需要，已移除；当轮另有incremental收尾os error 5，未清缓存或改权限。必要性摘线与CLI仍待实际终态，不外推全量。
- 新空间视图必要性摘线已完整读到三次Cargo exit101：移除observe后旧代应1代/3字节而为0/0（2.25s）；移除catalog去重后应2代/3字节而为3代/6字节（2.82s）；移除公开别名物理绑定后本应OwnershipBindingUnconfirmed却返回报告（1.15s）。均运行到精确断言，非编译失败，每次finally逐字节SOURCE_RESTORED True，已回读三处正常接线。第一次摘线的dead_code告警只属于临时反例快照。
- 代价明确：每个Host文件描述增加一个Arc<File>分配，不复制OS句柄或载荷；每个受管open登记一条Weak，dup复用已有描述。查询按catalog名字做绑定探测、按唯一载荷代和存活旧代取metadata，成本随名字/活跃描述数增长；沿用原open记录容量门，插入/采样收敛陈旧Weak，不引入后台任务或定时扫描。

- 空间增量最终受影响批次 `accounting-space-relevant-freeze` 已完整读到终态：exit 0 / `ACCOUNTING_SPACE_RELEVANT_FREEZE_OK`。严格 Clippy 全目标 `-D warnings` 通过（34.80s）；下面19个明确过滤命令合计202 passed / 0 failed / 0 ignored；默认 `cargo build --offline` 通过（54.24s）；空间实现、空间单测和真实CLI三个文件定点 `rustfmt --check` 通过。所有测试命令均为 `cargo test --offline` 并指定 `-- --test-threads=1`，该批是相关回归，不是all-targets全量，也不与历史145项重复累加。

| 实跑命令/过滤组 | passed / failed | 测试耗时 |
|---|---|---|
| `--lib accounting_` | 22 / 0 | 27.20s |
| `--test script_language fs_command_tests::` | 10 / 0 | 24.78s |
| `--test accounting_cli` | 1 / 0 | 13.57s |
| `--lib filesystem::tests::objects::` | 9 / 0 | 1.03s |
| `--lib filesystem::tests::io::` | 10 / 0 | 0.62s |
| `--lib filesystem::tests::open::` | 7 / 0 | 0.46s |
| `--lib filesystem::tests::owned_open::` | 10 / 0 | 66.22s |
| `--lib filesystem::tests::transaction::` | 10 / 0 | 2.38s |
| `--lib filesystem::tests::vfs::` | 31 / 0 | 0.93s |
| `--lib filesystem::tests::cache_pressure::` | 16 / 0 | 46.62s |
| `--lib filesystem::tests::block_store::` | 10 / 0 | 8.90s |
| `--lib filesystem::tests::execution::` | 5 / 0 | 5.78s |
| `--lib filesystem::tests::install::` | 12 / 0 | 116.94s |
| `--lib filesystem::tests::host_links::` | 7 / 0 | 26.31s |
| `--lib filesystem::tests::host_locks::` | 13 / 0 | 204.63s |
| `--lib filesystem::tests::host_rename::` | 8 / 0 | 34.99s |
| `--lib filesystem::tests::host_symlinks::` | 11 / 0 | 57.06s |
| `--lib filesystem::tests::handles::` | 8 / 0 | 1.01s |
| `--lib filesystem::tests::modes::` | 2 / 0 | 0.00s |

- 配对源码指纹：204个 `src/**/*.rs`、`tests/**/*.rs` 及 Cargo.toml/Cargo.lock 文件，按相对路径排序并依次加入路径、NUL和原始字节的SHA-256；验收前后均为 `5c8ab9258522ffb5e6dd5dd90cfaf9c4c03d8eb0fb3a40190cdc117035842278`，equal true。批次运行至后指纹完成期间没有修改Rust/Cargo；文档不计入源码指纹。
- 当前真实CLI的1项测试实际启动五个默认 `elara-host` 进程：保留原四进程载荷/FD、重启清零、块镜像创建/另进程读取断言，第五进程实际unlink后由FD读取旧3字节；关闭一个dup后旧代仍1代/3字节，最后关闭后为0/0，再次查询仍0/0。配置、根外sentinel与原文件aXY逐字节核验，held名称确已删除。脚本适配另验证后一个别名身份损坏时，不输出半份空间或IO报告。
- 默认构建后的独立smoke：在全新 `target/test-data/accounting-space-smoke-1795669476102` 使用其 `fixture.env` 自动初始化根，直接运行 `target/debug/elara-host.exe`（6.309s，exit0，stderr为空，stdout无Error）。创建3字节→open/dup→rm→readat仍读到abc→fsstat→关闭一个dup→fsstat→closeall→fsstat；family_retained实测依次1代/3字节、1代/3字节、0代/0字节，catalog始终0/0。fixture.env和外侧sentinel逐字节不变，held名称不存在；未读取真实.env数据根。该独立smoke不计入202项Cargo测试总数。
- 本增量仅收口Windows本机受影响验收；第7项继续in_progress。Host物理占用、普通/私有协议全空间、其他family/进程保留旧代及跨进程持久IO、块池全局空间/驻留缓存仍未完成，第8—11项保持原范围。旧145项和注释复验15项均保留为各自历史快照，不改判为当前源码全量。
- 收口复审：README、能力账本、命令表、设计原则及执行账本共311项本地链接/锚点审计missing []；git diff --check exit0，仅既有LF/CRLF提示。入口与权威账本均保留第7项in_progress及历史快照边界；没有提交、推送、还原、清理夹具或宿主配置变更。

<a id="accounting-block-images-2026-11-26"></a>
### 显式块镜像集合空间增量（2026-11-26，Windows受影响验收通过）

- 入口：[集合模型与采样](../src/filesystem/accounting_blocks.rs)、[原镜像能力门](../src/filesystem/block_images.rs)、[核心守卫](../tests/filesystem/accounting_blocks.rs)、[真实CLI守卫](../tests/accounting_cli.rs)。核心API为accounting_with_block_images_as(actor, images)，命令为fsstat blocks IMAGE...；至少一个、最多16个输入名称，相对路径按会话cwd解析。默认fsstat不改变原NotAggregated范围。
- 只检查显式指定的受管UserData镜像，不按magic扫描整根、不自动登记、不认领legacy/未知对象。与Host总账共持原namespace门；每个输入名都先经过原解析、祖先search、管理员/所有者、物理绑定及Host锁检查，然后按(ObjectId, storage_generation)去重。两个字节完全相同但不同身份的镜像分别计量；后一个别名损坏或后一个镜像无效则整份报告拒绝。
- scope为ExplicitManagedImageGenerations。容量为固定4096字节槽的逻辑容量，分区为verified_used_bytes（所有已验证根的manifest/data引用并集，另含两个保留header槽）、writable_free_bytes（仅Clean镜像余量）和read_only_unclassified_bytes（RecoveredReadOnly的其余槽，不能承诺可写或可复用）。容量等于三项之和；恢复状态及block_generation逐镜像保留，损坏不自动repair。该检查证明块协议结构/摘要与槽引用，不替代load_block_records对完整文件系统图的语义校验。
- 镜像容量与Host受管载荷逻辑长度重叠，禁止相加；未显式选择的镜像、已被替换后仅由旧FD持有的代及外部Store不在该集合。查询每次重新打开当前受管代，不缓存上次读数或沿旧路径标签补齐。
- cache_scope为TransientInspectionsClosed：每个检查Store最多缓存2页，逐镜像关闭，返回时不保留检查Store/能力；不报告上次检查页数为当前驻留，也不宣称全进程或OS缓存为零。Store::open会验证两根相关的全部记录和数据块，读取成本不是只读header；16名上限先于namespace/IO，别名去重后每个代只读一次。检查共持namespace锁，可能阻塞其他受管变更；没有定时任务、后台扫描或持久格式变更。
- 检查读取使用原block_image_io实际Device通道，并在采样该计数前完成；即使后一个镜像拒绝报告，已发生的读取仍保留，不能因完整报告失败而清零。路径载荷IO、镜像字节及权限不因查询改变。无参数查询仍不打开块镜像。
- 核心首验8/0（11.52s，编译57.94s，exit0）；当时脚本、真实CLI、摘线与配对验收尚未完成，该首验不外推全量。后续实际终态、失败修订与最终配对证据均保留如下。

- 首轮适配验收已读终态exit0：脚本2/0（4.02s）、accounting_cli两项2/0（22.00s），两项CLI合计九个真实进程。新增四进程依次覆盖选集/重复名、独立重启、损坏最新header的RecoveredReadOnly与后一个无效镜像时无半份报告；配置、哨兵与损坏后镜像字节不变。测试编译另有incremental目录收尾os error5，未清缓存或改权限。
- 三条必要性摘线已逐字节恢复：取消去重导致重复计量（实际4、期望2，1.86s）；错误将恢复只读余量当可写，实际90112、期望0（1.63s）；提前采样IO漏掉本次检查，实际0、期望16384（1.37s）。三次均Cargo101、精确0/1且到达业务断言，finally均SOURCE_RESTORED True。最初配对批次12598随后在严格Clippy拒绝测试中的多余unit结构模式，未执行本批测试/build；仅修正该测试写法并保留失败记录，修后配对批次86822随后完成，最终相关验收与指纹证据见下；该失败修订不认领all-targets全量。
- 可分配边界：writable_free_bytes仅表示Clean块协议内尚未被两根引用的槽量，不授予写权限，不保证宿主磁盘剩余量、单次最大payload或下一次commit成功；COW双根保留、manifest开销、宿主错误和原权限/锁/容量门仍独立生效。核心API的空images等同默认总账，命令blocks分支则要求至少一个名字。

- 修后最终配对批次accounting-block-set-relevant-freeze（86822）已完整读到exit0 / ACCOUNTING_BLOCK_SET_RELEVANT_FREEZE_OK。严格Clippy全目标-D warnings通过（22.70s）；下列19个明确过滤命令合计213 passed / 0 failed / 0 ignored；默认cargo build --offline通过（38.12s）；accounting_blocks实现/单测与accounting_cli三文件定点rustfmt --check通过。所有测试命令均为cargo test --offline并指定-- --test-threads=1，不是all-targets全量，不把历史202项或本轮首验重复加总。

| 实跑命令/过滤组 | passed / failed | 测试耗时 |
|---|---|---|
| `--lib accounting_` | 30 / 0 | 38.21s |
| `--test script_language fs_command_tests::` | 12 / 0 | 25.89s |
| `--test accounting_cli` | 2 / 0 | 22.30s |
| `--lib filesystem::tests::objects::` | 9 / 0 | 1.29s |
| `--lib filesystem::tests::io::` | 10 / 0 | 0.69s |
| `--lib filesystem::tests::open::` | 7 / 0 | 0.61s |
| `--lib filesystem::tests::owned_open::` | 10 / 0 | 50.69s |
| `--lib filesystem::tests::transaction::` | 10 / 0 | 4.39s |
| `--lib filesystem::tests::vfs::` | 31 / 0 | 1.62s |
| `--lib filesystem::tests::cache_pressure::` | 16 / 0 | 49.78s |
| `--lib filesystem::tests::block_store::` | 10 / 0 | 7.44s |
| `--lib filesystem::tests::execution::` | 5 / 0 | 6.45s |
| `--lib filesystem::tests::install::` | 12 / 0 | 69.23s |
| `--lib filesystem::tests::host_links::` | 7 / 0 | 28.00s |
| `--lib filesystem::tests::host_locks::` | 13 / 0 | 152.79s |
| `--lib filesystem::tests::host_rename::` | 8 / 0 | 35.78s |
| `--lib filesystem::tests::host_symlinks::` | 11 / 0 | 58.17s |
| `--lib filesystem::tests::handles::` | 8 / 0 | 1.00s |
| `--lib filesystem::tests::modes::` | 2 / 0 | 0.01s |

- 206个src/**/*.rs、tests/**/*.rs及Cargo.toml/Cargo.lock文件按相对路径、NUL、原始字节计算SHA-256；验收前后均为dcc1c67a76c2ec2860666fe4be5f65778cc14312a4369ef22c23f335933e6f62，equal true。测试期间Rust/Cargo保持不变，后指纹完成后仅同步文档；旧d1967092...是lint拒绝批次，不能用来认领本批。
- 同构建独立程序smoke：D:/develop/workspace/rust_workspace/elara_os/target/test-data/accounting-block-set-smoke-1795671315998内创建全新fixture.env及外侧sentinel，直接运行默认target/debug/elara-host.exe，6.715s、exit0、stderr空、stdout无Error。创建64槽镜像后普通fsstat→重复名显式集合→普通fsstat，选集仅1镜像；实际capacity 262144、verified_used 28672、writable_free 233472、read_only_unclassified 0字节，分区合计一致。block_image_io.bytes_read依次0→28672→28672；最后普通查询不变更块IO。配置/哨兵逐字节不变，镜像逻辑长度262144；该smoke不计入213项Cargo测试。
- 当前两项accounting_cli在本批再次2/0（22.30s），内部实际九个进程（旧五进程加新增四进程），不是九项测试；核心总账30项包含本轮8项，命令12项包含新增2项。两次首验及摘线不重复计数。所有夹具仅target/test-data，不读取真实.env。
- 代价与边界复审：镜像打开器返回原已校验OwnedFileInfo副本以便按身份去重，不复制镜像载荷；检查仍需验证已引用数据并持有namespace门。没有新增依赖、持久格式、自动发现或驻留Store。第7项仍in_progress：Host物理分配、普通/私有协议全空间、其他family/进程旧代与持久IO、块池全局自动发现/空间及驻留缓存未完成；本节的显式集合不替代这些能力，第8—11项维持原范围。
- 本显式集合增量收口审计：README、能力账本、命令表、设计原则及执行账本共319项本地链接/锚点missing []；git diff --check exit0，仅既有LF/CRLF提示。入口索引及第7项未完成边界已同步，历史失败和旧快照保留，不混作当前验收。

<a id="accounting-log-body-2026-11-26"></a>
### 日志API载荷IO独立通道（2026-11-26）

- 实现入口：[统一快照与计量器](../src/filesystem/accounting.rs)、[日志实际传输](../src/filesystem/log_store.rs)、[真实日志守卫](../tests/filesystem/accounting_logs.rs)；命令仍为fsstat及fsstat blocks，不增加写入开关或新的持久格式。新增log_body_io_scope = ProcessFamilyLogApiBodySinceOpen与log_body_io；同一DataRoot::open family的clone共用，独立open/其他进程分别从零开始。
- 范围为日志API实际进行的body Read/Write：managed校验、tail和stats读取，普通append，正常/未发布/部分构造的轮换代写入，以及legacy只读tail。每次重新校验的读取都计入，即使请求tail只返回一行；同一内容被多次实际读取会重复计传输，不能把bytes_read解释成返回给用户的字节数。
- 在真实传输层复用PayloadIo/HostIo，短IO、EOF、失败调用和Saturated口径与既有通道相同。已成功传输、随后hash/UTF-8/长度/提交校验失败的字节保留，不按外层Result回滚计数；协议拒绝本身不增加Read/Write错误数。失败前尚未进入body IO时不凭请求长度计费。
- 原文件类型/链接检查、有界读取、hash与journal门、namespace锁、轮换发布/恢复及HostBuffered回执保留；默认query自身不打开日志body；2026-11-27后续显式日志空间查询会校验body，见[后续日志空间范围](#accounting-log-space-2026-11-27)。系统shell在执行fsstat前仍会记录命令，因此连续两次命令查询可以看到日志读写增加，这与直接API查询无IO不同。普通文件API对同一日志公开视图的读取，仍属于原Host载荷通道；这里区分API传输事件，不主张底层文件集合互斥。
- 未覆盖journal、manifest、owner/maintenance marker、共享事务stage/恢复元数据、目录操作、sync和resize；不是私有协议全IO、宿主物理IO、追加逻辑长度或跨进程持久统计。校验读取、截断修复或后续回收都不退款既有传输；不改变日志空间/缓存统计，也不自动接管legacy文件。计数新增每次传输的短Mutex临界区和每family一个Arc计量器，不持有日志载荷或新增长期缓存。
- 首轮核心7 passed/0 failed/0 ignored（8.86s，编译45.36s）。首次真实CLI0/1（6.79s）因测试错误地要求Host启动账户读取为0而失败，实际既有13字节；读原启动路径后改为同进程日志操作前后Host完整读数相等及跨进程同口径对照，未改生产实现或数值阈值。修后真实默认目标两进程CLI1/0（6.48s，编译12.60s）通过；失败历史保留，后续正式配对结果另列。

- 正式受影响配对批次18802完整终态exit0 / ACCOUNTING_LOG_BODY_RELEVANT_FREEZE_OK：严格Clippy全目标44.04s、以下12组相关测试133 passed / 0 failed / 0 ignored、默认build38.79s和四文件定点rustfmt均通过。三项CLI内部11个真实进程已包含于133，不重复加首轮7项、首验CLI或下方独立smoke。207个src/tests Rust及Cargo.toml/Cargo.lock文件批次前后SHA-256均为55eec549f5291aac11b0f32b1e4d951852a5492d53b297d49cc9c537e02175e8，equal true。

| 分组 | passed / failed / ignored | 秒 |
|---|---|---|
| `--lib accounting_` | 37 / 0 / 0 | 61.43 |
| 日志协议 `filesystem::tests::log_store::` | 19 / 0 / 0 | 38.44 |
| 日志门面 `logging::tests::` | 3 / 0 / 0 | 1.34 |
| 脚本 `fs_command_tests::` | 12 / 0 / 0 | 27.51 |
| 真实 `accounting_cli`（内部11进程） | 3 / 0 / 0 | 24.98 |
| objects | 9 / 0 / 0 | 1.34 |
| io | 10 / 0 / 0 | 0.70 |
| open | 7 / 0 / 0 | 0.63 |
| owned_open | 10 / 0 / 0 | 50.25 |
| transaction | 10 / 0 / 0 | 3.01 |
| handles | 8 / 0 / 0 | 1.07 |
| execution | 5 / 0 / 0 | 7.37 |

- 必要性摘线84193完整exit0 / LOG_BODY_NEGATIVES_OK：去掉managed body read、普通append、轮换代body write、legacy tail read四处计量后，各自Cargo exit101且精确0 passed/1 failed，依次命中应6字节却0（0.87s）、应6却0（0.62s）、应12却0（1.40s）、应7却0（0.18s）的业务断言。每次finally逐字节恢复；原log_store.rs SHA-256为4d81bcf7d2b56754403311f8ee20d208d79456c76133dd7147b0353cca44cfd4，并已回读正常接线。
- 默认构建的独立两进程smoke：全新target/test-data/accounting-log-body-smoke-1795672835639及fixture.env，第一进程6.945s、第二进程1.063s，均exit0、stderr空且无Error。首次fsstat日志读取/写入为24/56字节，log 1后再次fsstat为250/117；重新启动后为465/56，明确是新family写入读数与存量日志重新校验。首进程两份Host载荷读数一致，配置与根外sentinel逐字节不变。没有打开真实.env。
- 工具与边界复审：测试编译出现Windows incremental session收尾os error5及其后续缓存回显，测试和构建成功，未清缓存或改权限；这不是已修复的宿主工具链问题。字段log_body_io和log_body_io_scope已核对UTF-8/ASCII hex。源代码仅新增一个family计量器和实际传输包装，没有新依赖、unsafe、持久格式、定时任务、驻留缓存或自动扫描。
- 本增量仅完成Windows受影响范围验收，不是最新all-targets全量、Linux原生或断电矩阵。第7项整体仍in_progress：Host物理分配、普通/私有协议全空间及全IO、其他family/进程旧代、跨进程持久IO、块池全局自动发现/空间与驻留仍未完成；第8—11项保持原范围。没有提交、推送、还原或清理既有夹具。

- 收口引用审计：README、能力账本、命令表、设计原则及执行账本共326项本地路径/锚点，missing []；git diff --check exit0，仅既有LF/CRLF提示。最终207文件源码摘要仍为55eec549f5291aac11b0f32b1e4d951852a5492d53b297d49cc9c537e02175e8。状态入口已同步，第7项整体in_progress及第8—11项pending保留。

<a id="accounting-shared-transactions-2026-11-26"></a>
### 共享事务与私有暂存 IO（2026-11-26）

- 实现入口：[总账快照与事务计量器](../src/filesystem/accounting.rs)、[共享原子替换/恢复](../src/filesystem/transaction.rs)、[事务总账守卫](../tests/filesystem/accounting_transactions.rs)。`fsstat`新增`transaction_io_scope`和`transaction_io`，scope为`ProcessFamilySharedTransactionSinceOpen`；DataRoot clone共用family计数，独立open/进程从零开始。
- 覆盖共享事务owner标记的校验读取、创建写入、清理/恢复辨认，以及通用原子替换中私有stage payload的实际读写。按底层成功传输字节计数：后续提交或校验失败不撤销已发生的IO；hard link发布只发布同一对象，不伪造复制字节。
- `fsstat`本身经过共享事务store校验，故报告会计入本次owner读取；首次访问还可能创建并写入owner标记。这是实际副作用和计数，不把查询描述为纯读。
- 此scope不是宿主物理磁盘IO或全套私有协议IO；日志专用body仍由`log_body_io`记录。journal/manifest/其他直接协议文件、目录操作、sync/resize、跨family与跨进程累计以及空间统计仍不在本增量中；不能把不同API归属通道相加后称作磁盘总IO。
- 新增3项核心守卫，分别验证owner/失败暂存实际传输保留、clone共享且新open隔离、查询自身校验读取计入计数。配对验收的93项去重相关回归、严格全目标Clippy及默认offline build通过；三项计量接线摘除反例分别命中stage应35实29字节、二次查询读数未增加、owner应写29实0字节的业务断言，随后逐字节恢复源码。
- 本增量补齐Windows受影响范围证据，不代表当前all-targets全量、Linux原生或断电验收；统一总账仍有其他私有协议IO与物理空间待补。本轮未提交或推送。

<a id="accounting-log-journal-2026-11-26"></a>
### 日志Journal实际IO独立通道（2026-11-26）

- 实现入口：[总账scope/快照](../src/filesystem/accounting.rs)、[日志代journal校验/追加/轮换](../src/filesystem/log_store.rs)、[专项守卫](../tests/filesystem/accounting_logs.rs)、[真实CLI守卫](../tests/accounting_cli.rs)。fsstat新增log_journal_io_scope和log_journal_io，scope为ProcessFamilyLogJournalSinceOpen。
- 实际计数范围：每次受管代owner路径验证读取journal、完整承诺校验读取、append proof追加、创建新代的journal header/初始proof及新数据proof。计入journal实际传输，不按载荷body、manifest逻辑大小或底层同步操作估算。
- clone共享同一family计数，独立open与进程不汇总。直接accounting API查询不额外读取journal；shell在执行fsstat前记录命令会触发日志校验及追加，因而连续CLI查询的读写数可增长。新进程写入调用数按操作验证，字节数因proof行内长度字段增长而不保证相等。
- 未覆盖manifest/owner/maintenance标记、协议stage/恢复元数据、目录IO、set_len、sync以及宿主物理设备IO；body和共享事务仍各自走原有通道，几个事件通道不是一份可相加的磁盘IO总数。现有头检查与随后完整校验是两次真实读取，均分别记入。
- 验证：严格全目标Clippy和默认offline build均exit0；日志总账专项7/0/0、日志协议19/0/0、总账相关40/0/0、真实日志CLI1/0/0、脚本fsstat1/0/0。轮换新代proof写入摘线后，守卫0/1并精确观测应161字节、实93字节；计量接回后专项7/0/0。首轮两条测试失败为取样点及对proof字节长度的错误假设，按真实API事件修正断言，没有改生产计数或降低阈值。
- 本轮接续配对补验：旧源码208个Rust/测试/Cargo文件SHA-256为772e96638af4d09afbc59bd630938542cf64a490404d01178cb05f34a0d93da2；核心7/0（10.51s）、真实默认CLI1/0（1.29s，内部两进程）、脚本fsstat1/0（1.09s）均exit0，前后摘要相同。只为这三组补齐配对，不把上一轮Clippy/协议19项/总账40项伪装成本次同批冻结，也不外推后续metadata增量。全仓及原定点格式检查仍有既有差异，未全文件重排。
- 修订记录：依据API取样和shell日志入口，就地改正先前“报告自身会读取journal”的错误归因；共享事务owner自身读取的口径仍成立。

<a id="accounting-log-metadata-2026-11-26"></a>
### 日志控制元数据实际IO（2026-11-26）

- complete（Windows受影响范围）：新增log_metadata_io_scope = ProcessFamilyLogMetadataSinceOpen及log_metadata_io。覆盖manifest有界读取、store.owner校验/创建、maintenance标记校验/创建的直接Read/Write；复用既有实际传输计量器，未改变权限、类型/链接、有界读取、校验、提交、恢复与同步门。实现见[日志协议](../src/filesystem/log_store.rs)、[统一快照](../src/filesystem/accounting.rs)和[专项](../tests/filesystem/accounting_log_metadata.rs)。
- manifest发布的stage字节继续属于transaction_io，硬链接或rename发布不额外伪造写入；日志代transaction.owner仍属于共享事务，body/journal保持原通道。直接metadata、body和journal依然不是宿主物理IO；其他协议元数据、目录、sync/resize、全私有空间及跨进程持久IO仍未补齐。
- 首验历史：新增核心7 passed/0 failed/0 ignored（7.85s，编译76s，exit0），精确覆盖初始化、append/tail/stats、clone/独立open、坏/超界manifest、坏owner、坏maintenance、两类轮换断点恢复及legacy/无效输入不凭空计费。当时真实CLI、摘线及配对尚未完成；最终验收见下方，不将这些首验重复加总。第7项整体仍in_progress。
- 扩大首验：增加owner/manifest/maintenance目录冒充文件时的逐路径前置拒绝守卫，专项8/0/0（12.17s，编译24.09s）；真实默认目标两进程CLI1/0/0（6.77s，编译41.30s）。CLI精确对照同进程读取增长、metadata写入不随普通append增加，以及重新启动相同命令的metadata读写重新计数；配置与根外sentinel不变，Host/块通道保持原判据。
- 实际传输口径复用已有PayloadIo/HostIo：计入成功传输、短IO、EOF及调用级错误；后续类型/格式/hash/发布拒绝不退款，校验拒绝不伪造Read错误。初始化新日志的直接marker写入为store.owner 19字节加maintenance 25字节，共44；manifest内容进入共享stage，不加到metadata。每family仅增加一个Arc/Mutex计量器，不持有日志数据或新增驻留缓存。

| 暂时摘除的计量点 | 精确失败的业务断言（应计 / 实计字节） | Cargo终态 |
|---|---|---|
| manifest直接读取 | 25 / 19 | 101，0 passed / 1 failed |
| store.owner校验读取 | 3 / 0 | 101，0 passed / 1 failed |
| maintenance校验读取 | 70 / 51 | 101，0 passed / 1 failed |
| store.owner创建写入 | 44 / 25 | 101，0 passed / 1 failed |
| maintenance创建写入 | 44 / 19 | 101，0 passed / 1 failed |

- 五路必要性反例完整终态METADATA_NEGATIVES_OK / exit0；每轮只绕开计量、不绕开原验证门，均先成功编译再命中上表业务断言。每轮finally均SOURCE_RESTORED True；log_store.rs摘线前后SHA-256均28aa4465a3a51721baa799a26a52a9bfc627a36cabc5c45df3fb681a4c99937d。后续以恢复后源码执行正式受影响回归。

- 正式配对批次53801完整终态exit0 / LOG_METADATA_RELEVANT_FREEZE_OK：严格全目标Clippy -D warnings通过（25.453s，含命令总耗时），以下六组去重相关回归95 passed / 0 failed / 0 ignored，默认offline build通过（33.0s）。新增测试文件rustfmt --check与git diff --check均exit0；全仓既有格式差异未重排。

| 分组 | passed / failed / ignored | 测试执行秒数 |
|---|---|---|
| --lib accounting_（含新增metadata 8项） | 48 / 0 / 0 | 59.15 |
| 日志协议 filesystem::tests::log_store:: | 19 / 0 / 0 | 39.68 |
| 日志门面 logging::tests:: | 3 / 0 / 0 | 1.37 |
| 共享事务 filesystem::tests::transaction:: | 10 / 0 / 0 | 2.61 |
| 脚本命令 fs_command_tests:: | 12 / 0 / 0 | 25.65 |
| 真实accounting_cli | 3 / 0 / 0 | 20.09 |

- src/tests下所有Rust及Cargo.toml/Cargo.lock共209文件，按相对Windows路径大小写不敏感排序，以路径UTF-8 + NUL + 原始文件字节计算SHA-256；配对前后均f3bd3a182647ccfe7774880db46037b70505d60b6ea0d1c6646ff70ab7c65b36，EQUAL True。该摘要不包含文档或构建/运行夹具；验收期间Rust/Cargo未更改。
- 当前只完成本机受影响范围，不是最新all-targets全量、Linux原生或真实断电验收。其他协议直接IO与全私有空间、Host物理空间、其他family/进程旧代、跨进程持久IO及块池全局空间/驻留仍未完成；第8—11项保留原目标。未新增依赖、unsafe、持久格式、自动扫描、定时任务或系统配置更改；没有提交、推送或清理既有数据。
- 收口审计：README、能力账本、执行清单、设计原则及命令表共350项本地路径/锚点missing []；真实CLI三项内部5+4+2共11个实际进程已包含在95项中。最终209文件源码摘要再次匹配f3bd3a182647ccfe7774880db46037b70505d60b6ea0d1c6646ff70ab7c65b36，git diff --check exit0，仅既有LF/CRLF提示；当前清单逐项核对为1—11无漏行。新增公开字段及scope已核对ASCII hex，文档收口未改变Rust/Cargo。
- 额外检查失败保留：一次为去掉Git提示而加上的命令级core.autocrlf=false覆盖使CRLF被当作尾随CR，git diff检查exit1；该覆盖从未持久化，也未写源码。正式验收及最终复核仍使用仓库原配置下的git diff --check，不用该错误调用替代正式结果。

<a id="accounting-namespace-catalog-2026-11-26"></a>
### Host命名空间catalog实际IO（2026-11-26）

- complete（Windows受影响冻结范围）。新增catalog_io_scope = ProcessFamilyNamespaceCatalogSinceOpen及catalog_io，覆盖V1文件catalog/access.catalog、V2 namespace.catalog、catalog.migration的实际读取及迁移准备/恢复时的目录表比较读取，以及ownership store.owner校验读取/初始化直接写入。实现见[目录表协议](../src/filesystem/namespace_catalog.rs)、[原读取门及store创建](../src/filesystem/ownership.rs)、[访问表](../src/filesystem/access.rs)、[统一快照](../src/filesystem/accounting.rs)；[核心专项](../tests/filesystem/accounting_catalog.rs)及[真实CLI](../tests/accounting_cli.rs)已接入。
- 目录表、migration intent和V2 store.owner的原子发布stage继续计入transaction_io，链接/rename不伪造内容复制。V1新store.owner的直接写入为25字节，仅此直接写入进入catalog_io；没有把初始catalog或迁移发布字节重复计算。ownership/access/install操作pending不属于catalog_io，其直接读取现由后续[操作intent增量](#accounting-operation-intents-2026-11-26)计入transaction_io。修订：对象/目录marker直接读取现已由[后续marker增量](#accounting-namespace-markers-2026-11-26)扩展到catalog_io，不能把本段历史冻结视为该能力证据；archive/ledger、DataRoot根标记、symlink_metadata等无内容查询、目录操作、sync/resize仍不属于catalog通道。
- family clone共享同一计量器，独立open/进程重新计数。报告自身沿原namespace/recovery门读取catalog/owner，包含其实际传输，重复查询可增加catalog_io；直接API不为取样额外打开日志。计量沿用PayloadIo/HostIo：实际成功字节、短IO、EOF、调用级错误、饱和状态；后续解析/规范性/精确比较拒绝保留已发生字节，不伪造底层Read错误。不是宿主物理IO或跨进程持久统计。
- 共享有界读取拆为同一metadata/link/type门、文件打开和有界reader，不改limit+1、原错误分类及恢复顺序；catalog只在验证后的实际Read外包计量。每family仅增加Arc/Mutex计量器，不新增catalog驻留缓存、扫描或后台任务。
- 首验核心9/0/0（20.63s）；追加迁移prepare精确断言后核心再次9/0/0（19.52s），真实默认目标两进程CLI1/0/0（7.67s）。覆盖V1/V2精确字节、clone/重开、坏/超界owner及四类catalog、有界读取后拒绝、类型/权限前置拒绝、缺失/存在access两种状态下五个迁移中断点、失败比较保留陌生字节，以及报告自身IO。首验不重复计入后续冻结总数。

| 暂时摘掉的计量接线 | 应计 / 实计字节 | Cargo终态 |
|---|---|---|
| store.owner读取 | 25 / 0 | 101，0 passed / 1 failed |
| store.owner创建写入 | 25 / 0 | 101，0 passed / 1 failed |
| V1 files读取 | 56 / 25 | 101，0 passed / 1 failed |
| V1 access读取 | 133 / 0 | 101，0 passed / 1 failed |
| V2 joint读取 | 207 / 0 | 101，0 passed / 1 failed |
| migration intent读取 | 158 / 81 | 101，0 passed / 1 failed |
| migration恢复精确比较 | 158 / 127 | 101，0 passed / 1 failed |
| migration准备files读取 | 81 / 50 | 101，0 passed / 1 failed |
| migration准备access读取 | 214 / 81 | 101，0 passed / 1 failed |

- 九路完整终态CATALOG_NEGATIVES_OK / exit0。每路均运行到真实单测二进制后，在精确字节等值断言失败，不以编译错误充当反例；只绕过计量，保留类型、权限、格式、有界和恢复门。每轮finally逐字节恢复，三文件SHA-256复核均True：namespace_catalog.rs为99b754d970553a6427781e287f780575b9d9fbf5c01466b5422f2ee4a5bd9cdf，ownership.rs为c76720179b804466df0fd26264750bad619c2478cb18b95322a6178a2533e818，access.rs为75f1148e94faa06fdd5c2fc80df2e05d06913fff54b1abb4f0d2fc95f08694e9。
- 包装修订保留：两次Python计划编辑因换行引用在解释阶段SyntaxError，均未执行写入。摘线首路两次实际已达0/25断言失败且源码恢复，但包装正则未收口；第二次四项proof已全true后数字正则仍失败并报nested-set提示，不能归因生产逻辑或直接归因输出着色。最终统一改为splitlines/partition，九路收口通过；未改断言、阈值或原协议门。
- 当前第7项整体仍in_progress：其他私有协议直接IO与全私有空间、Host物理分配、其他family/进程旧代、跨进程持久IO、块池全局发现/空间/驻留仍未完成；本增量不外推Linux原生、真实断电或all-targets全量。
- 首次冻结51849保留：严格全目标Clippy通过（31.953s）；accounting组56/1/0（67.88s）停在旧整份快照等值断言，后续各组及build未运行。210文件前后均dfe265578b6d4d09ac0366eead9ea6b5e37c7ced1c39bfeed6a4e6cc16b2bae7。旧守卫只归一transaction_io，误将本增量新增的catalog自身读取（9040→10892字节、196→236次）判成错误；读过accounting取样门后，修订测试为逐次精确验证稳定增量、其他catalog字段不变后才归一比较，继续保留载荷/缓存/陌生字节断言，并补guest拒绝时catalog完全不变。生产逻辑及九路计量接线未改；不是降低阈值。另一处空catalog的整快照对照已核对，其catalog确为零，不作无依据归一。
- 旧守卫修订后单项1/0/0（1.17s）。随后正式批次33718完整终态exit0 / CATALOG_RELEVANT_FREEZE_OK：严格全目标Clippy -D warnings通过（22.125s），下表10组去重相关回归183 passed / 0 failed / 0 ignored，默认cargo build --offline通过（36.093s）。新增catalog专项、既有accounting专项及真实CLI三文件rustfmt --check通过；git diff --check exit0，仅既有LF/CRLF提示，全仓既有格式差异未重排。

| 实跑分组/过滤（cargo test --offline） | passed / failed / ignored | 测试执行秒数 |
|---|---|---|
| --lib accounting_（含新增9项） | 57 / 0 / 0 | 70.80 |
| --lib filesystem::namespace_catalog::tests:: | 16 / 0 / 0 | 111.79 |
| --lib filesystem::tests::ownership:: | 14 / 0 / 0 | 17.46 |
| --lib filesystem::tests::access:: | 21 / 0 / 0 | 57.15 |
| --lib filesystem::tests::default_acl:: | 15 / 0 / 0 | 34.95 |
| --lib filesystem::tests::transaction:: | 10 / 0 / 0 | 2.66 |
| --lib filesystem::tests::install:: | 12 / 0 / 0 | 80.84 |
| --lib filesystem::tests::application_update:: | 22 / 0 / 0 | 451.38 |
| --test script_language fs_command_tests:: | 12 / 0 / 0 | 26.34 |
| --test accounting_cli | 4 / 0 / 0 | 27.55 |

- 上表命令均带-- --test-threads=1，各组路径互斥，未将首验/单项重跑或必要性反例重复加到183项。真实CLI四项内部5+4+2+2共13个默认elara-host进程，包含同进程重复报告增长、重启后重置、配置与根外sentinel逐字节不变；这些进程已包含在4项中，不额外加总。表中是测试执行时间，Clippy/build为完整命令墙钟耗时。
- 配对前后src/tests下全部Rust及Cargo.toml/Cargo.lock共210文件，按绝对路径大小写不敏感排序，以相对Windows路径UTF-8 + NUL + 原始文件字节计算SHA-256，均为14f10bae8013ad67a7100d200f1264ec2f10d6c523fbe284c4a4be873a01baf6，EQUAL True。文档与target夹具不在摘要内；冻结期间Rust/Cargo未改。字段及scope已核对ASCII hex。
- 这次仅完成本机受影响范围；未宣称最新all-targets运行矩阵、Linux原生或真实断电完成。第7项整体仍进行中，第8—11项保留原目标。未新增依赖、unsafe、持久格式、驻留catalog缓存、定时任务或系统配置更改；没有提交、推送或清理既有数据。
- 收口复核：README、能力账本、执行清单、设计原则及命令表五文档360项本地路径/锚点missing []；十一项清单逐行核对为1—11无遗漏。文档同步后再次计算210文件摘要，仍匹配14f10bae8013ad67a7100d200f1264ec2f10d6c523fbe284c4a4be873a01baf6；git diff --check exit0，仅原有行尾提示。文档收口未改变Rust/Cargo。


<a id="accounting-operation-intents-2026-11-26"></a>
### 操作intent直接读取并入事务总账（2026-11-26）

- complete（Windows受影响冻结范围）；本段是本轮单一权威记录。现有transaction_io_scope = ProcessFamilySharedTransactionSinceOpen不变，未新增第八个通道。ownership pending恢复/actor探测、access.pending恢复、install.pending恢复/提交前精确复核、app-update.pending更新/回滚恢复的直接读取归入transaction_io；这些intent的发布stage原已归入该通道，不再次计发布字节。
- 实现入口：[原有界门](../src/filesystem/ownership.rs)、[共用intent计量](../src/filesystem/transaction.rs)、[访问恢复](../src/filesystem/access.rs)、[安装协议](../src/filesystem/install/protocol.rs)、[安装提交复核](../src/filesystem/install.rs)、[更新恢复读取](../src/filesystem/application_update.rs)及[scope说明](../src/filesystem/accounting.rs)。更新协议抽出原open_record门，普通ledger/archive读取仍用原路径；仅read_pending的Reader加计量，未扩大到archive载荷。
- 原类型/链接、路径、上界、规范性及恢复门不变。计量包在原内容读取处：缺失/类型/权限的前置拒绝不记内容IO；成功读到的字节、EOF和底层Read错误沿用HostIo/PayloadIo语义，后续解析或规范性拒绝不退款、不伪造Read错误。ownership/access/update上限1MiB，install上限8192，超界最多读取limit+1。
- 核心专项见[恢复与actor门](../tests/filesystem/accounting_intents.rs)、[安装规范记录复核](../tests/filesystem/accounting_install_intents.rs)、[更新V1/V2与非intent隔离](../tests/filesystem/accounting_update_intents.rs)。首轮12/0/0（8.32s），扩展后15/0/0（10.87s）。[真实CLI](../tests/accounting_cli.rs)新增专项1/0/0（6.45s），内部三个默认elara-host进程，启动恢复有/无intent的事务读取差值精确等于记录字节数；配置、根外sentinel及无关公开目标保持原判据。
- family clone共用现有计量器，独立open/进程重新计数，不新增缓存或持久计量格式。报告经过恢复门，所以可能读到并完成pending；这是原先即有的恢复行为，新增的是实际读取计量。不是宿主物理设备IO，也非跨进程持久累计。

| 临时摘除计量点 | 精确字节断言（应计 / 实计） | Cargo终态 |
|---|---|---|
| ownership恢复读取 | 24 / 0 | 编译成功，101，0 passed / 1 failed |
| ownership actor探测 | 19 / 0 | 编译成功，101，0 passed / 1 failed |
| access恢复读取 | 24 / 0 | 编译成功，101，0 passed / 1 failed |
| install共用reader | 24 / 0 | 编译成功，101，0 passed / 1 failed |
| update pending读取 | 24 / 0 | 编译成功，101，0 passed / 1 failed |

- 五路只摘计量，保留原验证门、上界和错误分类。每轮finally恢复原始bytes并校验SHA-256，最终INTENT_NEGATIVES_OK；未修改测试期望、阈值或lint让反例成立。
- 恢复后正式冻结60723已完整结束，INTENT_RELEVANT_FREEZE_OK TESTS 206，exit0。11组不同相关测试共206 passed / 0 failed / 0 ignored；默认cargo build --offline exit0（命令24.844s），六文件定点rustfmt --check与git diff --check均exit0，Git仅报告既有LF/CRLF提示。不是all-targets全量测试，不外推Linux原生或真实断电。
- 第7项整体继续in_progress。修订：对象/目录marker直接IO已接入[后续marker增量](#accounting-namespace-markers-2026-11-26)，本段213文件intent冻结不覆盖它。修订：archive/ledger直接读取已接后续[version通道](#accounting-application-versions-2026-11-26)，新能力不沿用本段冻结；其余私有协议IO、全私有协议空间、Host物理分配、其他family/进程持有旧代、跨进程持久IO及块池全局发现/空间/驻留仍未完成。第8—11项保留原顺序和边界；本轮无提交、推送、定时任务、清理或系统配置更改。

| 冻结过滤器 / 目标 | 通过数 | 测试秒数 |
|---|---:|---:|
| --lib accounting_ | 72 | 79.97 |
| --lib filesystem::namespace_catalog::tests:: | 16 | 105.51 |
| --lib filesystem::tests::ownership:: | 14 | 16.64 |
| --lib filesystem::tests::access:: | 21 | 56.56 |
| --lib filesystem::tests::default_acl:: | 15 | 34.68 |
| --lib filesystem::tests::transaction:: | 10 | 2.49 |
| --lib filesystem::tests::install:: | 12 | 73.48 |
| --lib filesystem::tests::application_update:: | 22 | 462.79 |
| --lib filesystem::application_update::format_tests:: | 7 | 12.58 |
| --test script_language fs_command_tests:: | 12 | 20.88 |
| --test accounting_cli | 5 | 30.57 |

- 所有测试均使用cargo test --offline及-- --test-threads=1。72项accounting_已包含新增15项核心守卫；accounting_cli五项内部16个真实默认elara-host进程（本轮新增三进程）已包含在206项中，不额外叠加首验、摘线或进程数。
- 严格全目标cargo clippy --offline --all-targets -- -D warnings首轮exit0（命令48.640s），但编译器另报两条incremental finalizing目录拒绝访问（os5），不将其记作零警告。随后仅对子进程设置CARGO_INCREMENTAL=0再跑相同命令：exit0、warnings 0、命令22.812s，INTENT_CLEAN_CLIPPY_OK。未清缓存或修改持久环境/系统配置；这仅避开本次增量缓存通道，不声称宿主拒绝访问根因已修复。
- src/tests下所有Rust及Cargo.toml/Cargo.lock共213文件；按相对Windows路径大小写不敏感排序，用路径UTF-8 + NUL + 原始bytes生成SHA-256。正式冻结SOURCE_BEFORE = SOURCE_AFTER = b8107981ec463174b03e8aa9fea157dbe64ae9e202c475d2f48d9a7b18d6101c，EQUAL True；无增量Clippy的前后摘要也相同。此前catalog 183项仅属于其210文件旧快照，不外推到本轮。
- 修订与包装记录：一次rg给PowerShell未展开的src/filesystem/*.rs报os123，改用目录定位；新专项首次rustfmt --check报告尚未格式化，随后仅定点格式化三项新测试与既有CLI；一次文档工具JavaScript引号层SyntaxError未执行、未写文件，改String.raw后完成。没有生产门、阈值或测试预期修订来换取通过。
- 收口审计：五文档376项本地路径/锚点missing []，当前执行清单逐项核对为1—11。最终213文件源码摘要再次匹配b8107981ec463174b03e8aa9fea157dbe64ae9e202c475d2f48d9a7b18d6101c；本轮没有提交、推送或清理。

<a id="accounting-namespace-markers-2026-11-26"></a>
### 对象与目录owner marker实际IO（2026-11-26）

- 实现及Windows受影响冻结已收口，第7项整体仍in_progress。本增量沿用七个事件通道：直接对象/目录marker读取并入catalog_io；owned stage的transaction.owner/object.owner直接写入及复核计入transaction_io。hard link/rename不虚构复制，载荷维持原通道，不重复计量。scope枚举名及公共字段不变，不新增磁盘格式或缓存。
- [对象marker](../src/filesystem/ownership.rs)覆盖存储校验、stage构建/复核、已有marker发布比较和旧代清退；[目录marker](../src/filesystem/access.rs)覆盖Unicode别名探测、公共/私有双名校验和创建恢复比较；[更新树](../src/filesystem/application_update/tree.rs)覆盖subtree/whole-tree校验、child文件/目录清退、已移除公开树后的私有文件/目录清退六个直接内容入口。仅打开句柄做OS锁身份探测的[binding](../src/filesystem/binding.rs)及目录替换/退役路径没有内容传输，未虚构字节。
- 所有原前置检查、128字节上界、stage的expected.len()+1读取上界、规范性及绑定门保持。类型/缺失/权限的前置拒绝不计内容IO；坏格式、绑定拒绝及后续清退失败保留已读写字节。短IO、EOF、底层错误、饱和状态沿用PayloadIo/HostIo。公共与私有名即使是同一硬链接对象，真正分别读取时仍各计一次；不按对象去重事件IO。
- 核心专项：[对象与stage](../tests/filesystem/accounting_markers.rs)、[目录与恢复](../tests/filesystem/accounting_directory_markers.rs)、[更新树](../tests/filesystem/accounting_update_markers.rs)。session7000首验23/0/0（23.11s）；[真实CLI](../tests/accounting_cli.rs)新增三进程专项1/0/0（12.00s），命令成功、配置及根外sentinel保留；读取payload单列增加7字节，重复查询计入自身读取，重启同操作计数一致。初次22项的未使用测试导入已清除，最终首验无该warning。
- family clone共用现有计量器，独立open/进程重置；不是Host物理设备IO或跨进程持久累计。修订：archive/ledger直接读取由后续[version增量](#accounting-application-versions-2026-11-26)接入，新能力不沿用本段marker冻结；其余私有协议IO、私有协议全空间、Host物理分配、其他family/进程旧代及块池全局空间/驻留仍未完成；第8—11项不前移。
- 16路仅摘计量反例已全部完成（session85318 exit0，MARKER_NEGATIVES_OK）。每路均完成编译，Cargo101，精确0 passed / 1 failed，在数字相等断言转红；原类型/链接/有界读取/绑定/恢复门不变，没有调整测试期望或阈值。每轮finally恢复原始bytes并核对SHA-256，最终ALL_SOURCE_BYTES_RESTORED通过。

| 摘除的计量点 | 专项应计字节 | 摘线后实计字节 |
|---|---:|---:|
| 共用namespace marker读取 | 27 | 0 |
| owned stage transaction.owner写入 | 52 | 27 |
| owned stage object.owner写入 | 52 | 25 |
| owned stage object.owner复核读取 | 52 | 25 |
| 对象发布时已有私有marker比较 | 54 | 27 |
| 对象旧代清退marker | 27 | 0 |
| 目录Unicode别名探测 | 28 | 0 |
| 目录公共marker校验 | 56 | 28 |
| 目录私有marker校验 | 56 | 28 |
| 目录创建恢复比较 | 28 | 25 |
| 更新subtree目录marker读取源调用 | 83 | 27 |
| 更新whole-tree目录marker读取源调用 | 83 | 27 |
| 更新child文件清退 | 27 | 0 |
| 更新child目录清退 | 28 | 0 |
| 更新whole私有文件清退 | 55 | 28 |
| 更新whole私有目录清退 | 55 | 27 |

- 表中为专项调用的总字节，不是每个marker的长度。subtree/whole-tree夹具有两个28字节目录marker及一个27字节文件marker，因此摘同一个循环读取源调用会少56字节。更新树即使位于stage/retired位置，其namespace绑定marker读取也归catalog_io；transaction_io中的stage marker特指共享协议及owned-object的transaction.owner/object.owner传输。
- 恢复时三个生产文件摘要：ownership.rs为779dcf1b0f6acd45cd9a58305de80e399b440303eecda42063db7deec84b0fb3，access.rs为8b27b5dddb8c0f02ae07d49a8a35f168bef47c5b3bd0db5b9b0c40f50f8dbe80，application_update/tree.rs为61f36660f8883c21fd00ce09db790dacc2b0a2ee3974f722e7692c07541fae9b。摘线后仅补测试显式宏import及别名专项持锁，生产字节复核仍一致；该测试整理后的完整216文件快照已在正式冻结session39964通过，见以下矩阵。

| 冻结分组 | passed / failed / ignored | 测试秒数 | 命令秒数 |
|---|---:|---:|---:|
| accounting_ | 95/0/0 | 100.70 | 121.609 |
| namespace_catalog | 16/0/0 | 104.03 | 105.469 |
| ownership | 14/0/0 | 15.74 | 16.656 |
| access | 21/0/0 | 52.07 | 52.438 |
| default_acl | 15/0/0 | 32.36 | 33.312 |
| transaction | 10/0/0 | 2.81 | 3.766 |
| install | 12/0/0 | 65.30 | 66.156 |
| application_update | 22/0/0 | 459.75 | 462.156 |
| application_update::format_tests | 7/0/0 | 12.34 | 14.094 |
| script_language::fs_command_tests | 12/0/0 | 30.46 | 62.047 |
| accounting_cli | 6/0/0 | 34.83 | 49.531 |

- 正式冻结39964 exit0，MARKER_RELEVANT_FREEZE_OK；严格全目标Clippy单次子进程CARGO_INCREMENTAL=0，exit0、warnings0（26.297s）。默认cargo build --offline通过（22.375s），五生产/三新专项/CLI共九文件rustfmt --check通过（4.047s）。git diff --check通过（0.656s），25项既有LF/CRLF提示如实保留，未改core.autocrlf。
- 216个src/tests Rust与Cargo文件前后SHA-256均为1a69c3f6cf000a9f3b3be0980900c3c03b15ebd8f1ed6ab91c7e3d824ceab833。回归为上述11组去重相关测试230/0/0，非all-targets全量测试；不外推Linux原生或真实断电。工具断连后本轮续读同一session收回终态，没有重跑已通过分组或篡改阶段结论。
- 本轮未提交、推送、清理或改系统设置；下个范围先区分archive控制记录、ledger、archive payload与共享stage，不将全部read_bytes误计为intent。

<a id="accounting-application-versions-2026-11-26"></a>
### 应用version ledger与archive直接读取IO（2026-11-26）

- complete（Windows受影响冻结范围），第7项整体仍in_progress。新增application_version_io_scope = ProcessFamilyApplicationVersionSinceOpen和application_version_io，八个事件IO通道各自有明确范围；不重定义既有catalog/transaction scope，不改磁盘格式或新增缓存。
- [版本协议reader](../src/filesystem/application_update.rs)的12个现有直接读取源调用覆盖V1/V2 ledger，archive owner、V1/V2/V3 manifest、校验与材料化payload、已有归档比较/摘要、残缺及完整stage清退、retired清退、恢复依赖及登记摘要、legacy Preparing/Ready摘要，含[见证前置manifest读取](../src/filesystem/application_update/archives.rs)。保留open_record的原路径/链接/类型门和128/MAX_RECORD/声明payload长度上界，最多多读1字节判超长；前置拒绝不造IO，后续规范性、摘要或见证失败保留已传输字节。
- 所有archive member及ledger写入原本就经publish_protocol_locked，其shared stage写入/复核仍只计transaction_io；hard link、rename、unlink、sync、目录枚举和metadata查询不虚构内容字节。更新树namespace owner marker继续归catalog_io，操作pending继续走独立transaction reader，普通Host payload不双计。archive清理位置叫stage不改变该处直接archive owner/manifest/payload读的归属。
- [DataRoot family接线](../src/filesystem/backend.rs)让clone共享计量器、独立open/进程重置。[统一报告](../src/filesystem/accounting.rs)在资源及应用配额测量后采样，包含自身ledger/archive读取；[fsstat](../src/script/fs_commands.rs)展示完整scope和PayloadIo。不是Host物理设备IO、跨进程持久累计或私有协议全空间。
- [16项核心专项](../tests/filesystem/accounting_versions.rs)session22757已16/0/0、14.43s；覆盖V1/V2 ledger/legacy archive、真实V3 stage、重复校验/材料化、空payload EOF、坏格式/非规范/超长、同字节替换见证、digest错误、部分/完整stage与retired清退、clone/open隔离和报告自身/拒绝读取。首轮12项8.61s通过，但有一个未使用测试import告警；后续16项复验无该告警，未降低lint。
- [真实CLI](../tests/accounting_cli.rs)三进程同操作重启/基线对照session30168已1/0/0（13.68s），app version相对fsstat基线精确多读一次ledger，配置/根外sentinel/归档字节和活动payload保持；[脚本scope守卫](../tests/script/fs_commands.rs)1/0/0（1.11s），VERSION_CLI_FIRST_OK。两命令exit0但库编译报告增量缓存finalizing os5告警，未声称零告警或已根治；后续子进程单独关闭增量编译。必要性摘线及下述正式冻结现已完成；首验告警仍保留，不改写为零告警。
- 其余直接私有协议IO、Host物理分配、私有协议全空间、其他family/进程旧代、跨进程持久IO及块池全局发现/空间/驻留仍未完成；第8—11项按原顺序保留。marker的216文件/230项、intent的213文件/206项均仅对应各自历史快照。
- 清单就地修订（后续lease增量）：本节version冻结时发现而尚未接计量的[host_locks](../src/filesystem/host_locks.rs) open catalog/retiring owner/lease、[scope](../src/filesystem/scope.rs) task lease、[task_status](../src/filesystem/task_status.rs)状态探测和[sealed_images](../src/filesystem/sealed_images.rs) image_key_as，现已由[租约/密钥增量](#accounting-lease-protocol-2026-11-26)接入并验收；原“尚未实现”判定仅适用于当时version快照。[backend](../src/filesystem/backend.rs)初始根标记读取仍在family构造前，不并入SinceOpen；此清单不是穷尽全IO审计。

- 必要性实验（四处接线，五个验证命令）已完成：reader摘线编译成功、Cargo101，16项中2项无内容IO/共享stage隔离仍绿，14项读取业务断言精确转红；clone接线和报告快照接线各Cargo101、0/1。展示接线摘除后脚本和真实CLI各Cargo101、0/1，准确命中新scope字段断言；真实CLI仍跑三个独立进程。

| 摘线业务守卫 | 应计/报告字节 | 摘线后实计/报告字节 |
|---|---:|---:|
| V1 ledger直接读取 / clone共享 / 报告自身读取 | 各65 | 各0 |
| 非法ledger首例 | 7 | 0 |
| legacy archive读取首例 | 464 | 0 |
| V3 manifest校验 / 坏payload摘要 | 各874 | 各0 |
| 已有archive比较及摘要 | 1715 | 0 |
| 坏owner上界 | 129 | 0 |
| 同字节替换owner witness后拒绝 | 867 | 0 |
| payload超长上界 | 875 | 0 |
| 残缺stage清退 | 33 | 0 |
| 完整stage清退 | 907 | 0 |
| retired archive清退 | 1291 | 0 |

- 数字是首个失败断言所测调用总量，不是各文件固定长度或所有循环分支的枚举；同一专项后续分支由原版正向验证。测试夹具V3 owner33、manifest417、payload7字节，重复manifest读取分别计量。reader一组14红加clone、快照、脚本、真实CLI各1红为18次预期失败，涉及16个不同测试名（clone/快照复用reader组中的专项），重复脚本补验不累计。
- 包装修订留痕：首批session75876在脚本已精确0/1后，错误要求自定义assert!输出必须含assertion而提前停批；finally四文件均已恢复。补验session4333以实际源码panic行（格式整理前脚本30、CLI135）及报告缺失该scope字段双重确认，各proof全true，VERSION_NEGATIVES_OK，exit0。不是引擎失败或测试阈值修改。
- 四生产文件摘线前后SHA-256核验：application_update.rs为1e22a11750ea47963c2eb06f8c4235c321713a5c9c5550e4541ef694f9fd4df6；backend.rs为b3e68d97af2c14b2c1e49b7de2983482a158280c95456d84236e755814811c91；accounting.rs为3f5b3acacc8605b8b047141ca92388ba01ca27975ef83a0a1982f65426dcb155；script/fs_commands.rs为de0f2453fda7fa252431ccad9b589a9b3b44a99ad63fdfa9d1f34925f294ebfc。恢复后仅导出及新scope断言片段整理格式，完整217文件快照session71453正式冻结通过，SOURCE_BEFORE/SOURCE_AFTER均为c0eda11f94cba5f42a8adb959e7c5528f52346b1815b73b1e037146d6091f650。

| 正式冻结命令过滤组 | passed / failed / ignored | 测试秒数 | 命令秒数 |
|---|---:|---:|---:|
| --lib accounting_ | 111/0/0 | 138.29 | 237.312 |
| --lib filesystem::tests::application_update:: | 22/0/0 | 502.90 | 504.204 |
| --lib filesystem::application_update::format_tests:: | 7/0/0 | 10.90 | 12.140 |
| --lib filesystem::tests::application_quota:: | 12/0/0 | 87.02 | 87.344 |
| --lib filesystem::dependency_update_tests:: | 7/0/0 | 157.21 | 158.203 |
| --test script_language fs_command_tests:: | 12/0/0 | 22.34 | 85.375 |
| --test accounting_cli | 7/0/0 | 43.08 | 52.047 |

- 正式冻结session71453 exit0，VERSION_RELEVANT_FREEZE_OK TESTS 178。严格cargo clippy --offline --all-targets -- -D warnings通过（56.688s），默认cargo build --offline通过（43.141s），均warnings0；所有Cargo子进程单独设置CARGO_INCREMENTAL=0，不修改持久环境或缓存权限。首验的增量缓存os5根因仍未确定，不将该绕开写成根治。
- 五整文件rustfmt --check通过（0.312s）：accounting.rs、backend.rs、application_update.rs、accounting_versions.rs、accounting_cli.rs；既有未全局格式化文件仅检查真实改动片段：filesystem.rs的accounting导出、script/fs_commands.rs的新字段展示、tests/script/fs_commands.rs的新scope断言，三个SCOPED_FORMAT_OK均通过，不重排周边代码。
- git diff --check exit0（0.156s），30条LF/CRLF提示如实保留，未更改core.autocrlf。217个src/tests Rust与Cargo文件前后SHA-256均为c0eda11f94cba5f42a8adb959e7c5528f52346b1815b73b1e037146d6091f650；五文档变动不属于源码摘要集合。
- 178是表中七组去重总数，包含新增16项核心和新增CLI1项（三进程）及加强的既有脚本守卫；不是all-targets全量测试。矩阵与marker的11组230项不同，加入应用聚合配额/依赖更新恢复，不累计各批数字，也不沿用旧快照证明新能力。Linux原生、真实断电和最新完整Windows矩阵仍未完成。
- 本增量实现、必要性对照及五文档收口完成；第7项整体仍in_progress。修订：当时安排的open catalog、task lease/status及image key直接IO已由后续[租约增量](#accounting-lease-protocol-2026-11-26)完成，其余全空间/跨family/跨进程/块池边界保持。未提交、推送、合并、清理、创建定时任务或修改系统配置。
- 收口审计：五文档403项本地路径/锚点missing []，执行清单逐项为1—11；最终217文件源码摘要c0eda11f94cba5f42a8adb959e7c5528f52346b1815b73b1e037146d6091f650再次匹配，git diff --check exit0。第7项整体仍in_progress，本次version增量完成。


<a id="accounting-lease-protocol-2026-11-26"></a>
### Host open/catalog、task lease与image key直接IO（2026-11-26）

- complete（Windows受影响冻结范围），第7项整体仍in_progress。新增lease_io_scope = ProcessFamilyLeaseProtocolSinceOpen及lease_io；当前九个事件IO通道各自声明范围，不将事件字节称作宿主物理设备IO，不更改磁盘格式或增加依赖。
- [open catalog/container](../src/filesystem/host_locks.rs)：直接open.catalog读取及拿到锁后对container owner/payload/witness的逐项校验归lease_io；空/缺失catalog和内容IO前的类型、大小、链接/绑定拒绝不虚构读取。所有V1/V2/V3/V4/V5解析、MAX_BYTES+1上界及原恢复/回收门保持。
- 容器先行共用transaction-owner helper检查仍归transaction_io；后续持锁逐项读取owner归lease_io。这是两次独立真实读取，各次只经过一个meter。open.catalog及owner/payload的发布stage写入仍只归transaction_io；witness硬链接不虚构复制字节。
- [task lease](../src/filesystem/scope.rs)创建时直接write_all、恢复时拿锁后的有界读取，以及[task status](../src/filesystem/task_status.rs)可恢复性探测时拿锁后的有界读取归lease_io。保持129字节上限与lock_magic/uid精确校验；WouldBlock只证明LeaseHeld/live，不读取内容，也不新增read_calls。MissingLease/目录类型拒绝不计内容IO；超长/坏内容读取后仍Unconfirmed/deferred并保留实际字节。
- [image key](../src/filesystem/sealed_images.rs)是受管文件内容，image_key_as的直接读取归现有host_payload_io。权限、UserData/Host、owner/mode/OwnerRequest、公共绑定和Host锁门仍在内容IO前；take33上界与必须32字节门不变。Zeroizing容器保持，计量/命令输出仅含计数，不记录或展示密钥字节。
- [DataRoot family](../src/filesystem/backend.rs)克隆共享计量器，独立open/进程重置；[公开类型](../src/filesystem.rs)、[AccountingSnapshot](../src/filesystem/accounting.rs)和[fsstat](../src/script/fs_commands.rs)均接入独立scope与真实快照。bootstrap根标记在family构造前读取，明确不并入SinceOpen；不改变启动协议或授权边界。
- [租约核心16项](../tests/filesystem/accounting_leases.rs)首验session77206为16/0/0、13.47s；覆盖legacy空catalog、V5应用行、缺失/类型/超长前置拒绝、语义拒绝不退款、shared stage归属、活/死文件/cwd/应用租约、同字节替换witness、Pending/Retiring残缺容器、clone/open隔离、报告scope、task创建/存活/状态/坏内容/有效恢复。
- [密钥核心4项](../tests/filesystem/accounting_keys.rs)复验session8371为4/0/0、6.46s；覆盖重复32字节读取、空/31/33/200字节与33上界、管理员/类别/mode/排他锁前置拒绝和family隔离。首验3/1的原因是夹具用只读FD申请排他锁，被FileObject::set_lock的HandleWriteDenied门拒绝；读门后仅改ReadWrite夹具，未修改生产门或阈值。
- [真实CLI](../tests/accounting_cli.rs)session8371为1/0/0、12.82s，内部三个独立进程：首进程16次cat后的计量高于同进程初始样本，重启样本低于累计样本且等于第三进程基线；fixture.env、根外sentinel及payload字节保持。[脚本scope守卫](../tests/script/fs_commands.rs)1/0/0、0.97s；LEASE_KEY_CLI_FIRST_OK。首验Cargo子进程已单独CARGO_INCREMENTAL=0，未出现增量缓存告警，不据此认定历史os5根因已修复。

- 必要性对照session72873完整exit0，LEASE_NEGATIVES_OK 10：九处接线、十个命令各自单独摘线；每轮编译成功、Cargo101、running 1 test、精确0 passed/1 failed，并命中原业务断言。前八路是数值等式失败，两路展示是新scope字段缺失；共十个不同测试名，不把编译错误算反例。

| 单独摘线 | 应计字节 | 摘线后实计字节 |
|---|---:|---:|
| open catalog直接reader | 42 | 0 |
| container持锁逐项reader | 212 | 136（仅catalog，缺owner24及两次lease26） |
| task lease直接write_all | 24 | 0 |
| task恢复reader | 24 | 0 |
| task status reader | 24 | 0 |
| image_key_as两次读取 | 64 | 0 |
| clone family共享 | 42 | 0 |
| AccountingSnapshot采样 | 42 | 0 |
| renderer脚本scope守卫 | 字段应存在 | 缺失，0/1 |
| renderer真实三进程CLI | 字段应存在 | 缺失，0/1 |

- 数字为各专项首个断言的调用量，不是所有文件/分支固定长度；保留原格式、锁、类型、链接/绑定、uid和恢复门，未放宽判据。每轮finally恢复原bytes并核对SHA-256；七文件最终逐项恢复如下，之后仅执行只读验收：

| 生产文件 | 摘线前/恢复后SHA-256 |
|---|---|
| src/filesystem/host_locks.rs | e09bb98541497492a99221bbd88a54fc0233c85c3600bd93a9f38a4ddf55140e |
| src/filesystem/scope.rs | c5e0c46bf7c334aa24fa81f2c810db860f854396668e8dff1e0c470596da907e |
| src/filesystem/task_status.rs | e2e30b38276a210b4bd43684349649abc5b1a547676bb9f0406fb2e48fcf953c |
| src/filesystem/sealed_images.rs | 6c74c07cee682a73f52fbeddce31ab2a6273cbba1154ef247b2626a994b86ee1 |
| src/filesystem/backend.rs | 0cb35d4eb04c2d2fc0e89ed6c9ed23ee84162718dee23151a858c49cfe3bad5c |
| src/filesystem/accounting.rs | 209a52b4eaef26ece0970527e4fc44ad149c6afcbe9f7231a77ec76a5b4cf3f2 |
| src/script/fs_commands.rs | 98cc8e976c7c583b3f0f07bc6573e56f14ef192eedbdd559907bc0f27aa331e3 |

| 正式冻结命令过滤组 | passed / failed / ignored | 测试秒数 | 命令秒数 |
|---|---:|---:|---:|
| --lib accounting_ | 131/0/0 | 130.56 | 186.922 |
| --lib filesystem::tests::host_locks:: | 13/0/0 | 183.08 | 184.250 |
| --lib filesystem::tests::access:: | 21/0/0 | 53.59 | 54.875 |
| --lib filesystem::tests::system_providers:: | 13/0/0 | 7.06 | 8.438 |
| --lib filesystem::tests::host_symlinks:: | 11/0/0 | 68.82 | 69.406 |
| --lib filesystem::tests::block_store:: | 10/0/0 | 8.38 | 9.516 |
| --test script_language fs_command_tests:: | 12/0/0 | 35.74 | 75.000 |
| --test accounting_cli | 8/0/0 | 45.73 | 58.687 |

- 正式冻结session53885完整exit0，LEASE_RELEVANT_FREEZE_OK TESTS 219。cargo clippy --offline --all-targets -- -D warnings零告警通过（37.906s），cargo build --offline零告警通过（36.578s）；八组219项是去重的相关回归，包含20项新增核心及1项新增CLI（三进程），脚本是在既有守卫上加强，不把Clippy全目标冒充全目标测试。
- 八整文件rustfmt --check通过（0.406s）：accounting.rs、backend.rs、host_locks.rs、scope.rs、sealed_images.rs、accounting_leases.rs、accounting_keys.rs、accounting_cli.rs；filesystem.rs的accounting导出、script/fs_commands.rs新展示、tests/script/fs_commands.rs新断言、task_status.rs新读取表达式四段SCOPED_FORMAT_OK，保留既有长签名和周边格式。
- git diff --check exit0（0.187s），35条LF/CRLF提示保留，不算Rust告警，不改core.autocrlf；各Cargo子进程单独CARGO_INCREMENTAL=0，未改持久环境或缓存权限。
- 219个src/tests Rust与Cargo文件SOURCE_BEFORE/SOURCE_AFTER的SHA-256均为cc23b836272838a230919ec4b2b7783364fe138a473c2a5d2cca8d5da3859464；文档不在该集合内。九处接线必要性实验结束后未再改源码，最终五文档收口后另行复核同一摘要。

- 以上仅证明列明的Windows受影响矩阵；version的217文件/178项、marker的216文件/230项均是各自历史快照，不累计也不外推当前全目标测试、Linux原生或真实断电。
- 修订（2026-11-27）：[当前Host命名空间控制记录空间](#accounting-namespace-control-space-2026-11-27)已实现，但本节lease的219文件冻结不覆盖它。第7项未完：Host物理分配、全私有协议空间、其他family/进程持有旧代、跨进程持久IO和块池全局发现/空间/驻留。bootstrap以及尚未穷尽审计的其他直接IO保留边界；本次补齐上轮逐段发现的四处post-open缺口，不宣称全IO审计完成。第8—11项保持原顺序；本轮不提交、推送、合并、清理、建定时任务或修改系统配置。

- lease收口审计：五文档422项本地路径/锚点MISSING []，执行清单逐项1—11；最终219文件源码摘要cc23b836272838a230919ec4b2b7783364fe138a473c2a5d2cca8d5da3859464再次匹配，七个摘线文件原bytes仍一致，git diff --check exit0。lease增量complete，第7项整体仍in_progress。

<a id="accounting-namespace-control-space-2026-11-27"></a>
### 当前Host命名空间控制记录空间（2026-11-27）

状态：本增量complete（Windows受影响范围）。源码、专项、必要性、配对验收及五文档收口完成；第7项整体仍为in_progress。

#### 实现、单位与验证门

- [空间实现](../src/filesystem/accounting_namespace.rs)新增NamespaceControlSpace、NamespaceControlSpaceScope::CurrentNamespaceControlRecords和ProtocolSpace；后者只含records及logical_bytes，使用checked arithmetic，add失败时不改变原值。它是当前协议记录空间，不是Host物理分配、文件系统全空间或IO累计。
- [目录表采样](../src/filesystem/namespace_catalog.rs)复用现有owner_store_state/load_owner_catalog、V1 access reader及V2 joint reader；保留有界解析、格式验证和task归属一致性，再采样活跃记录的metadata长度。有效store不存在时明确为零；损坏、链接/类型异常或绑定失败传播错误，不降级为零或跳过后拼半份报告。

| 分量 | 计数规则 | 不计内容 |
|---|---|---|
| catalogs | V1：store.owner + catalog + 存在时的access.catalog；V2：store.owner + namespace.catalog | 缺失的V1 access.catalog不是空文件；V2不把旧V1目录表再相加，入口原有迁移/残留门仍生效 |
| file_markers | 当前files catalog逐个alias先过verify_public_binding，再按(ObjectId, storage_generation)只计一次私有marker | 公共payload别名、载荷字节、旧代/孤儿/未登记marker |
| directory_markers | 当前access catalog的每个目录先过原verify_directory_unlocked类型、双marker内容及OS身份门，只计一份私有marker | 与其hard link的公共.elara-dir-owner名称不再计第二份 |
| total | 上述三个互斥协议角色的checked sum | 不宣称物理inode/已分配块的union，不与资源/应用等重叠视图相加 |

- [文件绑定门](../src/filesystem/ownership.rs)未改；[目录门](../src/filesystem/access.rs)仅扩为同filesystem模块内可见，未更改内容或授权API。每个alias均须校验，即使其代已经计过；内容相同但独立的目录marker仍拒绝。没有目录扫描、文件名前缀/magic猜测认领或新增持久格式/依赖。
- 采样使用现有NamespaceGuard且先require_root，不重新获取namespace锁，不保留FileObject或新增长期缓存。保证范围沿用合作式namespace门，不是对恶意宿主或多个后端的原子快照；报告入口仍执行原有恢复，采样自身只读。
- 代价明确：新采样增加有界目录表与marker验证读取和metadata查询；这些真实读取仍计入catalog_io。V1 access或V2 joint为取得各自已验证视图会有重复读取，每次传输单独计数；metadata/open/锁探测不会虚构内容IO。报告在采样后取事件快照，包含自身读取，Host payload与transaction等通道不重计。
- [统一报告](../src/filesystem/accounting.rs)新增namespace_control_space；[命令适配](../src/script/fs_commands.rs)逐值显示namespace_control_space_scope、namespace_catalog_space、namespace_file_marker_space、namespace_directory_marker_space及namespace_control_total。空间是当前持久状态，独立open/进程可重新采样，不沿用family事件计数的重置语义。

#### 专项与必要性证据

- [13项核心专项](../tests/filesystem/accounting_namespace.rs)：不存在store、V1缺失/存在空access、V2与独立重开、别名去重且逐alias验证、目录hard link去重/相同字节身份拒绝、坏marker/store/catalog拒绝、旧FD/孤儿排除、查询精确IO、异root guard和溢出原子性。首次8702为13/0/0（15.28s）；移除一个未使用导入后52166为13/0/0（24.42s）。
- [真实CLI](../tests/accounting_cli.rs)新增一项、内部三个默认程序进程：V1后查询、升级V2后查询及再次启动，五字段与API快照逐值核对；catalog记录3→2，文件/目录marker各1。52166实测1/0/0、16.65s；[脚本scope守卫](../tests/script/fs_commands.rs)1/0/0、1.62s。配置仅fixture.env、独立target/test-data根；配置和根外sentinel逐字节核验，不打开真实.env。重复专项不累计为新增测试。
- 必要性：五处接线、六条命令，五个不同测试名（同一legacy专项分别验证catalog/file-marker两处）。四路数字断言及两个展示断言都在成功编译后Cargo101、精确0 passed / 1 failed / 0 ignored；不摘原业务门、不改测试或阈值。

| 仅摘计量接线 | 应计→摘线后 | 业务证据 |
|---|---|---|
| catalogs采样赋值 | 2条/263字节→0/0 | legacy目录表断言转红 |
| file marker字节 | 1条/27字节→1/0 | 文件marker精确断言转红 |
| directory marker字节 | 1条/28字节→1/0 | 目录marker精确断言转红 |
| snapshot total | 4条/491字节→0/0 | API报告与原采样不相等 |
| fsstat展示（脚本/真实CLI） | 均缺新scope及分量 | 原源码scope断言各0/1 |

- 17291四路核心及脚本反例已读终态；展示脚本准确命中原源码43行，但包装误要求自定义panic正文再包含缺失字段名，提前结束。已对照原断言行和输出确缺scope复核；1729仅补CLI展示反例，按原91行断言核验、exit0。两批finally三个生产文件原bytes/SHA-256一致；未把包装失败算作生产失败或放宽测试。其余包装修订留在本机会话执行账本（不随仓库发布）；正式状态见[交付清单](#filesystem-v1-delivery-2026-11-28)。
- 保全校验：在内存撤去本轮代码增量、排除两新增源码文件后，原219文件SHA-256精确回到cc23b836272838a230919ec4b2b7783364fe138a473c2a5d2cca8d5da3859464。该检查没有回写旧源码，证明此前dirty原字节没有被本轮混改。

#### Windows配对验收

- 六组测试与默认build在53970成功完成；严格全目标Clippy -D warnings为exit0、warnings0（35.594s）。Cargo仅子进程CARGO_INCREMENTAL=0，保留宿主设置与原增量缓存；不宣称既有os5根因已根治。

| 过滤范围 | passed/failed/ignored | 测试秒数 | 命令秒数 |
|---|---:|---:|---:|
| cargo test --lib accounting_ | 144/0/0 | 785.83 | 877.859 |
| cargo test --lib filesystem::namespace_catalog::tests:: | 16/0/0 | 226.88 | 230.688 |
| cargo test --lib filesystem::tests::access:: | 21/0/0 | 59.21 | 59.843 |
| cargo test --lib filesystem::tests::host_symlinks:: | 11/0/0 | 87.29 | 87.766 |
| cargo test --test script_language fs_command_tests:: | 12/0/0 | 24.64 | 81.109 |
| cargo test --test accounting_cli | 9/0/0 | 91.66 | 101.172 |

- 六组用例名按二进制去重，合计213/0/0；新13项已包含在144项accounting组中，不再累加。它是受影响回归，不是all-targets全量测试；Linux原生及真实断电未验证。
- 默认cargo build exit0、warnings0（54.578s）；四整文件rustfmt及五个实际改动片段校验通过。53970整文件格式检查命中namespace_catalog.rs旧349行多行reader写法，包装exit1；基线逆向摘要证明旧段未被修改。独立预检还发现脚本通用assert前缀会误匹配旧21行，原批未执行到该片段；最终QA改为只检查namespace新增方法、以唯一字段确定脚本起点，exit0。源码/测试零改动，同一221文件摘要不变，没有重跑或放宽业务测试。
- 221文件SOURCE_BEFORE与修正检查器最终SOURCE_FINAL_AFTER均为2417421185d9b7218ac4a96f7144190a1a76b1083a2747f72bfc782fbc83f801；三个必要性摘线生产文件原bytes/SHA-256仍一致。Git diff --check exit0；LF/CRLF提示如实保留，不计作Rust编译告警、不改core.autocrlf。
- 上述矩阵覆盖src/tests/Cargo.toml/Cargo.lock的同一221文件版本；更早lease、version和marker证据均是历史，不外推当前完整Windows矩阵。

#### 剩余范围

- 本增量仅认领当前命名空间控制记录。其他私有协议空间（日志body/journal/metadata、事务stage/intent/lock、lease、应用archive/ledger等）及未登记/退休记录仍不在此scope；普通/私有协议全空间、Host物理分配、其他family/进程保留旧代、跨进程持久IO和块池全局发现/空间/驻留仍未完成。bootstrap及其他直接IO也未完成穷尽审计。第8—11项继续按原顺序保留；本轮不提交、推送、合并、清理、建定时任务或改系统配置。

- namespace收口审计：五文档440项本地路径/锚点MISSING []，执行清单严格1—11；221文件最终SHA-256 2417421185d9b7218ac4a96f7144190a1a76b1083a2747f72bfc782fbc83f801与冻结起点一致，三个摘线生产文件原bytes仍匹配；四整文件/五改动片段格式及git diff --check均exit0。新增权威章末的一处多余空行已由差异检查抓出并仅去除末空行，随后复核通过。Git的35条LF/CRLF提示保留，不算Rust告警。该空间增量complete，第7项整体in_progress，第8—11项顺序不变。

<a id="accounting-open-lease-control-space-2026-11-27"></a>
### 已登记open lease控制记录空间（2026-11-27）

状态：本增量complete（Windows受影响范围）。十处接线十一命令必要性及原bytes恢复完成，232文件配对63707十一组去重308/0/0、严格全目标Clippy/默认build零告警、同套格式与前后源码摘要一致；默认程序新建/重开双进程通过。第7项整体in_progress，第8—11项pending。

#### 入口与范围

- [采样实现和公开类型](../src/filesystem/accounting_lease_space.rs)、[共享原恢复前置门](../src/filesystem/host_locks.rs)、[快照/API](../src/filesystem/accounting.rs)、[facade导出](../src/filesystem.rs)。管理员API为accounting_with_open_lease_controls_as；[命令适配](../src/script/fs_commands.rs)与[shell help](../src/shell.rs)新增fsstat leases，无额外参数。
- scope为RegisteredOpenLeaseControlRecords。只计原解析门验证的当前open.catalog实际逻辑长度、其已登记container中原门验证的transaction.owner长度。按协议角色给records/logical_bytes，total用checked combine；它不表示硬链接去重后的物理union，也不包含目录分配。
- catalog以NotPublished/Published区分合法缺失与已发布；合法空catalog仍计1条及真实编码长度。rows分别给Pending/Held/Retiring数量；missing_containers、ownerless_containers分别表示原门允许的Pending/Retiring残缺状态。Held缺容器或缺件仍整份拒绝。
- payload_space固定使用Unvalidated { registered_rows }：登记和长度检查不能证明payload/witness内容或身份。采样不打开它们、不探测活锁、不回收；同长度坏内容或脱离原硬链接的witness可通过这个窄控制范围，原恢复内容/身份门仍会拒绝。task lease、未登记容器、未知文件、stage/intent/退休孤儿及物理分配都被排除。
- 复用inspect_open_lease_container：原恢复循环中的目录/成员/类型/链接/Pending顺序/Held完整性/owner内容/payload长度门原序抽出；原锁、controlled_binding、内容验证、Retiring持久化和清退逻辑留在恢复流程。catalog最多256行、每容器最多3成员，仍用原有界读取和语义门。
- 内部ProtocolSpaceSelection枚举替代三个互斥bool；既有公开API及默认fsstat保持各自选择，新字段在默认及未选该scope的模式为NotSelected；2026-11-27后续registered组合查询也选择该scope，见[组合查询修订](#accounting-task-and-registered-space-2026-11-27)，原冻结数字不外推。采样发生在IO快照之前，自身实际catalog读取归lease_io，owner验证归transaction_io；不另建长期缓存。既有namespace门仍可创建事务store/lock并执行namespace目录表恢复，因此整条公开API不承诺绝对无写入，租约采样本身不发布/恢复/删除租约记录。

#### 首验与判据

- [核心17项](../tests/filesystem/accounting_lease_space.rs)：无catalog、四种合法空格式、File/Directory/Application三域活租约、两类残缺计数、owner-only、Held缺失/缺件、Pending顺序、未知成员/错误类型、owner坏内容及limit+1、payload长度、未验证同长度内容/脱离witness、未登记排除、坏catalog、guard/root与管理员前置、默认不选和family重采样。
- [脚本2项](../tests/script/fs_commands.rs)逐字段核对8行输出、默认不选、多参数拒绝，坏catalog无半份stdout；[真实CLI](../tests/accounting_cli.rs)用父进程实际持有lease，子进程启动恢复后连续查询、参数拒绝、释放后重开，保全配置及根外sentinel。该项内部四次启动独立程序，属于1个测试，不重复累计。
- 53158核心17/0/0；91801脚本2/0/0、CLI1/0/0通过。91801随后严格Clippy因新测试useless_vec拒绝，改为数组后严格全目标Clippy复验exit0、零告警，原门与断言均未放宽。
- 修订记录：39530坏catalog脚本首验在写夹具时因owner-store父目录不存在而OS error 3，未执行查询；改为先经公开API建受管文件。工具跨层转义在解析时拒绝，现完整片段统一JSON.stringify，不手拼嵌套换行。唯一性断言阻止过一次模糊test属性插入。均不作为必要性反例。

#### 必要性对照（48558）

- 批次完整exit0：十处接线、十一条精确命令，均先成功编译，再得到Cargo101与0 passed / 1 failed / 0 ignored。只摘计量结果、选择或renderer，不撤业务验证门，不改原断言。catalog长度摘线的unused-variable告警属于故意摘线轮，恢复后的严格Clippy另验零告警。

| 摘除接线 | 原断言实测反例 |
|---|---|
| catalog逻辑长度 | 合法V1空catalog 42字节变0，Published精确值拒绝 |
| container owner长度 | 三域3条/72字节变3条/0字节 |
| total的owner合计 | 4条/410字节变1条/338字节 |
| Held登记行数 | held3变0 |
| missing_containers | 合法缺失2变0 |
| ownerless_containers | 合法缺owner2变0 |
| Unvalidated登记行数 | registered_rows4变0 |
| snapshot选择结果 | 实际采样仍执行，结果改NotSelected，原selected断言拒绝 |
| 默认不选 | 默认强行采样坏catalog，原默认成功断言拒绝 |
| renderer（脚本与真实CLI各一次） | catalog字段名缺失，原逐字段/整组输出断言分别失败 |

- 每轮finally原bytes恢复，最终独立SHA-256：accounting_lease_space.rs 80d8c72e9b4efa319403f10b52b4d9757779ae0e1451a6322204063fe7eaf5d5；accounting.rs a18fe332ee44337ab621fd13d068f34bc3abbd2584c15e03177020b65123e906；fs_commands.rs 7e8f7a032b6a898cff0daa67bedf8c13790f128b8e57fd76c9d479ca9f6af5ac。
- 恢复后232文件摘要9a49a791c729ed71ad8a2d6320bab5d88252557557c9fdd46ff63fe05a41b537。原catalog读写、恢复从锁操作开始的全部尾段、后续登记和锁逻辑与起点字面相同；抽出前置门的原顺序已逐hunk核对。
- 格式工具修订：首轮合成包装把真实16空格命令臂缩到8，rustfmt因此要求另一种折行；现按真实缩进包装，源码不变。恢复后五整文件（核心实现/核心专项、host_locks、accounting、accounting_cli）、facade/脚本新增专项/renderer/命令臂四片段均通过，shell1054CRLF保持。重组冻结包装时一次误删测试循环导致NameError，只跑了diffcheck，不认领测试或冻结。

#### Windows配对验收（63707）

- 63707完整exit0，按测试二进制与测试名去重308/0/0；严格全目标cargo clippy --all-targets -- -D warnings及默认cargo build均exit0、零Rust告警。Cargo仅在子进程设置CARGO_INCREMENTAL=0，不改缓存或宿主配置。

| 命令范围 | passed/failed/ignored |
|---|---:|
| cargo test --lib accounting_ | 221/0/0 |
| cargo test --lib filesystem::tests::host_locks:: | 13/0/0 |
| cargo test --lib filesystem::tests::access::host_cwd_ | 5/0/0 |
| cargo test --lib filesystem::tests::execution:: | 5/0/0 |
| cargo test --lib filesystem::tests::resources::application_run_ | 2/0/0 |
| cargo test --lib initialization::tests:: | 8/0/0 |
| cargo test --lib filesystem::tests::application_quota:: | 12/0/0 |
| cargo test --lib filesystem::application_update::format_tests:: | 7/0/0 |
| cargo test --test script_language fs_command_tests:: | 18/0/0 |
| cargo test --test accounting_cli | 14/0/0 |
| cargo test --test host_boundary_cli | 3/0/0 |

- 17项新核心已包含在221项会计组；新脚本2项和CLI1项已在18/14项内，不再另加。原Host lease故障阶段、同字节替换witness、Pending/Retiring中断清退、cwd和应用运行跨进程生命周期均在本轮相关回归中；它不是all-targets全量测试，也不代表Linux原生或真实断电证据。
- 232文件SOURCE_BEFORE与SOURCE_AFTER完全一致：9a49a791c729ed71ad8a2d6320bab5d88252557557c9fdd46ff63fe05a41b537。同一源码下五整文件/四改动片段格式及shell1054CRLF检查通过；git diff --check exit0，35条既有LF/CRLF提示保留，未当作Rust告警或改动换行配置。
- 冻结脚本的命令列表汇总append缩进位于循环外，终行commands仅列最后cargo build；该汇总字段不作为11组证据。循环内逐命令成功/精确数量断言和(binary,test name)去重均实际执行，终态unique=308及源码配对断言通过；上表对应各条实际COMMAND和测试结果，不补造未留存的各组耗时。

#### 默认程序实跑

- 直接运行已构建target/debug/elara-host.exe，显式使用target/test-data下fixture.env；新建和重开独立双进程各连续执行两次fsstat leases再exit 0，完整输出已读，均exit0、stderr空。新建4.531s、重开0.859s，仅记录本机本次耗时，不作性能承诺。
- 此空夹具两次均没有open.catalog：8行空间报告逐字一致，catalog=NotPublished、owner0条0字节、三phase及两类缺失计数全0、payload=Unvalidated { registered_rows: 0 }、total0条0字节。不是活租约烟测；活租约证据来自上表真实CLI，父进程持有1条Held，子进程连续两报catalog1条136字节、owner1条24字节、total2条160字节，查询不清退，释放后重开Held归0。
- 根标记hex 454c4152415f444154415f524f4f545f56310a、显式fixture配置及根外sentinel保全；二进制SHA-256 38194e82fd14d889bc19a5ad1ee932611ed066bb5a8fdbf89c5041e7ba2fb453实跑前后未变，LEASE_SPACE_SMOKE_OK。

#### 既有工作保全

七旧文件起点bytes仅留工具内存。内存撤去本轮七文件变化、排除两新增文件后，原230文件摘要精确回到5a081c63427546e6f9c1fcddd44cf94d06dd44b0c54d7daff31da844724e753f；没有将旧源码回写磁盘。七文件原CR数保留，shell仍1054条CRLF且仅help一行改动。未提交、推送、合并、清理、改系统配置或创建定时任务。

#### 仍未完成

本轮窄控制范围不代表完整租约或全私有协议空间；Host物理分配、其他family/进程旧代、跨进程持久IO、块池全局发现/空间/驻留及根标记以外bootstrap/直接IO穷尽审计仍未完成。第8—11项保持原序，Linux原生、真实断电与最新Windows全量仍待各自验证。

- 租约控制空间收口审计：五文档506项本地路径/锚点MISSING []，执行表严格1—11；232文件最终SHA-256 9a49a791c729ed71ad8a2d6320bab5d88252557557c9fdd46ff63fe05a41b537与63707前后冻结一致。默认binary SHA 38194e82fd14d889bc19a5ad1ee932611ed066bb5a8fdbf89c5041e7ba2fb453匹配实跑；三摘线文件恢复摘要、字面量ord/hex、同套格式和git diff --check均通过，LEASE_SPACE_FINAL_QA_OK。第7项整体in_progress，第8—11项pending；此增量complete（Windows受影响范围），无提交、推送、合并、清理、定时任务或系统配置修改。

<a id="accounting-root-grant-io-2026-11-27"></a>
### 根授权阶段的标记IO（2026-11-27）

状态：本增量complete（Windows受影响范围）。17项新专项、原8项初始化、脚本/真实CLI首验，九处接线十命令必要性及原bytes恢复已完成；230文件配对冻结90807七组去重263/0/0、严格全目标Clippy/默认build零告警、同套格式检查及前后源码摘要一致。默认程序新建/重开双进程的冻结报告通过，第7项整体仍in_progress，第8—11项pending。

#### 入口、归属与冻结时点

- [计量器与公开类型](../src/filesystem/accounting_grant.rs)复用原HostIo/Metered传输计数，新增RootGrantAccounting { scope, io }；[DataRoot](../src/filesystem/backend.rs)保存完成授权时的快照，clone_file_domain逐字复制，不复制成新的授权事件。[AccountingSnapshot](../src/filesystem/accounting.rs)返回同一份root_grant_io；[fsstat](../src/script/fs_commands.rs)各模式均显示root_grant_io_scope和root_grant_io，无新增参数。[公开导出](../src/filesystem.rs)同步。
- RootGrantIoScope将两条入口逼进类型：DirectOpenRootMarkerValidation只含DataRoot::open/from_granted_directory的根标记内容验证；PreparedRootMarkerTransfersAndValidation含[prepare_open](../src/initialization.rs)的原有标记读取或创建，以及同一pinned Dir交接后DataRoot的第二次验证。已有根的两次实际读取都计数，新建根的写入和交接读取都计数。
- 原路径、祖先/目录/链接、标记类型、精确内容、limit+1、有界创建、sync、namespace恢复和capability边界全部保留；不通过另开ambient路径补数，不省略原二次验证。只包装原内容传输，没有额外根标记读取、写入或缓存。根标记内容仍为ELARA_DATA_ROOT_V1加换行，共19字节。

| 入口及状态 | scope | 正常read_calls / bytes_read | 正常write_calls / bytes_written |
|---|---|---|---|
| DataRoot::open已标记完整根 | DirectOpenRootMarkerValidation | 2 / 19（含EOF） | 0 / 0 |
| prepare_open新建/认领空根 | PreparedRootMarkerTransfersAndValidation | 2 / 19 | 1 / 19 |
| prepare_open已有/补全归属根 | PreparedRootMarkerTransfersAndValidation | 4 / 38 | 0 / 0 |

- 该字段是本次成功授权的冻结事件证据，不是第十条SinceOpen累计通道，也不是全进程bootstrap总账。后续查询、文件读写、capability clone与恢复不会增加它；独立open重新计量自己的验证，bootstrap与直接open不可按同一scope混比。原九条SinceOpen通道保持独立，根标记不重复记入host_payload_io、transaction_io或catalog_io。
- PayloadIo仍统计真实底层Read/Write调用（包括EOF、错误、部分成功后失败）；Take在limit耗尽时合成的0不虚构底层调用。超长坏标记最多读20字节，缺失/目录/链接等在内容读取前的拒绝不产生内容调用。失败前计量在内部meter保留用于验证；公开入口失败仅返回原FsError，不返回DataRoot，也不公开或持久化失败授权计数，不能把“无成功报告”当作“没有发生IO”。
- 不含metadata、目录枚举/创建、sync、rename/unlink、内核缓存或物理设备流量；prepare_open成功后的recover_transactions继续记原SinceOpen通道。不是跨进程持久统计、Host空间或私有协议空间采样；其他直接IO仍需继续审计。

#### 首验与边界守卫

- [9项根授权专项](../tests/filesystem/accounting_root_grants.rs)：直接open精确调用/字节及九通道零污染，clone冻结和独立family，报告/管理员门，超长标记limit+1，缺失/目录marker在内容前拒绝，后续目录失败保留已读字节，Read/Write部分成功后报错仍保留3字节与1次错误。75881完整exit0，9/0/0（0.20s）。
- [8项bootstrap专项](../tests/filesystem/accounting_bootstrap.rs)：新建、认领空根、已有、补全归属根，坏标记保全，非空未归属拒绝，目录marker，以及初验后被夹具改坏而在最终交接门失败（19+3字节全部保留）。75881完整exit0，8/0/0（0.78s）；原initialization::tests::八项8/0/0（0.52s），包括真实junction/祖先交换的capability控制实验。
- [脚本专项](../tests/script/fs_commands.rs)覆盖默认/transactions/versions的冻结报告与arity拒绝，5899中1/0/0（1.09s）；[真实CLI](../tests/accounting_cli.rs)三个独立进程覆盖新根和已有根各两次查询、直接open作对照，以及第三进程坏根启动exit2且无计量报告，1/0/0（7.10s）。fixture.env与根外sentinel逐字节不变。
- 五整文件与新增导出/构造/签名/脚本/renderer片段格式预检通过，不全局重排旧初始化模块；七旧文件原bytes压缩只放工具内存，后续做既有dirty保全和配对源码冻结。

修订记录：初次口头/文档将根标记长度口算成18字节；必要性首路原断言回显19字节，回读ROOTFS_DEFAULTS.marker_contents并按len/hex核验后就地改为19字节，双读38字节，上界20字节，后段夹具失败为19+3字节。实现与所有测试从一开始均取原字节串len，未改原断言、阈值或格式。

#### 必要性对照与恢复

87574完整exit0，ROOT_GRANT_NEGATIVES_OK 9 10：九处接线、十条命令、七个不同测试名，全部成功编译后Cargo101，精确0 passed / 1 failed / 0 ignored。仅摘计量、交接、scope或展示接线，原路径/类型/内容/有界读取/最终二次验证门及测试原断言均保留；每轮finally恢复原bytes。编译与包装失败不计作必要性证据。

| 摘线 | 应有结果 → 摘线后 | 命令秒 |
|---|---|---|
| reader | 读取19字节 → 0字节，2次调用 → 0次 | 51.656 |
| writer | 写入19字节/1次 → 0字节/0次 | 59.672 |
| bootstrap-first-read | 两次验证共38字节/4次调用 → 19字节/2次 | 59.516 |
| bootstrap-handoff | 新根先前写入19字节/1次 → 0字节/0次 | 65.766 |
| clone | 克隆证据读取19字节 → 0字节 | 68.218 |
| snapshot | 报告证据读取19字节 → 0字节 | 73.61 |
| prepared-provenance | PreparedRootMarkerTransfersAndValidation → DirectOpenRootMarkerValidation | 56.109 |
| direct-provenance | DirectOpenRootMarkerValidation → PreparedRootMarkerTransfersAndValidation | 56.875 |
| renderer | 省去scope；脚本23行/CLI124行原断言命中 | 49.75 |
| renderer | 省去scope；脚本23行/CLI124行原断言命中 | 13.563 |

十条实跑命令（均加-- --exact）如下；与上表同序，重复命令对应不同摘线，不重复计为新测试：

- cargo test --lib filesystem::accounting_grant::tests::accounting_root_grant_direct_open_counts_only_its_bounded_marker_validation -- --exact
- cargo test --lib initialization::accounting_tests::accounting_bootstrap_fresh_root_includes_write_and_final_validation -- --exact
- cargo test --lib initialization::accounting_tests::accounting_bootstrap_owned_root_includes_both_real_validation_reads -- --exact
- cargo test --lib initialization::accounting_tests::accounting_bootstrap_fresh_root_includes_write_and_final_validation -- --exact
- cargo test --lib filesystem::accounting_grant::tests::accounting_root_grant_clone_keeps_frozen_evidence_after_family_transfers -- --exact
- cargo test --lib filesystem::accounting_grant::tests::accounting_root_grant_report_preserves_snapshot_and_admin_gate -- --exact
- cargo test --lib initialization::accounting_tests::accounting_bootstrap_fresh_root_includes_write_and_final_validation -- --exact
- cargo test --lib filesystem::accounting_grant::tests::accounting_root_grant_direct_open_counts_only_its_bounded_marker_validation -- --exact
- cargo test --test script_language fs_command_tests::accounting_root_grant_fsstat_reports_frozen_provenance_in_all_modes -- --exact
- cargo test --test accounting_cli accounting_root_grant_cli_distinguishes_fresh_owned_and_direct_open -- --exact

五个生产文件恢复后独立SHA-256复核：

- src/filesystem/accounting_grant.rs：2c1c9cb1f348ecc3adfca881262160edc3cfdbeb6a14141f04f543f5cda3d85f
- src/initialization.rs：98c40c6827d196f2525eb341de6f9fd2cf76f4da643758dd7aaf66a2963e2d45
- src/filesystem/backend.rs：95f4e6b38168f83be785d0872e4991d0e7e0730b6917b2a18492cd6ea634f6fa
- src/filesystem/accounting.rs：38e9b9e5f260ca497db11cb8cf6b95f9e963e07342d77f7b95cdf8b68a118dbe
- src/script/fs_commands.rs：b09ee2e01560399477d58bf8973024dfb2631d362d0ceb625a628df0b18e4aba

同套只读格式检查恢复后通过，初始化282条换行全部CRLF。内存撤去七旧文件增量并排除三新文件后，原227文件仍精确回到f2b3e7bd4a476696899ed16a61d6468f5c50939ed70e14783eae2cbb4b04a951；未回写旧源码。恢复后的230文件SHA-256为5a081c63427546e6f9c1fcddd44cf94d06dd44b0c54d7daff31da844724e753f。正式配对批次90807从此摘要启动并完成；回归、默认build与烟测终态见下节。

#### 恢复后配对回归与默认程序实跑

90807完整exit0，ROOT_GRANT_RELEVANT_FREEZE_OK。七组测试按(binary, test name)去重263/0/0，包含原初始化及真实宿主边界测试；这不是all-targets全量测试。Clippy覆盖全目标，默认cargo build另行通过，均零Rust告警。

| 命令 | 结果 | 命令秒 | 测试秒 |
|---|---|---|---|
| cargo clippy --all-targets -- -D warnings | exit0，warnings0 | 28.843 | — |
| cargo test --lib accounting_ | 204/0/0 | 175.688 | 122.4 |
| cargo test --lib initialization::tests:: | 8/0/0 | 1.094 | 0.62 |
| cargo test --lib filesystem::tests::application_quota:: | 12/0/0 | 40.937 | 40.6 |
| cargo test --lib filesystem::application_update::format_tests:: | 7/0/0 | 10.188 | 9.92 |
| cargo test --test script_language fs_command_tests:: | 16/0/0 | 59.203 | 16.85 |
| cargo test --test accounting_cli | 13/0/0 | 31.281 | 22.64 |
| cargo test --test host_boundary_cli | 3/0/0 | 14.422 | 6.11 |
| cargo build | exit0，warnings0 | 35 | — |

同套五整文件及真实新增片段的rustfmt只读检查、git diff --check均通过。230文件冻结起点/终点均为5a081c63427546e6f9c1fcddd44cf94d06dd44b0c54d7daff31da844724e753f，恢复后的源码才进入正式验收。初始化原272条CRLF保留，新增后282条CRLF；七旧文件内存保全和五生产文件逐hunk审阅见前文。

默认程序target/debug/elara-host.exe使用独立夹具D:\develop\workspace\rust_workspace\elara_os\target\test-data\accounting-root-grant-smoke-1795754014752925300及其中fixture.env；新建和重开两进程均exit0、stderr空，耗时分别3.844s、0.656s。每进程各跑默认fsstat和transactions，两次完整根授权字段均相同；两个进程的计量按各自真实授权入口变化，ROOT_GRANT_SMOKE_OK：

```text
root_grant_io_scope: PreparedRootMarkerTransfersAndValidation
root_grant_io: PayloadIo { read_calls: 2, write_calls: 1, bytes_read: 19, bytes_written: 19, read_errors: 0, write_errors: 0, accuracy: Exact }
root_grant_io: PayloadIo { read_calls: 4, write_calls: 0, bytes_read: 38, bytes_written: 0, read_errors: 0, write_errors: 0, accuracy: Exact }
```

根标记hex为454c4152415f444154415f524f4f545f56310a，两次启动原字节相同；配置与根外sentinel逐字节不变。默认NotSelected和事务固定空间3条56字节亦仍通过烟测。根授权IO不包含后续恢复内容传输，目录/metadata/sync等不是字节传输统计；失败授权不公开或持久化其内部计数。其他直接IO仍待穷尽审计，Host物理分配、全私有协议空间、其他family/进程旧代、跨进程持久IO、块池全局发现/空间/驻留及第8—11项保持原序。Linux原生、真实断电和最终全量验收未验证。

根授权IO收口审计：五文档490项本地路径/锚点MISSING []，执行清单严格1—11；第7项整体in_progress、第8—11项pending。230文件最终SHA-256 5a081c63427546e6f9c1fcddd44cf94d06dd44b0c54d7daff31da844724e753f与90807冻结起点/终点一致；ROOT_GRANT_FINAL_QA_OK，默认binary存在，关键字面量hex已复核，git diff --check exit0，35条既有LF/CRLF提示保留。根授权标记IO增量complete（Windows受影响范围）；无提交、推送、合并、清理、定时任务或系统配置修改。

<a id="accounting-transaction-control-space-2026-11-27"></a>
### 显式共享事务库控制记录空间（2026-11-27）

状态：本增量complete（Windows受影响范围）。12项核心、脚本/真实CLI首验、七处接线八命令必要性及原bytes恢复已完成；227文件配对冻结78211五组去重233/0/0、严格全目标Clippy与默认build零告警、同套格式检查及前后源码摘要一致。默认程序双进程重开完整报告一致；第7项整体仍in_progress，第8—11项保持pending。

#### 入口、固定角色与边界

- [实现](../src/filesystem/accounting_transaction_space.rs)作为[共享事务模块](../src/filesystem/transaction.rs)的子模块，复用validate_store与validate_replace_owner的原路径、类型、内容及limit+1读取门。API为[accounting_with_transaction_controls_as](../src/filesystem/accounting.rs)，共同命令为[fsstat transactions](../src/script/fs_commands.rs)，管理员使用且无额外参数；[help](../src/shell.rs)同步。没有新增持久格式、依赖、目录扫描或后台任务。
- TransactionControlSpaceAccounting::NotSelected/Current显式区分未选与选中；scope为CurrentTransactionStoreControlRecords。默认fsstat、blocks、log、versions模式不新增此空间采样；原namespace门及其验证IO照常。四种显式选择目前分别查询，无组合选择API。

| 字段 | 权威成员与计量 | 边界 |
|---|---|---|
| store_owner | 通过validate_store的store.owner，1条及实际逻辑长度 | 缺失/损坏整份拒绝，不冒充0 |
| replace_owner | 原validate_replace_owner返回存在且校验成功时为Published(ProtocolSpace) | 不存在为NotPublished；查询不播种seed |
| held_namespace_lock | NamespaceGuard实际持有的store.lock文件句柄metadata长度，1条 | 空文件仍1条/0字节；不读取内容，不二次获取其锁 |
| total | 三角色checked sum | 协议角色之和，非Host物理分配或全库inode union |

- 固定记录路径来自原事务协议，lock空间取本查询已持有的句柄，不以名称、内容摘要或锁文件文本猜测身份。可选replace.owner可能与stage里的transaction.owner硬链接；stage不在本scope，不能再将其他重叠视图直接相加。未知名、stage/payload、intent、应用/日志/lease记录、目录自身及其元数据均不计，也不回收。宿主直接恶意替换不在合作式namespace锁保证内。
- 既有namespace_guard可能创建事务store.owner与store.lock，并执行原命名空间恢复门；本新增采样不创建可选seed、不完成stage清退、不修复坏记录。不能将整条API描述成绝对无写入。guard.require_root先于内容IO，管理员门先于namespace gate；错误无半份报告，已读字节仍归transaction_io，事件快照在新采样之后取得。
- 新采样成本为一次store.owner有界内容验证，以及存在时一次replace.owner有界内容验证；缺失可选seed无内容读。锁仅取已持句柄metadata，不虚构读调用；不新增长期缓存、计量通道或跨进程持久IO。独立open/进程重新采样持久空间，计数仍各自按family累计。
- 活open lease未纳入本增量：原恢复门在活锁冲突时刻意不读payload，不能把未验证的内容空间计作已确认。本轮保留这一门，选择可独立精确验证的固定控制记录。

#### 首验、夹具修订与保全

- [12项核心专项](../tests/filesystem/accounting_transaction_space.rs)覆盖fresh无seed两记录、三角色精确合计、stage与未知名保留排除、非空锁长度且无锁内容IO、坏store marker、超长seed的limit+1、目录seed的内容前拒绝、缺store marker报错、异root guard、默认不采seed、快照包含自身读取、管理员先拒绝与重开重采样。90423修后完整exit0：新核心12/0/0（0.86s）、原事务计量3/0/0（0.56s）。
- 首轮28433为11/12，失败在最终持guard执行fs::read(store.lock)的保全断言（129:24）；计量断言与IO delta已通过。早先误归因成预置fs::write被锁，现按原输出行号就地纠正。预置随后改为ensure_store后、首次取guard前执行；64886因缺测试transaction模块导入E0433未运行。94744仍为11/12，同样在最终fs::read（127:24）被OS33拒绝；现先drop(guard)再做字节保全核对。均只改夹具/显式导入，生产锁门及原断言不变；读写锁文件的所有夹具通道按锁持有区间审过。
- [脚本专项](../tests/script/fs_commands.rs)初验因support::run先Logger::open，在损坏seed后提前被shared owner门拒绝，0/1；先读support.rs:41及Logger门，再改为先打开logger，随后损坏夹具并经原run_with_modules查询，生产门和无半份stdout断言不变。6456完整exit0：脚本1/0/0（1.45s），[真实CLI](../tests/accounting_cli.rs)1/0/0（6.77s，两个查询进程加一个参数拒绝进程），严格Clippy全目标零告警（35.594s命令）。配置与根外sentinel不变。
- 四整文件与五新增片段使用同一rustfmt只读检查器预检通过；无全局重排旧适配器。七旧文件起点bytes压缩仅放工具内存，内存撤去增量、排除两新增文件后，225文件精确回到fa17d8f3a7ca6a11207f0c729a62c86fe4a35519ba550f873211d67cdeedb894；未回写旧源码。五生产文件逐hunk只含本scope，七旧文件CR计数不变，shell保留1054个CR。关键类型/命令/API字面量hex已核对。

#### 必要性对照与恢复

12071完整exit0，TRANSACTION_CONTROL_NEGATIVES_OK 7 8：七处接线、八条命令、六个不同测试名，全部成功编译后Cargo101且精确0 passed / 1 failed / 0 ignored。仅摘计量、状态或展示接线，原路径/类型/内容验证门、断言与阈值保留；每轮finally恢复原bytes。编译与包装失败不计作必要性证据。

| 摘线 | 应有结果 → 摘线后 |
|---|---|
| store_owner字节 | 1条27字节 → 1条0字节 |
| replace_owner字节 | Published(1条29字节) → Published(1条0字节) |
| held_namespace_lock字节 | 36字节 → 0字节 |
| total | 3条56字节 → 0条0字节，首先命中records原断言 |
| 可选seed状态 | NotPublished → Published(0条0字节) |
| snapshot接入 | Current → NotSelected，命中expected selected controls |
| renderer展示（脚本/真实CLI） | 缺scope分别命中原29/112行断言 |

独立复核三个生产文件SHA-256：accounting_transaction_space.rs为2b89bd9b7805b619bd2db466a60b0fc3a6307cd99358a5f031b17a864433ffa2；accounting.rs为c6ace0db098ce06fdfd0f039506dca7197315c9b6a22d0198fb848260b84d300；fs_commands.rs为c77a1e9ffeccd391a8267e129835115d7be05bfda24b5f636f1e93bda85999e0。恢复后同套格式检查通过，227文件摘要f2b3e7bd4a476696899ed16a61d6468f5c50939ed70e14783eae2cbb4b04a951作为正式配对回归起点。

#### 恢复后配对回归与默认程序实跑

78211完整exit0，TRANSACTION_CONTROL_RELEVANT_FREEZE_OK。下列五组测试按(binary, test name)去重233/0/0；不是all-targets全量测试。Clippy覆盖全目标，默认cargo build另行通过，均零Rust告警。

| 命令 | 结果 | 命令秒 | 测试秒 |
|---|---|---|---|
| cargo clippy --all-targets -- -D warnings | exit0，warnings0 | 35.906 | — |
| cargo test --lib accounting_ | 187/0/0 | 180.516 | 110.71 |
| cargo test --lib filesystem::tests::application_quota:: | 12/0/0 | 48.859 | 48.48 |
| cargo test --lib filesystem::application_update::format_tests:: | 7/0/0 | 7.953 | 7.66 |
| cargo test --test script_language fs_command_tests:: | 15/0/0 | 60.703 | 16.77 |
| cargo test --test accounting_cli | 12/0/0 | 33.641 | 25.04 |
| cargo build | exit0，warnings0 | 34.859 | — |

四整文件、五新增片段的同套rustfmt只读检查通过，git diff --check exit0。227文件冻结起点/终点均为f2b3e7bd4a476696899ed16a61d6468f5c50939ed70e14783eae2cbb4b04a951；没有在摘线状态上验收。

随后执行target/debug/elara-host.exe，独立夹具为D:\develop\workspace\rust_workspace\elara_os\target\test-data\accounting-transaction-space-smoke-1795752165527654600及其中fixture.env，仅用target/test-data。两进程均exit0、stderr空，耗时分别4.359s、0.672s。首次默认fsstat为NotSelected，再查询transactions；第二进程重开后五字段逐字一致，TRANSACTION_CONTROL_SMOKE_OK：

```text
transaction_control_space_scope: CurrentTransactionStoreControlRecords
transaction_store_owner_space: ProtocolSpace { records: 1, logical_bytes: 27 }
transaction_replace_owner_space: Published(ProtocolSpace { records: 1, logical_bytes: 29 })
transaction_held_namespace_lock_space: ProtocolSpace { records: 1, logical_bytes: 0 }
transaction_control_space_total: ProtocolSpace { records: 3, logical_bytes: 56 }
```

配置与根外sentinel逐字节不变。正常shell启动已发布seed，因此本次为3条56字节；fresh无seed的2条27字节由核心专项覆盖。这里的56字节是固定协议记录逻辑长度，不能外推为物理分配或stage/intent/lease全私有空间。Linux原生、真实断电及最终全量验收未验证；第7项剩余范围与第8—11项顺序不变。

最终文档审计：五入口474项本地路径/锚点MISSING []，执行清单严格1—11，第8—11项pending；TRANSACTION_CONTROL_FINAL_QA_OK。源码227文件摘要仍与上述冻结一致，默认binary存在；git diff --check exit0，35条LF/CRLF提示保留，不改autocrlf。

<a id="accounting-application-version-space-2026-11-27"></a>
### 显式登记应用版本记录空间（2026-11-27）

状态：本增量complete（Windows受影响范围）。实现、17项核心、脚本及真实三进程CLI首验、十处接线十一命令必要性及原bytes恢复完成；225文件配对冻结66644五组去重219/0/0、严格全目标Clippy与默认build零告警、同套格式检查及前后摘要通过，默认程序双进程重开报告一致。第7项整体仍为in_progress，第8—11项保持pending。

#### 入口、权威枚举与计量口径

- [版本空间实现](../src/filesystem/accounting_version_space.rs)作为[原应用更新模块](../src/filesystem/application_update.rs)的子模块，复用read_ledger_readonly/decode_ledger、archives::require_witnessed、parse_manifest及open_record的原私有验证门。没有新增持久格式、依赖、目录扫描或按前缀认领。
- [API](../src/filesystem/accounting.rs)为accounting_with_application_versions_as(actor)，[命令](../src/script/fs_commands.rs)为fsstat versions，[help](../src/shell.rs)同步。ApplicationVersionSpaceAccounting枚举区分NotSelected与Registered(RegisteredApplicationVersionSpace)；scope为RegisteredApplicationVersionRecords。只由当前access catalog的ResourceKind::Application登记和各自ledger.archive_versions枚举，包含仍登记的active/previous以外版本，但不采用未登记archive。
- 默认fsstat、blocks及log选择不新增版本空间采样，返回application_version_space: NotSelected；原有应用配额/usage查询的验证读取仍照常发生，不能将“未选择空间采样”误写为“没有版本IO”。三个显式选择入口分别查询，尚无组合选择API。
- 每个ApplicationVersionRecordSpace保留resource、active_version、previous_version、implicit_ledger、archives及excluded_retired_tree_registrations。缺失ledger沿用原隐式版本1，明确implicit_ledger=true且不伪造持久记录；V1无previous的纯ledger可精确计量。legacy ledger存在previous而缺少archive格式时返回OwnershipBindingUnconfirmed，不降级成零；V2登记的archive还须通过原V3 witnessed门，不能借登记采用legacy archive。

| 分量 | 记录及逻辑字节 | 不包含 |
|---|---|---|
| ledgers | 存在且通过原有界解析的应用ledger，一应用至多一条 | 隐式ledger不虚构字节 |
| archive_owners | 每个登记archive的archive.owner，经原精确内容及witness身份门 | witness硬链接别名不另计 |
| archive_manifests | 每个登记archive的manifest，经格式、资源/版本、路径、数量与摘要验证 | 未登记、未知manifest不采用 |
| archive_payloads | 已验证manifest引用的每个payload文件；空文件仍是一条/零字节 | 目录、未知payload及witness别名 |
| 每应用total | 四个ProtocolSpace角色的checked sum | 不是物理分配或inode union |
| 全表total | 各已登记Application的total checked sum | 不能与Host载荷、资源/应用配额或其他重叠视图直接相加 |

- retired_trees仅报告被排除的登记数量，不计其树、私有存储或对象marker字节；该数量不是对象数或大小。stage、pending intent、transaction.owner、孤儿/退役archive、lease及其他私有协议均不在本scope，目录自身也不计。查询不会为了补数而建立archive、初始化ledger、完成退役或移除未知记录。
- 损坏ledger、引用缺失、类型/摘要错误、同字节但脱离witness的替换、未确认legacy格式均整份返回错误，不跳过坏应用或发布半份stdout；失败前的真实传输仍留在既有application_version_io中。管理员检查发生在namespace gate及内容IO之前，内部采样先require_root。保留既有namespace/recovery门，不承诺恶意宿主隔离、跨后端原子快照或全部私有空间覆盖。
- 成本：新采样每应用有界读取一次持久ledger（缺失则无内容读），每登记archive有一次owner、三次manifest（显式witness格式检查，以及原parse_manifest自身及其witness复核）、一次每payload的内容读取；空文件也保留真实EOF调用。随后metadata/open只用于已验证记录长度，不虚构内容IO。快照在空间采样后取事件计数，包含原usage验证和新采样自身IO；无新增IO通道。另一次open/进程重新采样相同持久空间，但事件计数仍属于独立process family。

#### 首验与边界守卫

- [17项核心专项](../tests/filesystem/accounting_version_space.rs)覆盖隐式ledger无写入、四角色/total精确值、空文件计数、孤儿/未知/witness排除、多登记版本、坏ledger保全、legacy previous拒绝、缺失引用不退役、owner/digest失败留IO、同字节witness替换拒绝、legacy archive不采用、精确重复验证成本、默认不选择/自身IO/管理员拒绝、重开重采样、双应用正空间合计、旧FD保留时退役树仅标排除、V1纯ledger及异root guard前拒绝。
- 首验61230：15核心15/0/0、20.87s；脚本1/0/0、7.04s。CLI前两真实进程查询通过，第三进程损坏ledger后在prepare_open→recover_transactions被启动门拒绝，专项0/1，未误记为查询拒绝通过。独立复现exit2、stderr为Startup refused: Ownership protocol is invalid; contents were preserved.；只改夹具为损坏仍登记archive payload，生产门与原查询断言不变。
- 28924复验完整exit0：补强后核心17/0/0、24.44s；[脚本逐字段/参数/默认守卫](../tests/script/fs_commands.rs)1/0/0、6.94s；[真实CLI](../tests/accounting_cli.rs)1/0/0、12.60s，内部三个进程，前两重开逐字核对同一持久空间及各应用完整报告，payload为2条/17字节，第三进程查询拒绝且无半份报告。只用target/test-data独立夹具的fixture.env，配置和根外sentinel逐字节不变。
- 四整文件/五新增片段使用同一套rustfmt只读检查器预检通过；renderer最初片段包装少一层缩进，已只恢复该新增块缩进，未全局重排旧适配器。基线压缩保存在工具内存，未落盘中间文件；在内存撤去七旧文件增量、排除两新增文件后，原223文件SHA-256精确回到66dce789aca0d8f815be3b6234158ed0037e296dcde424855151afd1cd5244c3。

#### 必要性对照与源码恢复（82185）

- 十处接线、十一条命令（七个不同测试名）全部成功编译后Cargo101、精确0 passed / 1 failed / 0 ignored；只摘计量、快照、状态或展示接线。保留原读取、类型、格式、摘要、witness及checked overflow门，不改生产业务验证、原断言或阈值，不把编译错误当成反例。

| 仅摘接线 | 应计或应有状态 → 摘线后 | 原测试 |
|---|---|---|
| ledger字节 | 1条/119字节 → 1条/0字节 | 四角色精确值 |
| archive owner字节 | 1条/33字节 → 1条/0字节 | 同上 |
| archive manifest字节 | 1条/417字节 → 1条/0字节 | 同上 |
| archive payload字节 | 2条/7字节 → 2条/0字节 | 同上，保留空文件记录 |
| 单应用total | 5条/576字节 → 0条/0字节 | 四角色合计 |
| 全表total | 双应用14条/1502字节 → 0条/0字节 | 两应用均有正空间的合计 |
| 快照接线 | Registered → NotSelected | 报告选择原断言 |
| 隐式ledger状态 | true → false | 缺ledger无写入 |
| 被排除退役树登记 | 1 → 0 | 持有旧FD且不清退 |
| renderer（脚本/真实CLI） | 均缺原application_version_space_scope字段 | 原54/122行scope断言分别失败 |

- 每轮finally恢复原bytes；三个生产文件恢复后SHA-256再次独立核验一致：accounting_version_space.rs 2043f94be88aa447ec5c65696e041338596b92354e53f491c2ddd8cfcf9955d4；accounting.rs f20634444cfe6910727dca3febbd5a144d8cd545d2bc95886c63b328219fd038；fs_commands.rs 5467b49a3e5e0a1f6137ad336acbd7ba36b75a673c5e54e9df6a9f0d05f77fe5。
- 恢复后四整文件/五片段用同一检查器再次预检通过；225文件源码/Cargo摘要为fa17d8f3a7ca6a11207f0c729a62c86fe4a35519ba550f873211d67cdeedb894，正式配对冻结66644以该摘要开始。内存撤去七旧文件增量并排除两新增文件后，223文件仍精确回到上轮66dce789aca0d8f815be3b6234158ed0037e296dcde424855151afd1cd5244c3；没有回写旧源码。七旧文件换行计数未变，包含原shell.rs的1054个CR。

#### 配对冻结与默认程序实跑（66644）

| 命令 | 终态 | 测试秒 | 命令秒 |
|---|---|---:|---:|
| cargo clippy --all-targets -- -D warnings | exit0，warnings0 | — | 43.875 |
| cargo test --lib accounting_ | 175/0/0 | 162.09 | 239.063 |
| cargo test --lib filesystem::tests::application_quota:: | 12/0/0 | 60.00 | 60.844 |
| cargo test --lib filesystem::application_update::format_tests:: | 7/0/0 | 16.29 | 17.343 |
| cargo test --test script_language fs_command_tests:: | 14/0/0 | 31.33 | 93.922 |
| cargo test --test accounting_cli | 11/0/0 | 31.96 | 47.859 |
| cargo build | exit0，warnings0 | — | 42.797 |

- 正式脚本完整exit0并输出VERSION_SPACE_RELEVANT_FREEZE_OK；五组测试按(binary, test name)去重后219/0/0，不与首验或必要性重复累计。严格Clippy与默认build均零Rust告警；四整文件/五新增片段使用同套rustfmt只读检查器通过，git diff --check exit0。Git的35条LF/CRLF转换提示原样保留，没有修改core.autocrlf。225文件起点/终点SHA-256均为fa17d8f3a7ca6a11207f0c729a62c86fe4a35519ba550f873211d67cdeedb894。该矩阵只覆盖Windows受影响范围，并非all-targets全量测试、Linux原生或真实断电验收。
- 默认target/debug/elara-host.exe随后用全新独立夹具D:/develop/workspace/rust_workspace/elara_os/target/test-data/accounting-version-space-smoke-1795748874781646400/fixture.env运行两个真实进程；第一进程创建3字节old与8字节new包，app install→vfs catalog-upgrade→app update→fsstat versions，第二进程重新打开同夹具并查询。分别exit0（8.906s、0.250s）、stderr空，无Error；配置及根外sentinel逐字节不变，输出VERSION_SPACE_SMOKE_OK。
- 两次application_version_space_total及完整application_version_record_view逐字一致：resource=3，active=2，previous=Some(1)，implicit_ledger=false，excluded_retired_tree_registrations=0，archives=2。ledger为1条/118字节，owner为2条/66字节，manifest为2条/556字节，payload为2条/11字节；total为7条/751字节。其他scope的事件计数及Host catalog空间不要求跨启动相等。Windows安装/更新的directory durability仍为Unconfirmed(PermissionDenied)，不将进程重开当作断电持久保证。
- 修订记录：保留61230夹具误触启动恢复门的失败、28924修后首验、82185必要性和工具连接中断时未宣称成功的停点；本次读取原66644终态后才将本增量改为complete，未重跑并复计已完成组。第7项整体仍in_progress；Host物理分配、普通/全私有协议空间、其他family/进程旧代、跨进程持久IO、块池全局发现/空间/驻留及bootstrap/其他直接IO穷尽审计仍未完成，第8—11项保持pending。
- 收口审计：五文档460项本地路径/锚点MISSING []，执行表严格1—11且第8—11项pending；默认binary存在，225文件最终摘要仍匹配冻结起点/终点。VERSION_SPACE_FINAL_QA_OK，git diff --check exit0（35条既有LF/CRLF提示保留）。仅更新既有五文档；无提交、推送、合并、清理、定时任务或系统配置修改。

<a id="accounting-log-space-2026-11-27"></a>
### 显式策略的当前manifest日志空间（2026-11-27）

状态：本增量complete（Windows受影响范围）。源码、首验、必要性、同源码配对验收与五文档收口完成；第7项整体仍为in_progress。

#### 范围、入口与单位

- [日志空间实现](../src/filesystem/accounting_log_space.rs)由[原日志模块](../src/filesystem/log_store.rs)作为子模块接入，复用其私有existing_log_store、manifest、committed、log_maintenance_pending及现有有界类型/格式/hash/UTF-8验证门；无新持久格式或依赖。公开LogSpaceAccounting枚举明确区分NotSelected、NoManagedStore及CurrentManifest(ManifestLogSpace)，不把未选择或损坏降级成“零空间”。
- [报告API](../src/filesystem/accounting.rs)新增accounting_with_log_as(actor, policy)，命令为fsstat log SEGMENT_BYTES ARCHIVES。LogPolicy::new沿用原界限，持久manifest必须与显式策略一致；不猜测策略，不遍历目录或按名字前缀/magic认领孤儿。默认fsstat及fsstat blocks保持不选择日志空间，log_space为NotSelected，不额外读取日志。日志与镜像的显式选择入口分别查询，尚无同时选日志与镜像的组合API。
- scope为CurrentManifestLogRecords，仅由当前已验证manifest的active及archives枚举。NoManagedStore仅表示不存在受管日志store，普通legacy公开日志不被采用，也不对其宣称全空间为零。受管store损坏、策略不匹配、引用缺失、类型/链接异常及归档验证失败均整体返回错误，不跳过坏记录或发布半份报告；失败前的真实传输保留在原family IO通道。

| 分量 | 记录及字节规则 | 边界 |
|---|---|---|
| payloads | 每个manifest引用代一条；使用committed中完整payload_length | 包含有界的未提交尾部，不把内存截短后的正文长度冒充记录长度 |
| journals | 每个manifest引用代一条；使用完整journal_length | 包含未封口尾部；原header/proof/最终提交摘要门仍生效 |
| control | store.owner + manifest + 存在且有效的maintenance | 缺失maintenance不虚构记录；manifest_pending和maintenance_pending分别保留 |
| generation_markers | 引用代中存在的transaction.owner，先过原cleanup使用的类型/精确magic门 | 缺失时不虚构；其内容读取归transaction_io，不重计metadata IO |
| committed_body_bytes | 所有引用代已验证正文前缀长度的checked sum | 它已包含在payloads中，不再加到total |
| total | 上述四个ProtocolSpace角色的checked sum，records及logical_bytes | 协议记录角色之和，不是Host分配块或物理inode union |

- 公开var/log/elara.log mirror硬链接不另加；未引用代、退休代、未知文件、共享事务stage及目录自身不在scope。相同字节或其他hard link不改变协议角色定义，不能将本值与Host载荷、资源/应用或镜像视图直接相加。
- NamespaceGuard先require_root；API仍保留管理员门和既有namespace/recovery过程。新日志采样本身只读，不initialize、repair、rotate或prune，不清除maintenance、不收回孤儿，不长期持有FileObject或新缓存。合作式namespace锁不是恶意宿主隔离或跨后端原子快照；既有store handle cache语义未改变。
- 成本：逐引用代有界读取完整body及两次journal（owned_generation初筛及committed校验）；控制记录各按实际读取，存在的generation transaction.owner另按共用helper读取。各次真实传输继续归log_body_io、log_journal_io、log_metadata_io与transaction_io；metadata/open/lock不虚构内容IO。返回报告在采样后取这些事件快照，包含自身日志验证；没有新增IO通道。空间为持久状态重采样，独立open/进程的事件计数仍从各自family重新累计。
- [命令适配](../src/script/fs_commands.rs)输出scope、policy、active代、两种pending、四个空间分量、committed正文和total；[实际help](../src/shell.rs)同步语法。参数解析/策略失败或任何采样错误均在stdout发布前返回。

#### 首验与测试判据修订

- [14项核心专项](../tests/filesystem/accounting_log_space.rs)覆盖无store/legacy不采用、精确记录与报告、轮转引用集合/孤儿/未知排除、归档损坏整体拒绝、未提交payload/journal尾部只观察不修复、两类故障pending/maintenance只观察不完成、可选generation marker、六类坏记录读取留账、非文件/缺失引用拒绝、策略不匹配/manifest有界超长、精确自身分通道IO、独立open状态重采样、默认不选择、异root guard/非管理员前拒绝。
- 66468首次编译成功，13项11/2；先读生产门确认两个新测试判据错误：6+5字节未超过64字节segment，不能期待轮转；计量起点在namespace_guard之前，误计既有transaction store.owner的27字节。改为实际超过界限的60字节记录，并在已持锁后采样计数，未改生产门或阈值。90189核心13/0/0（16.93s），其脚本夹具在命令前Logger::open使用默认策略，原自定义64/1导致InvalidLogPolicy；改脚本夹具使用真实默认策略，API专项仍用小策略。未把夹具失败算作命令计量失败。
- 29559首验：核心14/0/0、18.35s；[脚本逐字段/参数/半份报告守卫](../tests/script/fs_commands.rs)1/0/0、1.63s；[真实CLI](../tests/accounting_cli.rs)1/0/0、7.63s，内部三个进程。前两进程按默认策略实际查询且四分量之和逐值等于total，当前5条记录；第三进程使用不匹配策略，整体拒绝且没有空间报告字段。配置只用独立target/test-data夹具的fixture.env，配置和根外sentinel逐字节不变，未打开真实.env。
- 格式检查器已在长批次前用同一套五整文件/五新增片段预检通过，避免把旧文件原有格式纳入新检查。

#### 必要性与配对验收

- 必要性批次55095已完整读取终态、exit0：九处接线、十条命令、五个不同测试名。八路API加脚本/真实CLI两路展示，全部在成功编译后Cargo101、精确0 passed / 1 failed / 0 ignored；只摘计量/快照/展示接线，保留业务验证与测试原断言，不把编译失败当反例。

| 仅摘接线 | 应计→摘线后 | 原断言 |
|---|---|---|
| payload完整长度 | 1条/6字节→1条/0字节 | 当前记录精确值 |
| journal完整长度 | 1条/160字节→1条/0字节 | 当前记录精确值 |
| 基础control长度 | 2条/51字节→2条/0字节 | 当前记录精确值 |
| maintenance长度 | control 3条/76字节→3条/51字节 | pending状态控制空间 |
| generation marker长度 | 1条/27字节→1条/0字节 | 当前记录精确值 |
| committed前缀累计 | 6字节→0字节 | 未提交尾部与正文区分 |
| 四类total合计 | 5条/244字节→0条/0字节 | 当前记录合计 |
| snapshot输出接线 | CurrentManifest→NotSelected | 报告与原采样相等 |
| fsstat展示（脚本/真实CLI） | 均缺CurrentManifestLogRecords scope | 原scope断言分别0/1 |

- 每个摘线轮次finally恢复原bytes；最终三个生产文件SHA-256为：accounting_log_space.rs 866903e7d91603600854181ac93ae70b5c704c46239cd6d5e364b74c361428a8；accounting.rs c73fb168cb1a7730e89b4610062ad305f59e6f0235a5ce1f453bf9dbf03a1616；fs_commands.rs df57b8783d5fa0b242e6072874011347306df6a5844ad32d3e031482e5a77e01。脚本/CLI准确命中原39/86行断言，未修改其panic消息或阈值。
- 既有dirty保全：在内存撤去本轮八个既有文件改动并排除两新增文件后，221文件摘要精确回到2417421185d9b7218ac4a96f7144190a1a76b1083a2747f72bfc782fbc83f801；未把旧源码回写磁盘。当前223文件摘要为66dce789aca0d8f815be3b6234158ed0037e296dcde424855151afd1cd5244c3。
#### Windows配对验收（15606）

- 正式批次15606已完整读取终态、exit0。严格全目标cargo clippy --all-targets -- -D warnings为exit0、warnings0，命令43.125s；默认cargo build为exit0、warnings0，命令51.844s。Cargo只在子进程使用CARGO_INCREMENTAL=0，未清缓存或改宿主设置，不宣称既有增量缓存os5根因已根治。

| 过滤范围 | passed/failed/ignored | 测试秒数 | 命令秒数 |
|---|---:|---:|---:|
| cargo test --lib accounting_ | 158/0/0 | 175.22 | 256.672 |
| cargo test --lib filesystem::tests::log_store:: | 19/0/0 | 37.43 | 39.000 |
| cargo test --lib logging::tests:: | 3/0/0 | 1.58 | 2.422 |
| cargo test --test script_language fs_command_tests:: | 13/0/0 | 29.91 | 99.109 |
| cargo test --test accounting_cli | 10/0/0 | 49.94 | 60.844 |

- 五组按测试二进制与用例名去重，合计203/0/0；14项新核心已含在158项accounting组，新脚本与新CLI已分别含在13/10项中，不重复累加。它是受影响回归，不是all-targets全量测试；Linux原生与真实断电未验证，耗时也不作为性能对比。
- 同一套五整文件（accounting_log_space实现/专项、accounting、accounting_namespace、accounting_cli）及五个真实改动片段（新参数臂、renderer、脚本新专项、facade导出、log模块接入）先预检再正式校验，全部通过；没有把旧文件历史格式纳入新检查或重排旧段。git diff --check exit0，35条既有LF/CRLF提示保留，不计作Rust告警，core.autocrlf=true未变。
- 223文件SOURCE_BEFORE与SOURCE_AFTER均为66dce789aca0d8f815be3b6234158ed0037e296dcde424855151afd1cd5244c3。同轮内存逆向摘要及六个生产文件的逐hunk差异复审确认增量仅覆盖本scope；三个摘线生产文件原bytes/SHA-256均恢复一致。既有namespace、lease等矩阵保留各自历史边界，不外推当前全量能力。



#### 仍未完成

本增量仅为显式策略的manifest日志记录空间。默认查询未自动纳入日志；日志孤儿/退休记录、事务stage/intent/lock、lease及应用archive/ledger全空间、普通Host/全私有协议空间、Host物理分配、其他family/进程旧代、跨进程持久IO和块池全局发现/空间/驻留仍未完成，bootstrap及其他直接IO仍未穷尽审计。第8—11项保持原定顺序。

- 日志空间收口审计：五文档449项本地路径/锚点MISSING []，十一项执行清单严格1—11。223文件最终SHA-256 66dce789aca0d8f815be3b6234158ed0037e296dcde424855151afd1cd5244c3与15606冻结起点/终点一致；内存撤去增量后的221文件摘要精确回到上轮，未回写旧字节。源码字面量hex复核、default binary存在及git diff --check均通过；35条LF/CRLF提示保留，未改autocrlf。日志空间增量complete，第7项整体in_progress，第8—11项保持原序；无提交、推送、合并、清理、定时任务或系统配置修改。

<a id="accounting-task-and-registered-space-2026-11-27"></a>
### 任务租约空间与统一已登记协议查询（2026-11-27）

状态：本增量complete（Windows受影响范围）；第7项整体仍in_progress，第8—11项pending。证据分为原会话已读结果与接续补验，范围不外推。

- 管理员命令：fsstat tasks；fsstat registered 65536 4（默认日志策略；其他受管store须提供其实际segment_bytes/archives）。对应API为accounting_with_task_leases_as、accounting_with_registered_protocols_as。后者在同一个namespace guard下选择已有日志、应用版本、固定事务控制、open lease控制及新增task lease空间，保留原有Host载荷/命名空间/挂载视图。默认fsstat与既有单项查询的选择范围不变。
- [任务租约实现](../src/filesystem/accounting_task_space.rs)、[原task status门](../src/filesystem/task_status.rs)、[快照与选择](../src/filesystem/accounting.rs)、[命令](../src/script/fs_commands.rs)、[核心专项](../tests/filesystem/accounting_task_space.rs)、[脚本专项](../tests/script/fs_commands.rs)、[独立程序CLI](../tests/accounting_cli.rs)。入口导出在[filesystem facade](../src/filesystem.rs)，help在[shell](../src/shell.rs)。
- RegisteredTaskLeaseRecords只枚举当前access catalog中的task ID（原解析上限64），不扫描未知锁文件。原task_lease_state中的路径/类型/open/try_lock/129字节/精确ID和UID内容/unlock门提取为inspect_task_lease；原状态API映射回原四态，recover_tasks不改动。
- TaskLeaseSpaceAccounting::NotSelected / Registered显式区分选择状态。validated_recoverable只计成功持锁、通过原精确内容门的记录；held_content_unvalidated取原检查句柄的metadata.len，不打开第二路径、不读竞争锁内容。missing与unconfirmed分别列出；坏内容、错误类型及无法完成检查不进入已观察字节小计。observed_total是上述两类已观察长度checked sum，含未验证活锁内容，不能声称完整或全验证空间。
- 采样本身不恢复/删除/发布task或open lease，不初始化可选日志和版本store；原namespace guard仍可能初始化事务store/lock及恢复namespace catalog，整条API不承诺绝对无写入。成功内容验证读取仍计lease_io，并在IO快照之前采样；活锁竞争不虚构内容读取。独立DataRoot/进程可重新观测当前空间，SinceOpen事件IO仍不跨进程持久累计。
- registered查询保留每个旧采样器的验证门、范围和错误传播。日志策略必须匹配；任一要求完整校验的可选协议失败，整条命令没有半份stdout。任务租约自身的缺失/不确认属于显式观察结果。没有把各视图相加成物理union：协议记录角色可能重叠，未知协议空间仍未计量。它也不自动发现块镜像。

验收与修订：首轮12项核心、脚本逐字段与错误原子性2项、独立CLI均通过。CLI真实父进程持有task，子进程启动恢复/查询不清退，释放后重开归零；活锁1条24字节。新增非空应用更新归档专项首验12/1：误预期仅旧版1条3字节；已读原application_update.rs:1606及既有版本空间专项314—316，原协议登记active与previous两份，改判为2条14字节。重新13/0/0，不改生产门。第一次Cargo编译因本轮facade重复mod/export拒绝，已仅移除重复项；格式片段包装器末注释贴到闭括号，选择器曾截去一括号，恢复后改为完整语法预检和明确语句边界。工具跨层解析和Node缺RUSTUP_HOME失败均不作引擎证据；现URI编码传源码、显式子进程工具链环境，未改系统配置。原shell1054 CRLF保全。

必要性：95387四处摘线、五次验证执行（四个不同test名），均实际成功编译后精确0/1。长度计量摘掉后，recoverable/held各24变0；observed sum摘掉后合计1条24字节变0条0字节；采样仍执行而结果改NotSelected时原选择断言拒绝；展示改名使脚本原690行逐字段断言拒绝。三生产文件finally原bytes恢复；摘线轮unused-variable告警保留，正式Clippy另验。主包装最终exit1，仅因自定义assert消息不含通用assertion字样而误判，不能记为包装exit0。2711独立补验用原断言行、缺失scope字段、实际Cargo101及0/1复核renderer，完整exit0；复验不重复累计。三文件恢复SHA-256：accounting_task_space.rs 92bc22ed83a45d79201ed79fd817c836b5dec16a2a51df120456dd9beb729ac6；accounting.rs c8ca3f972318921e97368ed6e6899b2a21c520affb9d31ade3316994cc5949f5；fs_commands.rs dca872a58483e79fedfd83d74b2c40b21b74961d01d3fba434dc2d92579308c7。

#### Windows受影响范围收口（6724已读部分 + 接续补验）

原6724会话已读到下表前七条命令成功；上下文切换后会话ID不可读取，不能宣称原包装完整exit0或输出TASK_SPACE_FREEZE_OK。接续单独补验execution_cli（exit0）及14291（accounting_cli与默认build，完整exit0）。没有修改源码、重复累计测试或把未读终态当作成功。

| 命令 | passed/failed/ignored或终态 | 测试秒 | 命令秒 | 证据 |
|---|---|---:|---:|---|
| cargo clippy --all-targets -- -D warnings | exit0，零告警 | — | 68.516 | 6724已读 |
| cargo test --lib accounting_ | 234/0/0 | 205.58 | 286.000 | 6724已读 |
| cargo test --lib filesystem::tests::access:: | 21/0/0 | 31.94 | 45.844 | 6724已读 |
| cargo test --lib filesystem::tests::system_providers:: | 13/0/0 | 4.28 | 6.140 | 6724已读 |
| cargo test --lib initialization::tests:: | 8/0/0 | 1.33 | 4.360 | 6724已读 |
| cargo test --test script_language fs_command_tests:: | 20/0/0 | 29.45 | 142.625 | 6724已读 |
| cargo test --test script_language vfs_tests::proc_tasks_ | 2/0/0 | 4.06 | 8.031 | 6724已读 |
| cargo test --test execution_cli proc_tasks | 1/0/0 | 2.00 | — | 接续完整exit0 |
| cargo test --test accounting_cli | 15/0/0 | 26.43 | 27.000 | 14291完整exit0 |
| cargo build | exit0，零告警 | — | 0.281 | 14291完整exit0 |

- 八组测试范围按二进制与用例名去重为314/0/0，13项新核心包含在234项中；首验、摘线、补验同名测试不另累计。它是Windows受影响范围，不是最新全量测试、Linux原生或真实断电验收。
- 234个Rust/Cargo文件的6724起点、此前只读QA及14291的SOURCE_BEFORE/SOURCE_AFTER均为74177c4df09c2be54401a09b6998aaff0ce6d19943bc46e0e998c0617118993e。原四整文件、脚本追加及task-status方法片段格式通过，旧测试前缀原bytes保全；本轮只触及七个旧源码/测试和两个新增文件。接续再次核对四整文件rustfmt、三摘线文件恢复摘要、七字段hex及shell1054个CRLF通过，TASK_SPACE_RESTORED_FORMAT_QA_OK。上下文切换丢失内存起点后，没有重新声称独立复验旧前缀。
- 默认target/debug/elara-host.exe SHA-256为95acbe5b6a8a116dd4e7351df5830f7b184c9795b67de0dab656ecd73b470938。独立夹具target/test-data/task-space-default-1795771879048382800/fixture.env只指向其data；新建和重开两个真实进程依次执行fsstat tasks、fsstat registered 65536 4，均exit0、stderr空、无Error，TASK_SPACE_DEFAULT_SMOKE_OK。空task目录每进程两次均报告0条/0字节；registered实际选择日志、版本、事务控制和open-lease控制。事务固定控制为3条56字节；日志随命令记账增长，不要求两次空间相等。
- 根标记精确19字节（hex 454c4152415f444154415f524f4f545f56310a），配置与根外sentinel逐字节保全；未打开真实.env。活锁1条24字节及释放后归零由独立CLI专项证明，不拿空烟测替代。新建root-grant读19/写19，重开读38/写0字节。
- 接续工具修订：恢复存储脚本/Node变量已不存在，因此重建最小补验，不猜原终态。默认烟测首条Python因跨层换行在语法解析阶段拒绝、未执行，改chr(10)构造后通过；只读格式检查首轮Node工具链环境缺失，随后回到PowerShell原工具链并使用Cargo.toml的2021 edition通过。工具失败不作引擎或必要性证据。保留既有dirty，无提交、推送、合并、清理、定时任务或系统配置修改。

- 最终审计：五文档522项本地路径/锚点MISSING []，git diff --check exit0（35条既有LF/CRLF提示保留），234文件最终摘要仍为74177c4df09c2be54401a09b6998aaff0ce6d19943bc46e0e998c0617118993e。执行表单独按“顺序/工作项/当前执行状态及未完成内容”表头定界，严格1—11；初次审计误把后文另一张1—5表一起收集而拒绝，已修正审计范围，不改执行表或放宽判据。TASK_SPACE_FINAL_QA_OK。

- 最终审计：五文档522项本地路径/锚点MISSING []，git diff --check exit0（35条既有LF/CRLF提示保留），234文件最终摘要仍为74177c4df09c2be54401a09b6998aaff0ce6d19943bc46e0e998c0617118993e。执行表单独按“顺序/工作项/当前执行状态及未完成内容”表头定界，严格1—11；初次审计误把后文另一张1—5表一起收集而拒绝，已修正审计范围，不改执行表或放宽判据。TASK_SPACE_FINAL_QA_OK。

剩余范围：普通Host及全部私有协议空间（stage/intent、退休/孤儿等）、Host物理分配、其他family/进程旧代、跨进程持久IO、块池全局发现/空间/驻留、bootstrap及直接IO穷尽审计均未完成。第8共享持久块/live overlay、第9透明认证加密与安全域跨卷实共享去重、第10网络FS/跨DataRoot身份、第11最新Windows全量/Linux原生/真实断电仍按原序推进。

<a id="accounting-global-space-and-io-2026-11-27"></a>
## 第7项主体：全根占用、物理分配、跨进程IO与旧代保留（2026-11-27）

本节记录第7项实现与原验收过程，修订此前各增量中的“物理分配/全私有空间/跨进程IO未实现”状态。当前Windows完整验收已通过[最新冻结记录](#windows-fs78-full-acceptance-2026-11-28)；以下过程数字及待验状态仍只属于各自原快照。

- 入口：[全量盘点](../src/filesystem/accounting_inventory.rs)、[持久IO](../src/filesystem/accounting_persistent.rs)、[传输包装器](../src/filesystem/accounting.rs)、[真实数据pin和恢复门](../src/filesystem/host_locks.rs)、[块池发现](../src/filesystem/accounting_pools.rs)、[真实多进程与CLI专项](../tests/accounting_global_cli.rs)。默认fsstat报告原资源/挂载视图，同时给全根占用和物理分配；fsstat full独立盘点全根，不触发namespace_guard的恢复；fsstat io独立读取根持久总账；fsstat pools自动发现当前全部受管UserData镜像，无需列16个镜像名字。原registered/blocks/log等显式语义检查继续可用。
- 全根盘点逐名字采样metadata：根标记、ledger及锁、普通Host、对象/事务/日志目录内所有私有文件，含未知、孤儿、pending、stage、intent和retired。区域只表位置，不证明归属/内容有效，不读取或认领未知内容；协调锁仍须通过既有transaction store.owner门，坏协调基础整体拒绝。native identity在Windows为volume/file index，Unix为dev/ino；相同原生对象的所有硬链接只计一次逻辑文件长度和宿主allocation，别名数单列。目录也计allocation；总计与区域分区相等。所有句柄相对已授权Dir打开，沿用16384个名字/64层深度上限；链接/reparse/特殊对象/权限失败/超界整体返回错误，无半份成功。
- 物理口径是fs2安全包装查询的每个唯一原生对象AllocationSize之和，与logical_file_bytes分列，不拿文件长度当物理占用。它不是设备扇区或reflink共享extent的union，不覆盖根外、宿主全局元数据与OS页缓存。默认API的PhysicalUsage::NativeAllocated和host_inventory来自同一次有界采样；du仍保留自身逻辑遍历口径，不能混加。
- 新文件租约V4容器在原owner/payload/witness外持有真实data硬链接，catalog的Retention::Pinned登记原生身份；仅受管File及OrdinaryFile域允许。先持久Pending再发布owner/标记对/data，最后Held；无data不授予新文件能力。关闭最后一个共享描述符后按原门退休，进程崩溃留下登记pin供恢复。旧V3继续只接受原三成员，恢复不会扩大白名单盲删未知文件；新data必须匹配登记身份才可unlink，不读取用户数据内容。同长度替换不构成身份。旧二进制升级前已存在的无pin活FD不能由目录扫描追溯；需关闭后重新打开取得新协议能力。
- .elara-io-ledger根内固定双槽，SHA-256校验、相邻序号、计数单调、跨进程文件锁和每次更新同步；独立零字节.elara-io-lock在首次初始化前串行，避免第二进程看到半初始化ledger。截断、坏摘要、序号/计数倒退拒绝且保留，不读旧槽冒充完整、不重置0。两个保留名的任意大小写别名均不可通过虚拟路径访问，普通列表隐藏；它们自身空间进入IoLedger区域。
- 十通道按host_payload/block_image/log_body/log_journal/log_metadata/transaction/catalog/application_version/lease/root_grant划分，原SinceOpen计量继续保留。持久总数从首次安装ledger起跨family和进程累计；root_grant只累计完成授权的冻结标记传输，授权前失败尝试不纳入已授权根账本。根外配置、测试fixture、metadata/lock/rename/unlink/sync/resize无数据传输字节；ledger自身IO排除，避免递归计费。直接内容读写审计已逐项核对filesystem和initialization：载荷/安装捕获/密钥进入host，块Device进入block，其余协议依原九通道接线，bootstrap标记通过RootGrantMeter交接。
- namespace锁内的一次操作组共用持久ticket：入门同步登记前九通道in_flight，所有Metered逐次实际返回值立即进入SinceOpen、增量合并到组，退门先同步结清组再释放namespace锁。没有namespace组时，一次Metered生命周期共用独立ticket，长read_to_end及Store不会对每个短读/EOF重复同步。Transfer携带原组身份，跨线程仍归原组；活过guard的Transfer拒绝后续backend操作且保留未闭合票据。backend panic即使被catch也不结清未知传输；组异常/进程退出保持DurableIoState::InFlight，计数只表示已确认部分。账本损坏/完成确认失败为Unconfirmed，已完成backend返回值不变；建立ticket失败则拒绝碰backend。不以请求大小推算字节，不自动清除遗留ticket。
- pools在namespace门内对当前受管、OwnerRequest、UserData代去重并授权，探测两个保留头位置各8字节ELARABK1签名，首头magic损坏仍能发现由次头恢复的镜像，再按原Store验证两根与引用块，汇总容量/已验证used/writable-free/只读unclassified；无效候选整体拒绝，不修复。不属于该语义发现集合的文件仍全部计入native占用。所有DataRoot块API Store都在同一namespace门内创建并销毁，采样取得门时这些暂态Store已关闭，cache_scope显式表述这一事实；不把外部ambient Store或OS缓存计为0，不把显式checkpoint改称共享持久块。

复验命令（在仓库根目录，PowerShell）：

```powershell
$env:CARGO_INCREMENTAL='0'
& 'D:/develop/rust/.cargo/bin/cargo.exe' test --offline --all-targets --no-fail-fast
& 'D:/develop/rust/.cargo/bin/cargo.exe' clippy --offline --all-targets -- -D warnings
& 'D:/develop/rust/.cargo/bin/cargo.exe' build --offline
```

### 验收记录（历史冻结过程）

- 首轮273项会计相关核心测试终态270通过、2失败、1辅助项忽略（439.41s）。两个失败均为旧整份AccountingSnapshot等值判据没有纳入查询自身的durable_io增长；修订为先证明全部九通道持久增量严格等于该family的SinceOpen增量、root_grant不变、in_flight全0，再归一新字段比较原有业务字段。12条相关测试修后全部通过（26.83s），未改生产门或放宽阈值。
- 真实accounting_global_cli三项通过、两个仅由父进程调用的helper忽略（195.04s）：四同时进程各40次append/read，写480、读9840字节，另累计四次授权读76字节，in_flight全0，独立重开保留累计；另一真实进程持有已unlink旧代时，盘点仍看见12字节真实data pin。默认程序两个独立启动的fsstat/full/io通过，配置及根外sentinel逐字节不变。最终冻结已把pools也加入同一双启动验收，需每次四个Synchronized及两个块池scope。
- 默认程序另一次直接实跑61790完整exit0、stderr空：使用已存在的global-shell测试夹具执行fsstat full/io/pools，42个名字、13个唯一文件、28个唯一目录、1个硬链接别名，逻辑文件2843字节、原生allocation12848字节；各位置分区合计与总计相符，逻辑与原生allocation分列。三个IO报告均Synchronized、in_flight全0；块池scope和Store关闭scope正确。配置与根外sentinel逐字节不变，STEP7_LIVE_SMOKE_OK。程序SHA-256 ad61bf588d443deab98970dd9c50c804eea973f2e9b0e1139c44180e82a31b3f。Shell会审计每条命令，所以相邻报告序列194/202/214及log通道可增长；durable_io_as读取账本自身不计费，二者不矛盾。
- 必要性五项均成功编译后精确0通过/1失败：取消原生identity去重命中alias断言，取消AllocationSize查询得到0而原生值16777216，跳过未知事务目录使命名记录缺失，取消真实data硬链接使新文件能力拒绝，摘掉持久组增量合并得到0而实际应写120字节/40次。原始bytes在finally恢复，三个文件SHA独立核实一致；未更改测试断言或恢复白名单。
- 首次严格Clippy发现const初始化在thread_local宏展开中的missing_const_for_thread_local误报，按仓库已有做法只在该static加局部属性（初始化仍为const）；修后严格全目标Clippy零告警（56.24s）。最终冻结后会再验。
- 最终冻结起点为242个Rust/Cargo文件，SHA-256 d5f4626a9a58f795dca40f535133cf04c4f90cbb6876b4c33987ad2db94e4d73。新增8文件整份rustfmt及4处新增完整片段校验通过，git diff --check exit0（既有LF/CRLF提示保留）；五文档526处本地路径/锚点无缺失。全目标测试、严格Clippy、默认build以最终批次终态原位补记，不把此前已主动停止的全量进程算成功。
- 过程修订：普通Host夹具原write_file要求已有文件，已补公开create_file后再写；只读data句柄未写内容却sync_all触发Windows PermissionDenied，已去除此内容同步。真实holder等待改为有界120秒，未改变协议断言。原每个短读/EOF双同步改为namespace组/独立Metered生命周期合并，票据建立、异常/panic和持久确认门保留。最终命令包装首轮因跨层换行转义在Python解析前拒绝，未跑测试；改用chr(10)后启动，源码零变化。

第8—11项保留原定能力边界；本轮在Windows本机验收，Linux原生/真实断电不能由这些结果替代。旧二进制已开的无pin FD需关闭重开；原生分配量不是设备扇区或跨对象共享extent的物理union。

### 2026-11-27 恢复夹具修正与接续验收

- 用户明确授权直接修改代码。本轮仅改 `tests/filesystem/host_locks.rs`：Pending/Retiring 无容器夹具删除集合补齐 `data`，Retiring 中断 unlink 夹具改为四成员与 `0..=4` 五种状态。先读取 `inspect_open_lease_container` 和恢复路径，保留 legacy 三成员门、Pinned 原生身份门以及未知成员拒绝；未改变生产恢复规则。
- 修后独立命令 `cargo test --offline --locked --target-dir target/fs-build --lib host_locks_pending_and_retiring_recovery_is_exact_and_ids_never_reuse`：1 passed / 0 failed，336.85s；`cargo test --offline --locked --target-dir target/fs-build --lib host_locks_retiring_interrupted_unlinks_finish_without_adopting_unknown_bytes`：1 passed / 0 failed，99.91s。`git diff --check -- tests/filesystem/host_locks.rs` exit0。整文件 rustfmt 检查仍报告既有格式差异，不将本次三行修正表述为全文件格式通过。
- 原全目标 cargo PID33996 已退出，但本会话无法读取其最终输出，不认领成功。新 `cargo test --offline --locked --target-dir target/fs-build --all-targets --no-fail-fast`（session46947）正在运行，813 项核心测试终态尚未收齐；不是第7项已完成的证据。运行中首次源码抽样为242文件、83baaa3e0b45c50c424364ff05be66a142daa00c73092097ed15b5ad59848719，算法为Ordinal排序的正斜杠路径:字节长度:SHA256逐行拼接后再次SHA256；采样发生在启动后，不能冒充配对冻结起点。最初对象数组排序报错的读数已弃用，改为显式string数组并遇错即停后才得到本值。

### 2026-11-27 最终验收续跑与同步开销修复（进行中）

- 继续执行第7项，后续第8—11项未判完成；保留所有既有dirty，未提交、推送或清理。旧session46947失效，不算成功；新核心66555和集成5234仍未收齐终态。全目标19个target编译（no-run）exit0、4m10s；这只证明编译，不代替测试。
- 后台应用真实CLI旧夹具25/1，失败在进入应用之前的固定15秒启动等待。改按该夹具持久IO真实进展计时后，独立1/0（160.18s）、Cargo正式1/0（158.76s）。保留原ready、Busy、取消130、EOF trap唯一性、late禁止与根外sentinel断言。后续将四处重复readiness等待统一到[ProgressDeadline](../tests/script/progress.rs)：原2/5/15秒改作无进展间隔，读取账本不产生进展；Windows byte-range锁竞争单列Locked，不重置计时，其他读取错误仍失败。统一夹具后的正式复验仍进行中。
- 原fd_cli 4/1：取消清理7.2676271s违反原2秒上限；单独诊断7.6084954s且普通fd stat为2.2—2.5s。没有提高取消阈值。新增两个结构性守卫均先在旧实现精确0/1，sequence增量4而非2；[namespace acquire](../src/filesystem/transaction.rs)现于事务标记校验前建立持久组，正常和恢复入口共用；[TaskScope](../src/filesystem/scope.rs)以Retirement::Pending/Complete区分仅已确认退休后的Drop跳过，错误仍保持原恢复门。修后持久计量整组21通过/0失败/1退出辅助项忽略（20.29s），跨进程累计、坏账本、panic和未闭合票据守卫均通过。
- 全量旧核心发现[unowned store夹具](../tests/filesystem/open.rs)仍要求坏事务目录下成功打开只读FD，与真实data pin登记门矛盾。旧二进制精确复现0/1（0.73s），先读[open原门](../src/filesystem/open.rs)，再改夹具要求拒绝并通过ambient fixture核对keep字节保全；生产授权和pin门未改。修后Cargo1/0（3.75s）。
- 入门/退休与新夹具当前严格全目标Clippy零告警。脚本独立编译同源通过，但一轮读取ledger撞Windows错误33，作为真实夹具失败保留；已在共享helper区分锁竞争并重新编译。Cargo尝试覆盖仍在运行的旧script_language.exe被Windows拒绝，未停止旧回归，改独立输出exe验证，待旧进程结束补正式Cargo。
- 242文件保全审计：在内存撤去本次五文件增量后，整树重新精确匹配83baaa3e0b45c50c424364ff05be66a142daa00c73092097ed15b5ad59848719，证实未覆盖其他既有改动。该次当前摘要ed9c437ae451c1c9d89f0007cb8abdf20353a1fa2d554216c418770b699b92d5早于统一readiness和open夹具修订，只属于当时快照；最终摘要待补。五文档528项本地引用无实际缺失；初审四处标点slug误报已按Markdown标题规则逐项复核。

2026-11-27 验收接续实读：旧核心66555完整终态810通过/2失败/1忽略，5533.77s；两失败为已单项修过的只读FD旧夹具，以及shell sleep 1在后续持久日志/ps前已自然退出的竞态判据（待修）。最新独立脚本父树86964为1/0（21.45s），后台应用7274为1/0（88.65s），均含取消树join生产修复；不是旧全量全绿证据。旧集成5234继续运行，未中止。A/B同步成本修复后的持久计量23242为21通过/0失败/1辅助忽略（20.29s）；原2秒取消门保持，待空闲精确复验后判断性能或判据。

2026-11-27 判据复审：无取消的独立同库对照28926严格编译后exit0，exit-only 9.5537509s、true-and-exit 4.7744285s。整段Shell含启动/日志/同步落盘的<2s断言不能证明取消唤醒，故tests/script/jobs.rs两条及真实fd_cli一条改为保留真实耗时输出和原功能断言；无IO控制5项43474为5/0（0.05s），pipe长timer原<2s守卫为1/0（0.00s），该阈值未调大。先前7.1055947s等端到端失败值继续保留，不能宣称2秒性能达标。ps运行态改由持有未完成capability的确定性展示守卫，20252两专项各1/0（9.23s、19.93s）。源树保全在后续定点修改前已验证：14个本轮旧文件以原bytes在内存撤去后242文件精确回到83baaa3e0b45c50c424364ff05be66a142daa00c73092097ed15b5ad59848719。随后Node双编译超过默认30s触发工具自动reset，原bytes及第8项内存候选丢失（生产源码/既有dirty未恢复、未删除）；两exe产物存在，严格编译终态未取回，不冒充编译exit0，正反实际运行另验。第8项仍pending，需重建内存候选；之后不再依赖已丢失的变量。

2026-11-28 最终验收接续：旧脚本全量5234已实读199/6（3601.24s），六个真实失败保留，不冒充全绿。最新源码改为进程内真实副作用/作业终态rendezvous（support::await_job_effect），撤去不适用的启动空闲秒表；CLI保留原独立进程progress等待。最新243文件冻结SHA-256 1dbaa24d6a8f905ba7d43d477bf13206ecde3b78395d497c35266b9ff0466228；79636正式Cargo九条取消专项进行中。持久计量最新21/0/1（89696，21.45s）；真实global CLI三项3/0/2（63426，93.25s），覆盖默认程序fsstat/full/io/pools、四进程写480/读9840且pending0，以及另一进程旧FD代的真实allocation保留。修正后的脚本两项23431分别1/0（12.63s、15.32s），整段耗时7.3210547s/8.7776214s；省略取消输入的内存反例明确0/1（41.88s），自然exited0且root/after-cancel实际仍存在，不是改时间值求绿。533项本地路径/锚点审计missing均[]。第7项仍待最新FD/后台CLI、严格检查及配对收尾，8—11保持pending。


<a id="shared-live-store-2026-11-28"></a>
## 第8项：共享持久块、快照与 live overlay（2026-11-28，实现与专项记录）

本节记录第8项实现与原专项过程；当前第7/8项Windows全量终态以[最新冻结验收](#windows-fs78-full-acceptance-2026-11-28)为准，以下保留当时的待验状态。后续第9/10项实现另见[显式安全域与网络FS](#secure-domain-network-2026-11-28)。

### 实现与成本

- [共享块后端](../src/filesystem/vfs/shared_store.rs)在现有ELARABK1双根之上存放ELARASH1引用目录；[目录格式](../src/filesystem/vfs/shared_catalog.rs)规范编码、限制64个视图、64字节ASCII名称与2MiB目录。每个逻辑record引用一个不可变blob，SHA-256候选桶后比较完整字节，相同内容只存一份。快照和overlay创建只增加引用元数据；移除视图只回收没有任何引用的blob，底层双根继续保护前一代。
- Branch可写，Snapshot冻结，Overlay固定引用一个Snapshot基线。提交带预期revision，陈旧版本拒绝。三方合并逐record key比较基线/overlay/目标，同一key两侧不同修改返回Conflict且零发布；这不是逐文件文本合并。文件系统header、分配器或时钟record也可能冲突。目标挂载中拒绝合并，基线被overlay引用时拒绝删除。合并前重新验证完整inode/目录图。
- [普通写入持久接线](../src/filesystem/vfs/persistence.rs)覆盖通用edit、replace、open create/truncate和File.change（write_at/truncate/append）。先取得namespace与revision协调，再持live state锁；持久提交成功才替换live tree。CommitFailure::Refused保持旧树和原可写状态；Unconfirmed保持旧live树并转RecoveryReadOnly，调用者必须重开确认磁盘代。无名但仍打开的inode保留于运行态，不作为有名文件重开。
- [DataRoot挂载域](../src/filesystem/shared_images.rs)按(ObjectId, storage_generation)共享一个域；独立family/进程写域由既有协作租约排斥。同一view在同域仅挂载一次；活域沿用首次缓存预算，后续不同cache_pages明确返回Busy，最后卸载后可用新预算重挂。注册表在域查找时剔除strong_count为0的Weak登记，避免反复挂卸积累旧代。域持已授予的真实文件句柄，image rename/unlink后仍写原代；最后mount/FD释放后才释放租约。detach的DataRoot使用空VFS注册表，避免root→volume→root所有权环；unmount在释放registry锁后销毁volume。
- 每次持久写与管理操作在namespace门内重新打开Store，全部暂态Store在退门前关闭；保留第7项cache_scope口径。当前会解码/验证整池并构造记录和引用索引，时间/临时内存随池内容增长；cache_pages只约束底层页缓存，不是整池内存上限。没有常数成本或常驻全局缓存预算承诺。
- 保留管理员、受管UserData、OwnerRequest与Ordinary资源门；不接受真实磁盘/设备挂载。当前共享只在一个镜像池内，未实现跨池安全域共享或透明加密。format_named预验可容纳两份完整初始根，成功后分别破坏任一root仍可恢复；recovery只读、显式全unmount后repair，不把故障注入当真实断电。

### 真实命令

HELP与[命令适配](../src/script/vfs.rs)接入以下入口。示例由正式测试shared_cli_creates_live_pool_snapshots_merges_and_reopens执行，创建和写入仅限独立fixture。

~~~text
vfs shared-create POINT IMAGE NAME SLOTS CACHE_PAGES
vfs shared-stat IMAGE CACHE_PAGES
vfs shared-snapshot IMAGE SOURCE NAME CACHE_PAGES
vfs shared-overlay IMAGE BASE NAME CACHE_PAGES
vfs shared-mount IMAGE NAME POINT CACHE_PAGES
vfs shared-merge IMAGE OVERLAY TARGET CACHE_PAGES
vfs shared-remove IMAGE NAME CACHE_PAGES
vfs shared-repair IMAGE CACHE_PAGES
~~~

### 证据与修订

- 正式测试入口：[共享块与恢复](../tests/filesystem/shared_store.rs)、[普通写入/命令/真实进程生命周期](../tests/filesystem/shared_live.rs)、[发布状态与锁顺序](../src/filesystem/vfs/persistence.rs)。子进程helper正式路径为filesystem::tests::shared_live::shared_live_process_helper，仅由父测试显式调用。
- 落盘前完整crate候选严格rustc -D warnings编译exit0：shared过滤组25/0（115.34s），live与CLI组5/0（66.06s），publication组7/0（17.89s）；这些过滤组包含既有测试，不能相加当新增条数。真实进程排斥/exit23恢复1/0（82.09s），unlink后持有原代1/0（58.40s）。最后底层8/0（9.24s）新增初始双根恢复和重复字段/dangling blob/未知record/孤儿blob拒绝。
- 四处普通写入接线分别摘掉，严格编译均exit0，原发布通道测试各精确0/1：edit丢/new、replace重开仍old、open丢/opened、FD修改重开仍replace。冻结、revision和共享引用三处早前必要性反例也均成功编译后0/1；快照20个unique payload，撤去共享后40。未修改生产断言或降低阈值。
- 第7项旧源树243文件SHA-256为51ecdb7327df1a155491a1dbd3e5d91a4a3c9e4d2090145132f048fe858823a8。其全量session47178的核心816/0/1（2047.45s）、严格Clippy/build通过，但execution_cli为24/2（517.62s），全量仍运行。原Host锁holder用sleep60自然到期，只观察到2次而非3次LockConflict；后台应用未在15秒idle内发布ready。原失败保留，不能用隔离通过替换。两holder现改保留stdin直到parent kill，ready保留实际进展门；后台应用按实际jobs终态/ready协议等待，保留Busy、取消130、无late及EOF trap唯一性判据。没有增加秒数。
- 当前已落盘，正式Cargo编译与新树相关验收进行中。完整Windows冻结矩阵、Linux原生和真实断电尚未完成；WSL只读探测未识别可用环境，不安装或修改本机配置。

第8项后续复审：正式构建exit0（2m18s）；首轮正式shared过滤30/0/1（132.88s）、publication7/0（14.97s）、VFS36/0（21.35s）、block_store10/0（25.04s）。首轮Clippy仅发现测试对SystemModules/Logger无效drop，已用正常借用结束处理并严格复验exit0（2m33s），未降低lint。其后新增[共享域生命周期/缓存策略守卫](../tests/filesystem/shared_domain.rs)：未修域行为的完整crate内存编译-D warnings exit0，两条实测均失败0/2（51.22s），分别观察到Weak登记2而非1、变更缓存预算被静默接受。修正已落盘，正式复验16289进行中；此前通过数字不外推该次修订。

共享域修后正式Cargo专项16289：2/0（42.48s），两条原断言未改。当前250个Rust/Cargo源码冻结SHA-256为1f404fb341b6cb7a1b777b845a3e2785120dc666027930d8ff16f67f6ba92490；最终shared过滤复验、execution完整CLI与严格检查/默认build继续。


### 2026-11-28 正式落盘后的验收终态

本轮完成第8项主体实现和Windows受影响专项，完整阶段仍记in_progress，等待最新整树全量；不把候选、旧全量或相关专项相加冒充最新全量。

| 检查 | 真实终态 | 范围 |
|---|---|---|
| 最终共享组83410 | 32通过 / 0失败 / 1辅助忽略，166.44s，exit0 | Cargo生成的当前lib测试exe；含底层8项、普通写入与CLI、真实跨进程exit23恢复、image rename/unlink及两条域生命周期守卫，也包含既有相关测试 |
| 执行CLI完整组5601 | 26/0，387.39s | 当前正式Cargo；Host/CWD holder、后台应用进入/取消/EOF trap、安装更新等全部通过 |
| 全局会计CLI5601 | 3/0/2辅助忽略，165.38s | 该批次编译时域末轮修订尚未落入bin，作为该次快照证据保留；最终默认程序另实跑共享池发现和持久IO |
| 发布、VFS、块存储组5601 | 分别7/0（14.97s）、36/0（21.35s）、10/0（25.04s） | 发生在域末轮修订前，作为相应快照证据保留；最终共享组和域专项覆盖后续变化 |
| 最终严格Clippy5601 | all-targets -D warnings，exit0，20.33s | 当前250文件冻结 |
| 最终默认build5601 | exit0，1m07s | 当前默认elara-host.exe |
| 默认程序双启动78197 | 两进程exit0、stderr空，SHARED_DEFAULT_SMOKE_OK | 八条shared命令实际闭环，第二进程内容overlay、只剩main视图；配置、根标记及根外sentinel逐字节保全 |

最终250个Rust/测试/Cargo文件SHA-256为1f404fb341b6cb7a1b777b845a3e2785120dc666027930d8ff16f67f6ba92490，摘要规则仍为排序的path:字节数:SHA256逐行LF、无末尾换行后SHA256。最终程序80406872字节，SHA-256 9bff592f2fcccc614b28946b41df02a776e88e3db907e978d5710acd857f6774。在内存撤去本轮源码增量后，原243文件精确匹配接续起点51ecdb7327df1a155491a1dbd3e5d91a4a3c9e4d2090145132f048fe858823a8，已有dirty保全；未提交推送、未清理或修改系统配置。

默认双启动最终fsstat pools：1个镜像，capacity 524288、verified_used 40960、writable_free 483328、read_only_unclassified 0字节；Store关闭scope保持AllDataRootBlockApiStoresClosedAtNamespaceGate。实际内容重开为overlay，image为Clean、block generation 13，view main revision 4。持久IO序列283、Synchronized、十通道in_flight全0；该读取是当时的冻结观察，不承诺后续Shell日志不会增长。

旧243文件全量47178已完整结束：1084通过、2失败、3忽略，唯一失败target为execution_cli；脚本205/0（1383.81s）、setgid1/0（26.92s）、sticky1/0（64.53s）、原生PTY密码输入1/0（4.69s）。旧Host锁holder和后台应用readiness两失败保留；当前execution_cli 26/0证明修订后专项通过，不把旧全量改写为全绿。第7项及第11项的最新整树矩阵仍待验收。

Linux只读探测：wsl --list仍exit1只显示安装/用法；PATH未发现docker/qemu-system-x86_64/VBoxManage。未识别可用Linux原生环境，也未获得可用于真实断电的一次性VM/虚拟盘。第9项透明认证加密与安全域跨卷全局物理去重、第10项网络FS/跨DataRoot身份仍pending；当前同池view共享不认作跨池全局去重。

最终自洽审计：五文档546项本地路径/锚点missing=[]；新增七个Rust文件整份rustfmt字节一致，git diff --check exit0（既有LF/CRLF提示保留）。最后复核250文件源码摘要仍为1f404fb341b6cb7a1b777b845a3e2785120dc666027930d8ff16f67f6ba92490。


<a id="sealed-shared-live-2026-11-28"></a>
## 第9项增量：加密共享卷的透明持久写入（2026-11-28）

本节是本轮加密共享卷的实现、成本与证据入口。本节保留早前增量快照；后续密钥封套轮换、域内多池共享及真实TCP见[最新接续](#secure-domain-network-2026-11-28)。基于既有ELARABD1和ELARASH1，不将本增量判为第9项整体完成。普通Host文件、Shell日志和密钥文件仍沿原存储方式；加密范围仅为显式创建/挂载的镜像。

### 实现及安全边界

- [SharedImage与设备分支](../src/filesystem/shared_device.rs)显式区分Plain/Sealed；原有字符串API保持明文语义，加密调用提供image和key_file。密钥每次管理调用均通过既有管理员、Host UserData、登记归属、OwnerRequest、仅本人虚拟权限位及精确32字节门读取；无密钥猜测、格式自动降级或失败后明文重试。
- [共享域与发布接线](../src/filesystem/shared_images.rs)复用同一个快照/overlay/merge/repair实现，以及普通路径和FD的持久发布。挂载域保留Zeroizing密钥能力和真实原代句柄；image改名后继续使用原对象/代际。最后mount/FD释放后才结束该域及租约。密钥路径被换代或删除不会追溯撤销已经授予的live能力，后续管理调用和新挂载仍重新验证；这不是密钥轮换实现。
- 已缓存的加密域也用本次提供的密钥认证镜像，认证完成前不返回缓存能力；Plain/Sealed模式交叉请求拒绝。普通明文缓存域保留原IO成本。加密管理操作在已挂载域上增加一次认证Store读取；解码/索引/全图校验仍随pool大小增长，不能宣称常数时间或全局cache_pages内存上限。
- [ELARABD1块适配](../src/filesystem/vfs/sealed.rs)保持4096字节逻辑块、12字节随机nonce和16字节标签，编码4124字节、占8192字节物理槽。AAD绑定key派生域、受管ObjectId/storage_generation和块号，因此同根内复制密文到另一受管对象不能解密，image改名不改变绑定。没有新增跨DataRoot根身份或防整镜像历史重放的外部单调锚。
- 普通写入成功沿既有两代COW/同步协议确认后更新live tree；容量拒绝保留旧树，未确认发布保持RecoveryReadOnly语义。认证失败由设备枚举正确传递到双根恢复：单根损坏只读回退，所有视图卸载后才能显式repair；无可认证幸存根返回Crypto。测试注入不是物理断电。
- 共享与去重依然限于同一镜像pool的多个view，快照/overlay只加引用。密钥轮换、安全域内跨镜像pool物理共享，以及第10项网络FS/跨DataRoot身份继续未完成。

### 命令与计量

[命令实现](../src/script/vfs.rs)将下面八条显式加密命令接到现有共享卷操作，参数数量预检后再执行；普通shared-*接口保持明文模式。

~~~text
vfs shared-sealed-create MOUNT IMAGE KEYFILE NAME SLOTS CACHE_PAGES
vfs shared-sealed-stat IMAGE KEYFILE CACHE_PAGES
vfs shared-sealed-snapshot IMAGE KEYFILE SOURCE NAME CACHE_PAGES
vfs shared-sealed-overlay IMAGE KEYFILE BASE NAME CACHE_PAGES
vfs shared-sealed-mount IMAGE KEYFILE NAME MOUNT CACHE_PAGES
vfs shared-sealed-merge IMAGE KEYFILE OVERLAY TARGET CACHE_PAGES
vfs shared-sealed-remove IMAGE KEYFILE NAME CACHE_PAGES
vfs shared-sealed-repair IMAGE KEYFILE CACHE_PAGES
~~~

shared-sealed-stat内的Store容量/读写与blob统计使用解密后的逻辑单位；加密操作在底层block_image_io中累计实际密文传输，Host全根inventory仍按原生身份计量镜像真实allocation。fsstat pools按明文ELARABK1签名发现，不能无密钥发现/解码本加密格式；其中non_image_generations表示未识别该明文签名，并不证明该对象不是加密镜像。当前未登记自动密钥关联，不冒充加密pool全局发现或驻留预算。

### 可复验入口与证据

- [核心专项](../tests/filesystem/sealed_shared.rs)：路径create/replace、FD write_at/append/truncate及open create/truncate、link/rename、独立重开、原始密文无测试明文；cached wrong-key/模式隔离、同根另一对象密文移植拒绝、改名后绑定；snapshot共享、overlay合并和Busy门；NoSpace原树保全；单根损坏只读/全卸载repair/双根皆坏拒绝；真实进程排斥、exit23后重开。
- [默认程序CLI](../tests/sealed_shared_cli.rs)：独立新fixture配置，两个真实进程执行八命令、合并、重启读取；逐字节核对原始镜像、根标记、配置和根外sentinel。所有写入限测试夹具，未打开用户.env或真实数据根。
- 三处必要性对照26641均成功编译后Cargo101、精确0通过/1失败：去掉加密设备接线，物理镜像1048576而非2097152字节；跳过cached域本次密钥认证，wrong-key snapshot不再返回Crypto；去掉认证错误分类，损坏根不能回退。每轮finally逐字节恢复，未修改断言或阈值。
- 过程修订：all-targets首编发现上轮将外部tests/script/vfs.rs错误重复注册为库单测；保留tests/script_language.rs的正式集成注册并移除重复入口。新CLI首编误引用pub(crate)根标记常量，改为读取原协议后使用已核hex的字面量，不扩大生产可见性。首轮6/0/1（56.54s）及CLI1/0（32.42s）仅属各自当时快照，最终配对结果另列。

### Windows受影响验收证据

首个矩阵89869的全部功能专项、严格Clippy和默认build通过，但新CLI断言在标记常量缩短后出现一处rustfmt折行差异，矩阵整体exit1，未记为全绿。253文件SOURCE_BEFORE与SOURCE_AT_FAILURE均为82faf22cd6295aca3e98146e12bb4769efa9ea00c5b0975585b772d3dd504329。

| 首个矩阵检查 | 真实终态 |
|---|---|
| 严格Clippy | all-targets -D warnings，exit0，32.59s |
| shared过滤组 | 39通过/0失败/2子进程辅助忽略，187.03s |
| sealed::block_tests | 5/0，0.02s |
| 文件系统block_store组 | 11/0，21.72s |
| script_language的vfs_tests | 19/0，203.05s；不是完整脚本回归 |
| accounting_pools | 4/0，8.68s |
| accounting_persistent | 21通过/0失败/1退出辅助忽略，13.10s |
| 默认程序sealed_shared_cli | 1/0，30.56s，内部两个真实进程 |
| 默认build | exit0，42.45s |

各过滤组有重叠，不相加冒充独立测试总数。后续只修改两份新测试：核心测试显式导入std::assert_ne，CLI测试按rustfmt合并一条断言；所有135个src/Cargo文件和其他测试逐字节不变。生产摘要c96ce00ecca02de32750234c79dc8004c81e800f3d130a788a0ca8a3b97be971；最终新源码另做配对复验如下。

最终复验57784完整exit0，SEALED_SHARED_FINAL_FREEZE_OK：

| 最终批次检查 | 真实终态 |
|---|---|
| 严格Clippy | all-targets -D warnings，exit0，56.53s |
| sealed_shared核心组 | 6通过/0失败/1子进程辅助忽略，57.60s |
| sealed_shared_cli | 1/0，25.51s，内部两个真实默认程序进程 |
| 默认build | exit0，0.13s |
| 格式/差异 | 四个新增/修改整文件rustfmt --check、git diff --check均exit0；Git既有LF/CRLF提示保留 |

最终253文件SOURCE_BEFORE/SOURCE_AFTER同为b2fd0fcb7dfc90e9e8ff5009602bceaf4f795e95b43070026637cb2ebb29b228；摘要规则为Ordinal路径排序的path:字节数:SHA256，以LF连接、无末尾换行后再次SHA256。最初250文件起点acf4a75a4845851248447ebe7acb200a23e1582a6d4e87e2363bbf4d5aee17ef；本轮仅修改六个既有源码/测试文件并新增三个Rust文件，另外244个起点文件原bytes保全。没有提交/推送或清理既有dirty。
本轮加密共享卷增量在Windows受影响范围内完成；第9项整体仍in_progress。遵循用户前序决定未重新启动整树完整长回归；Linux原生和真实断电未验收。没有改注册表、服务、驱动、真实磁盘或其他系统配置。
修订：开头能力表中仍称缓存压力驱逐未接、透明共享持久写入未接和live overlay未实现的过期当前描述已就地改判；历史验收记录保留原快照范围。

最终收口审计：五文档565项本地路径/锚点missing=[]；实际落盘后git diff --check exit0，既有LF/CRLF提示保留。最终253文件源码摘要仍为b2fd0fcb7dfc90e9e8ff5009602bceaf4f795e95b43070026637cb2ebb29b228。默认二进制target/debug/elara-host.exe实存71024303字节，SHA-256 8abd0354290df6be4b0abcbd28dedf98d1cc2434def15841d8d68abe447fa841。起点250份文件中244份原bytes保持，改动仅六个既有文件和三个新增Rust文件；新增入口、命令表、当前能力表和唯一权威章节已同步。


<a id="secure-domain-network-2026-11-28"></a>
## 第9/10项接续：安全域、独立镜像池与回环网络FS（2026-11-28）

本节为本轮代码与证据唯一入口；第9/10项已完成本节显式安全域模式、域内跨镜像池去重、数值loopback网络及Windows受影响范围的冻结验收。此前ELARABD1/shared-sealed-*接口及格式保留，不静默迁移。新模式显式创建安全域，域内独立镜像池各有持久ID、完整文件系统目录、revision及重试回执，共用加密物理块仓。范围是一个域内的多镜像，不是任意不同域或任意旧镜像文件的全局去重；外部网络端点不在本轮授权范围。第11项本轮Windows/Linux VM受影响验收已完成；宿主物理断电与最新整树长回归未覆盖，见[后续证据](#linux-vm-acceptance-2026-11-28)。

### 存储与密钥协议

- [域目录与块仓](../src/filesystem/vfs/domain_store.rs)使用ELARADM1：独立池的record→blob引用、池身份/revision、最多64条近期提交回执，与blob在一个ELARABK1双根中原子发布。SHA-256只作候选桶，命中后比较完整字节。同内容跨池只引用一份物理blob，写入独立COW，不改变另一个池。snapshot建立冻结的新池，clone建立可写的新池。无当前引用的blob退出当前根，前一代继续受保护。上限64池、2MiB目录、32768条底层record。
- [安全域接线](../src/filesystem/secure_domain.rs)使用受管普通UserData descriptor和arena；密钥仍须管理员、OwnerRequest、仅本人权限位和精确32字节门。arena使用随机DEK；ELARAKR1以KEK认证封装DEK，并认证root native身份、domain随机ID、descriptor对象ID、arena对象/代、密钥路径与epoch。块AAD再绑定块号。root身份从已授权目录句柄取设备/卷ID及inode/file index；跨物理DataRoot复制不能直接解密。未实现跨根备份迁移或宿主身份更换后自动认领。
- domain-rotate在同一命名空间门内核对原descriptor bytes，沿既有受管替换事务原子发布新KEK封套，不改arena或池revision。它是包裹密钥轮换，不是DEK全盘重加密。活挂载和服务保留原授予能力；旧descriptor备份+旧KEK仍是能力，不承诺追溯撤销或外部单调防历史重放。transport token独立变更须停止原服务后重启。
- domains从受管OwnerRequest UserData登记发现ELARAKR1，并实际认证封套、arena和完整池图，不凭magic认领。默认用认证descriptor的密钥关联打开，不输出密钥内容。密钥/arena改名后不自动猜测新路径。多对象创建失败可能保留本次新建的受管空对象，不删除/认领陌生内容；无效descriptor不会返回为成功域。
- 普通路径和FD通过Persistence先协调、后锁live树；磁盘确认后更新live树。NoSpace保持原树；不确认发布转RecoveryReadOnly。单根认证损坏只读选择幸存根，所有挂载/导出释放后才能repair。修复仅重发幸存内容。
- 每4096字节逻辑槽占8192字节密文槽；跨池去重节省已用槽，不让预分配Host文件自动缩小。domain-stat给逻辑块仓和unique/referenced字节；宿主真实allocation仍由fsstat full盘点。fsstat pools继续是明文签名视图，新加密域由vfs domains/domain-stat发现，不相加重叠视图。每次重开/校验整域，成本随域大小增长；底层2页缓存不是总内存上限。

### 回环协议与身份

- [网络实现](../src/filesystem/network_fs.rs)只绑定/连接数值loopback地址，不接DNS、外部端点或真实设备。每端口固定导出一个池，生命周期受进程/net-stop管理，不安装服务或定时任务。导出在同一namespace门内取得池身份和pin，阻止删除/repair。
- pin为server root native身份/domain ID/pool ID，协议版本固定backend语义；net-inode再附持久inode，跨客户端根和重挂载仍可比较远端对象，不用本地runtime volume ID冒充远端身份。错pin/错token不返回明文目录或提交。token授予整池管理员capability，不是多用户认证或服务端逐用户ACL。
- 每连接用服务端/客户端随机challenge，经HMAC-SHA256派生分方向会话密钥；版本和pin进入派生。ChaCha20-Poly1305认证加密帧，nonce含序号。单帧上限8MiB含tag；读写50ms轮询取消、连接上限2秒、单连接协议期限10秒。超限目录不分段静默截断。PSK协议没有前向保密，不替代对外部署协议审计。
- 挂载是固定revision的checkout：读本地快照，每次写经真实TCP以expected revision和随机request ID提交。服务端验证完整图并CAS；旧checkout写入返回StaleRevision，重挂载刷新。没有逐读同步缓存、分布式POSIX FD锁或无冲突多主合并。
- 成功提交及request digest/revision在同一COW根；相同ID/body返回原revision，改body拒绝。丢确认时自动重连一次且复用ID；超过近期64条的旧请求依CAS防重复，但丢确认后取不到精确回执则Unconfirmed。发送前取消可明确拒绝，发送后不承诺回滚，不确定时保持原live树并只读，禁止盲目重做业务。

### 命令入口

~~~text
vfs root-id
vfs domains
vfs domain-create DESCRIPTOR ARENA KEYFILE SLOTS
vfs domain-stat DESCRIPTOR
vfs domain-rotate DESCRIPTOR NEW_KEYFILE
vfs domain-pool-create DESCRIPTOR POOL MOUNT
vfs domain-mount DESCRIPTOR POOL MOUNT
vfs domain-snapshot DESCRIPTOR SOURCE NAME
vfs domain-clone DESCRIPTOR SOURCE NAME
vfs domain-remove DESCRIPTOR POOL
vfs domain-repair DESCRIPTOR
vfs net-serve DESCRIPTOR POOL TOKENFILE PORT
vfs net-stop PORT
vfs net-mount ADDRESS IDENTITY TOKENFILE MOUNT
vfs net-cancel MOUNT
vfs net-inode PATH
~~~

PORT=0返回真实address/identity，客户端使用该字面pin。密钥不经终端传递；正式CLI测试完成密钥能力转交及两个独立根的闭环。

### 本轮验收与第11项边界

- [域专项](../tests/filesystem/secure_domain.rs)：最终5/0、50.59s，覆盖共享payload、独立COW/FD、独立重开、旧密钥拒绝/封套轮换/认证发现、跨根拒绝、持久回执、幸存根只读和闲置repair。首轮4/0、30.36s保留为旧快照。
- [真实TCP专项](../tests/filesystem/network_fs.rs)：最终4/0、22.16s，覆盖错token/pin、陈旧CAS、丢首个确认自动重连且revision只增一次、线上无测试明文、跨根普通路径/FD、取消唤醒及net-inode重挂载稳定性。首轮4/0、20.70s为旧快照。
- [正式默认程序CLI](../tests/domain_network_cli.rs)：最终1/0、49.34s；五个独立默认程序进程、两个根，域创建/双池/snapshot/clone/remove/rotate/发现/repair、真实服务端和客户端挂载写入/取消/停止、服务端重启核对两个池；arena无测试明文，配置及根外sentinel保全。首轮1/0、122.90s保留为过程证据。
- [故障模型](../tests/filesystem/domain_faults.rs)：最终2/0、0.70s；6个写入/同步边界乘撕裂/确认丢失两种模式，共12种，重开仅完整旧/新内容，数据和回执不可分离；另验NoSpace拒绝时池与回执均不发布。首轮1/0、0.87s为旧快照。模型不是真实物理断电。
- 历史失败保留：首次Linux交叉check缺x86_64-linux-gnu-gcc而exit1。后续已用项目target内便携Zig/QEMU解除工具链环境阻塞，Linux check、严格Clippy与ELF构建通过；实际Linux VM与突然掉电验收以[第11项当前证据](#linux-vm-acceptance-2026-11-28)为准。没有启用WSL/Hyper-V或更改宿主配置，完整Windows长矩阵依前序决定未重启。

修订：本节就地取代当前能力表中第9/10项一概未实现的描述；历史证据保持原快照范围。以下保留当时Windows冻结结果；后续Linux VM与突然掉电见第11项章节，仍不能外推为宿主物理断电或最新Windows整树全量通过。


### 最终冻结与必要性证据

最终批次67621完整exit0，标志DOMAIN_NETWORK_FINAL_FREEZE_OK；全程未修改Rust/Cargo源码。

| 检查 | 最终结果 | 实际测试/工具耗时 |
|---|---|---|
| 严格全目标Clippy | cargo clippy --offline --locked --all-targets -- -D warnings，exit0 | 20.11s |
| secure_domain库专项 | 5通过/0失败 | 50.59s |
| network_fs库专项 | 4通过/0失败 | 22.16s |
| domain_faults库专项 | 2通过/0失败，6边界/12故障情况及NoSpace | 0.70s |
| 原sealed_shared库专项 | 6通过/0失败/1辅助入口忽略 | 72.40s |
| ownership库专项 | 14通过/0失败 | 33.88s |
| 新domain_network_cli | 1通过/0失败，默认程序五进程/双根/真实TCP | 49.34s |
| 原sealed_shared_cli | 1通过/0失败，独立重启及密文保全 | 30.06s |
| 默认cargo build --offline --locked | exit0 | 包装计时123.06s |
| 七个新增Rust文件rustfmt --check | exit0 | 1.23s |
| git diff --check | exit0，仅该命令使用-c core.safecrlf=false屏蔽既有CRLF提示 | 0.56s |

五组核心共31通过/0失败/1辅助忽略，两组CLI各1通过/0失败；按不同测试入口计，不与过程批次重复累加，也不称整树全量。

源码指纹覆盖src/tests全部Rust及Cargo.toml/Cargo.lock，共260文件。相对POSIX路径排序后，以path:字节数:小写SHA256逐行连接（LF、无末尾换行）再求SHA256；冻结前后均为4ab19b100753b3fb3d52e930a5a01fe8af904cd793ecd5c9b71f69acc4d35a91。默认二进制target/debug/elara-host.exe为87533877字节，SHA256 b3a5efb1e7373e8cf2b6ea34d88130daa4287af8e5f2a02af120a71047bbe219。

必要性批次96234完整exit0，标志DOMAIN_NETWORK_NEGATIVES_OK：四处均先编译成功，再精确运行相应单测得到0通过/1失败/exit101；未改测试门或阈值，finally逐字节恢复生产源码。

- 摘掉全字节blob interning：独立池测试unique blobs从15变30，守卫失败。
- 摘掉持久request回执查询：丢确认重连得到Unconfirmed，无法取得原成功revision，守卫失败。
- 摘掉root绑定显式门：跨根移植失去规定的Crypto拒绝，守卫失败。
- 摘掉IO轮询取消门：停滞握手取消等待2秒超时，守卫失败。

既有dirty保全：在内存逆掉本轮六个旧源码增量、排除七个新增Rust文件后，253文件摘要精确恢复前轮b2fd0fcb7dfc90e9e8ff5009602bceaf4f795e95b43070026637cb2ebb29b228；其中247份旧文件原bytes不变。本轮不提交、推送、清理、安装环境或修改系统配置。KEK轮换不是DEK全盘重加密；网络挂载仍为固定revision checkout，外部网络端点与跨安全域去重的范围不改变；第11项实际Linux VM与突然掉电状态以[后续验收](#linux-vm-acceptance-2026-11-28)为准。

<a id="linux-vm-acceptance-2026-11-28"></a>
## 第11项：Linux VM运行与突然掉电验收（2026-11-28，本轮范围通过）

本节是第11项接续的当前证据入口。正式运行49876完整exit0，输出LINUX_VM_ACCEPTANCE_OK；本轮Windows/Linux VM受影响范围收口。Linux目标ELF由Windows交叉构建，不能写成Linux宿主本机编译；实际Linux内核运行、VM突然掉电、宿主物理断电分别判定。用户已明确放弃的最新整树长回归未重启。

### 可重现入口与隔离

- [验收入口](../tools/linux_acceptance.py)：prepare准备固定摘要的便携Zig 0.14.1、QEMU 20260811及Ubuntu 24.04镜像；check做Linux目标全目标严格Clippy；build生成默认程序、lib测试及两份CLI ELF；run --powercuts做Linux运行和六边界VM突然掉电；verify --powercuts串行执行以上阶段。
- 所有工具、依赖、缓存、构建清单和VM磁盘仅写target/。VM为独立6GiB QCOW2覆盖层，Ubuntu基础镜像只读引用；TCG、2个虚拟CPU、1536MiB内存，无宿主目录共享，restrict=on阻止外网，只有127.0.0.1随机端口SSH转发。临时测试密钥不取用用户密钥。
- [默认忽略的屏障测试](../tests/filesystem/domain_powercut.rs)委托真实File读写、sync_all及resize，只在已完成write/sync后输出屏障并阻塞，由宿主结束本次QEMU进程。它不向IO注入伪造错误，不替代原[12种内存故障模型](../tests/filesystem/domain_faults.rs)。
- 断电矩阵前先做正常提交对照并断言实际恰好六个write/sync边界。每个边界独立建池，确认writer仍活着后结束VM，重启同一覆盖层并要求boot_id改变。只接受完整旧/新内容、数据与回执一致、重试不重复；最终sync完成后必须保留新版。这证明范围是guest突然失电，不是宿主磁盘缓存丢失、物理扇区撕裂或宿主物理断电。

### 当前实测与保全

| 检查 | 本轮最终结果 |
|---|---|
| Linux全目标cargo check | exit0，215.16s |
| Linux全目标严格Clippy，CARGO_INCREMENTAL=0 | exit0，67.31s，无增量缓存拒绝访问告警 |
| Linux默认程序与三份测试ELF构建 | exit0；lib no-run 235.16s，两份CLI no-run 88.91s，总阶段328.14s |
| Windows全目标严格Clippy | exit0，43.88s |
| 新增辅助测试rustfmt、入口py_compile | exit0 |
| Linux secure_domain | 5/0，190.79s |
| Linux network_fs | 4/0，61.64s；取消原门未调大 |
| Linux domain_faults | 2/0，13.88s；6边界/12种内存模型，单独分列 |
| Linux sealed_shared | 6/0/1辅助忽略，186.00s |
| Linux ownership | 14/0，64.30s |
| Linux domain_network_cli | 1/0，135.14s；真实默认程序五进程双根TCP |
| Linux sealed_shared_cli | 1/0，71.37s；全部命令及独立重启 |
| 无断电提交对照 | prepare/write/verify均1/0；实际6边界，revision3及回执一致 |
| 六边界VM突然掉电 | 6/6；前5边界完整revision2，第6最终sync后完整revision3；7个boot_id互不重复，原子回执/幂等重试全部通过 |
| 宿主物理断电、最新整树长回归 | 未执行 |

构建清单target/platform-tools/linux-build.json已JSON往返验证。261文件源码SHA256为f203399faeb06b5caa21e481cf980cc088e9017e47ea200ee4703870b9248a2b；在内存排除新辅助测试并仅撤去mod注册后，260文件精确回到前轮4ab19b100753b3fb3d52e930a5a01fe8af904cd793ecd5c9b71f69acc4d35a91。生产Rust与Cargo文件未作本轮修改，Windows默认elara-host.exe的大小87533877及SHA256 b3a5efb1e7373e8cf2b6ea34d88130daa4287af8e5f2a02af120a71047bbe219不变。无提交、推送、清理或宿主配置修改。

启动修订保留：首次预检600s未取得SSH就绪，exit1并仅结束自身QEMU。第二次正式启动已取得NoCloud、网络及SSH公钥认证证据，但12s命令探针超时使包装退出；failed回执和基础镜像未变证据已保存。已将慢SSH会话超时作为600s启动预算内的可重试状态，并提供只允许boots=0失败夹具的--resume，不复用任何已确认执行过项目测试的夹具；项目业务超时与断言未放宽。后续从该未执行测试的覆盖层续启，已完成五核心组31/0/1、新旧两CLI各1/0及无断电六边界对照；随后VM断电矩阵6/6通过，完整包装exit0；上述两次启动失败作为历史保留，不再作为当前阻塞。

### 六边界突然掉电最终证据

每次都在真实IO完成且writer仍阻塞时结束本次QEMU；6次QEMU exit均为1、SSH均为255，没有收到未返回提交的成功确认。随后重新启动同一覆盖层，先等cloud-init done，再验证新boot_id、内容/回执原子性、同一请求重试只到revision3及改body拒绝。辅助入口重复执行不与31条核心测试累加成独立用例数。

| 边界 | 已完成的真实IO点 | 重开结果 | 回执与重试 |
|---|---|---|---|
| 1 | 第1次write | revision2 / Clean | 原子，重试revision3，不重复提交 |
| 2 | 第2次write | revision2 / Clean | 原子，重试revision3，不重复提交 |
| 3 | 第3次write | revision2 / Clean | 原子，重试revision3，不重复提交 |
| 4 | 首次sync：数据/manifest | revision2 / Clean | 原子，重试revision3，不重复提交 |
| 5 | 新根write | revision2 / Clean | 原子，重试revision3，不重复提交 |
| 6 | 最终sync | revision3 / Clean | 原子，重试revision3，不重复提交 |

最终sync边界使用EXPECT_NEW=1，必须恢复revision3；其他边界仅允许完整旧/新结果。上述实际观察不能外推为所有宿主文件系统、物理断电、物理扇区撕裂或宿主磁盘缓存丢失均已验证。

### 回执、来源与最终保全

主回执为target/test-data/linux-vm-71ce74d5ded14940afae716422622f64/receipt.json，status=passed；SHA256 5de0e5ca1e4694843ac85337c310f2acd6ea06a467dfd4722e69b52f91d25fc9，已实际写入/回读并通过JSON往返验证。7个不同boot_id和6条边界/PID/退出码/前后boot_id均存于回执；runner SHA256为1a9daf43369ff075ba13503163f31caf24ef4adffba4ddf64ae7ed3f405d6050。

构建清单target/platform-tools/linux-build.json与固定来源/摘要清单target/platform-tools/linux-toolchain.json均存在并已往返核验。四份Linux ELF在运行前后大小/SHA256均匹配构建清单：

| ELF | 字节数 | SHA256 |
|---|---:|---|
| elara-host | 76680672 | 716dfcfaea3f53367cc6478a3582aa1db6c4937043a49fff5641abf61121d00b |
| elara_os | 103830696 | 6f5dde991d6915ab915bab45328406de1bc2b05acc47381787e3a62f52b562c2 |
| domain_network_cli | 70645664 | 1f320318496c0de15c6133a48af0d0309ebf8724d5f169862fd98c531eafaa7f |
| sealed_shared_cli | 6886344 | 90a1c9dc2d655de2e46a9e04ef3f1c59c5ba4fade0362e9c7707bf7ea0f4d6bf |

收尾独立核验：六条屏障种类与boot_id链一一匹配；QCOW2离线check exit0、check-errors=0；Ubuntu基础镜像SHA256不变；261文件源码仍与构建清单一致；内存逆向重建的原260文件摘要精确恢复前轮冻结；Windows默认程序大小/SHA256不变。新增辅助测试格式与Python编译检查通过，无本轮生产Rust/Cargo改动。

本轮分别取得prepare、check、build和run --powercuts --resume的真实终态；没有额外重跑整条verify或用户已放弃的整树长回归。重复验收用默认run创建新的独立夹具；--resume只接受boots=0且未运行项目测试的失败夹具，本轮passed夹具会被拒绝重用。

修订记录：缺Linux C编译器的历史失败已由便携适配器及真实交叉构建解除；慢SSH会话超时改为600s启动预算内有界重试，业务/取消超时和测试断言未调大。第9/10原Windows证据仍保持原范围，第11新证据另列；宿主物理断电和最新整树长回归没有被勾为通过。无提交、推送、清理、定时任务或宿主系统配置修改。

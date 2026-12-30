# 手工网络期望文件真实来宾块 I/O 故障冻结合同

基线 main：cca3848ff94ff292b23924fd6d11ca9548205466。开发分支 codex/network-manual-block-io。本合同尚无正式验收回执；当前状态只看[网络账本](network.md)，接续只看[当前入口](network-resume.md)。完整范围仍为[完整网络计划](network-completion-plan.md)，本块不代表类别 3.3、断电耐久或整个网络完成。

## 用户行为及不变量

原默认发行的 Ring3 `netcfg manual apply` 通过原受保护 `/data/netd.manual`、原 Runtime/Journal/VirtIO 路径保存。已有 42/24、DNS3、route7/metric321 时尝试保存 43/24、metric322；真实虚拟块写或 flush 失败不得报告 Saved。必须单独核实失败后 live 地址/路由、受管 netd 状态、同 boot 再次操作和原资源清退，而非把宿主文件篡改当成来宾 I/O 故障。

- Journal 原顺序为 72 payload 扇区 → flush → header → flush；任意失败锁存 poisoned，直到 remount。不得绕过错误返回、重建 Runtime、扩大授权或调等待时长掩盖失败。
- 末次 flush 失败是**未确认提交**，不是保证未写入。重启若实际磁盘已有校验完整的新 bank，可以恢复新记录，但旧 boot 仍必须报告未确认，不能事后改判 Saved。必须把保留旧记录和可能提交的新记录分别核算。
- 去掉注入规则的相同来宾路径必须 Saved 并实际切换；保留规则但未命中不算故障通过。QMP 设备统计必须证明错误确实到达来宾实际 VirtIO 后端。
- 恢复试验必须使用失败后的**同一盘**重新启动、正常挂载、实际地址/路由/DNS/HTTP 观察，并能重新保存；不能复制回 seed 掩盖失败结果。

## 后端与证据边界

仅在自有复制盘使用 QEMU `raw → blkdebug → file`；正常发行原 QEMU 命令无默认变化。宿主 Windows 网络、时钟、系统配置改动 0；不建任务、不用 TAP、不新增公网请求。模型是 **TCG 下真实来宾虚拟块 I/O 错误**，不是物理磁盘硬件故障、主机掉电或断电耐久。

本机工具来源为 `target/platform-tools/qemu-20260811/`；实际版本与工具字节另记证据，不由目录名推定。官方随包说明为 `share/doc/devel/testing/blkdebug.html`、`share/doc/interop/qemu-qmp-ref.html`。`blkdebug` 直接作为根节点虽接受 write_aio 规则，却不接收 raw 的该事件，不能只看配置即宣称注入成功。flush 在 qemu-io 中可能仅以非零进程状态报错而不打印 strerror，必须有无规则对照及实际来宾失败计数。

## 正式出口（尚未完成）

1. 小规模真实日志先校准 payload/header/两次 flush 的精确失败边界及服务行为，保留失败批，不调阈值求绿。
2. 同源冻结实际工具、输入、ELF/内核/启动卷；新矩阵禁止运行中改冻结源码。
3. 独立复验原始 UART、QMP、逐帧 peer、双 bank 字节、同盘重启、再写和资源清退；必要门破坏对照必须精确拒绝。
4. 受影响 SDK/CLI/受管 netd 原生回归、共享 Rust 与 no_std、原默认/配置启动回归及工具默认分支兼容；宿主共享测试栈仍为 16 MiB。
5. 可安全重新导入的完整证据包，重导入后复审全部语义，不仅核摘要。
6. 单中文提交 → main 实测 → 分别 push Gitee/GitHub → 分别 ls-remote 核完整 SHA → 仅按归属清理。AGENTS.md 已在 b1d4463 提交，不制造无变化提交；主仓 target 与其他 worktree 保留。

## 本增量正式矩阵与独立出口

正式入口为 tools/network/manual_config_block_formal.py，独立入口为 tools/network/manual_config_block_verify.py；两者均只接受新的 target/network-manual-apply 下输出目录，不覆盖旧批。正式回执在独立原件审计、指定门语义破坏及安全重导入全复审之后生成，不由 runner 单独认证。

- 冻结 foundation.inputs 完整闭包及本合同；保护输入47件逐件重核。冻结覆盖其他会话文件不等于将其纳入本增量提交。每轮矩阵结束重核全部输入，不在运行中修源码。
- 共享1434唯一Rust、30定向、四个 no_std、fmt 与 strict Clippy；共享测试显式16MiB栈。原 SDK I/O 5286检查/5反例、reconcile77/7反例、request CLI2590/5反例、netd Apply1813/5反例全部从当前源码重跑，保持原 ELF 容量及严格编译。原生 syscall 边界是 modeled，不冒充来宾。
- 三项真实 qemu-io 后端控制和两项失败采集生命周期控制；同时记录实际两件 QEMU 工具摘要与版本。后者是观察器模型，不是新增来宾启动。
- 当前默认发行重新构建并 strict Clippy；seed一启动、正常/首payload/末payload/header/首flush/末flush六场景各一故障及一同盘恢复，共13启动。每boot保存完整原始 UART/QMP/peer、journal前后字节、kernel/full-disk/非journal区域前后身份。CLI前必须73成功写/3成功flush/0错；原控制不报错、五故障报78/error5、poisoned重试不再产生块写/flush；失败boot仍用原42地址实际NSS/HTTP。恢复实际读DATA_RECOVERY类型/序号与丢弃bank，之后成功再保存43。13boot共19私网HTTP及38 fixture.elara DNS。
- 将实际seed镜像原字节复制到 compat-image（不清空journal，不重建权限），调用原 manual_config_apply_ring3.run 的默认无 block_backend 分支，实际完成Apply、同盘恢复/Clear、tombstone三启动；原始命令须仍为 -drive 而没有 -blockdev/-qmp/-S。记录每boot前后完整身份与journal，独立审计，不将无规则但仍启用后端的控制替代默认分支兼容。
- 原max/qemu64冷暖四启动、network-config冷暖两启动，完整原场景、实际构建/Clippy及冻结源身份重新复验；正式合计22启动，不加上历史开发批。
- 完整证据清册、冻结源码包、安全唯一普通成员导入；导入副本不访问旧开发目录或原selected-origin，即可重跑全部语义。语义破坏对照保持外层绑定并命中指定业务门，不仅依赖清册摘要。

实际命令（均要求新目录；r1只是批次名，不代表已经通过）：

```powershell
python -X utf8 -B -u tools/network/manual_config_block_formal.py --out-dir target/network-manual-apply/block-formal-r1
python -X utf8 -B -u tools/network/manual_config_block_verify.py --out-dir target/network-manual-apply/block-formal-r1 --roundtrip target/network-manual-apply/block-roundtrip-r1 --receipt docs/network-manual-block-acceptance-2026-12-30.json
```

源码归属只包括本合同、network/resume账本、本块manual_config_block_*.py及default_boot.py的显式可选后端；生产Rust/C/SDK不改。完成出口仍须main实测与两远端完整SHA，不能用22启动推定Git交付。物理断电、真实长运行、类别3.3其余配置及完整计划仍未验收；公网新增0。

## 开发失败记录

- block-backend-lifecycle-r1：三项真实后端控制成功，但新增采集模型对同一exclusive回执路径调用finish两次，命中FileExistsError而非期望的不完整成功断言；整批failed。修为两个独立输出目录，不放宽原exclusive写入门，也不覆盖旧批。

- block-backend-r1：空 set-state 数组在 JSON filename 解析中不支持，预检失败；改为没有规则就省略该键。
- block-backend-r2：缺少上层 raw 的 write_aio 事件来源，实际写成功，正确拒绝；未把配置被接受当成成功注入。
- block-backend-r3：写失败和后续写成功已观察；flush 的 qemu-io 只返回 1，观察器错误地要求打印 strerror，故整批失败。
- block-backend-r4：三项后端预检通过；不抵充 Ring3 或正式验收。
- block-ring3-r1：复用源身份门发现当前 default_boot.py 已有新显式后端参数，不再声称旧完整构建闭包不变；后续改为实际重建当前默认发行。
- block-ring3-r2：当前内核严格构建及 seed 真启动/HTTP 成功，但新脚本错误嵌套原协议不允许嵌套的 phase，观察器正确拒绝；此批仍失败，不更改原 phase 门。
- block-ring3-r3：seed 与去掉规则的相同 Ring3 保存路径成功；首次 payload 注入提前命中 init 的 service.epoch 更新，原 init 以 SERVICE_INIT_FAIL epoch write 及来宾 35 退出，整批失败。它不是目标 CLI 保存通过；也不将启动持久代际的 fail-closed 偷改成允许复用身份。已读 init.c 的原门，后续按其单次 Journal 提交精确定位 CLI，并独立核 QMP 保存前计数，不能仅凭状态规则推定命中。原 finish 的二次快照断言曾遮住首个来宾错误，后续失败路径仍保存实际已有 QMP，但不再覆盖原异常。

## 2026-12-30 开发结果，不抵充正式出口

block-ring3-r4 为6启动/五场景观察及独立raw审计；block-ring3-r5 为全新13启动，额外包含第72个payload扇区失败、同boot再保存拒绝、故障时原配置的NSS/HTTP及同盘重启/再写。runner及block_r5_review.py均实际退出0，共19私网HTTP/38 fixture DNS；每个原始boot退出33。完整当前证据与下一步仅在账本顶部，不将两批相加或拼接。

QMP CLI前严格73成功写/3成功flush、0错误；之后成功写/成功flush/失败写/失败flush分别为正常(73,3,0,0)、payload首扇区(0,0,1,0)、payload第72扇区(71,0,1,0)、header(72,1,1,0)、首flush(72,0,0,1)、末flush(73,1,0,1)。QMP错误事件中flush同样归operation=write，**必须靠failed_flush_operations分账**，不得只凭operation名称误分类。五故障旧boot均未确认、live42/321、再保存仍失败且无额外块I/O；移除注入后同盘恢复，末flush实际恢复43，其余四故障恢复42；随后都成功保存43。

独立复审重读真实DATA_RECOVERY类型/序号、原始串口与逐帧peer、QMP及bank字节，并有3项指定门拒绝的观察器反事实。不等于生产门摘除，也不是完整正式往返。当前生产Rust/SDK/授权未改；AGENTS.md已在基线提交，本块仍未提交。

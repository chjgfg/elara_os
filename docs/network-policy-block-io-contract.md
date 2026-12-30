# DHCP 策略文件真实来宾块 I/O 故障冻结合同

基线 main：1a7ecd466ff094958f963d618bd60b5a8c128e5e；开发分支 codex/network-policy-block-io。冻结时尚无正式回执，实际状态只看[网络账本](network.md)，接续只看[当前入口](network-resume.md)。本块属于[完整网络计划](network-completion-plan.md)类别3.3的有限增量，不代表整个类别或网络完成。

## 用户行为与范围

复用原默认发行、原 `netd --policy-set / --policy-show`、原受保护 `/data/netd.policy`、Runtime/Journal/VirtIO。前块手工配置文件的故障结论不得直接外推。本块没有生产 Rust/C/SDK、授权或 Windows 配置改动。

策略六字段依次是 initial_delay_ms / retry_ms / max_attempts / probe_wait_ms / decline_wait_ms / route_metric：

| 记录 | delay | retry | attempts | probe | decline | metric |
|---|---:|---:|---:|---:|---:|---:|
| OLD | 0 | 4000 | 4 | 1000 | 10000 | 321 |
| NEW | 0 | 7000 | 3 | 2000 | 20000 | 322 |

完整记录固定160字节；独立核 magic、长度、全部六字段、88字节reserved及FNV损坏校验。FNV不是认证。先保持手工10.0.2.42/24、DNS3、metric321，保存策略只改变next-boot文件，不能改变当前live。故障保存和随后读取都必须78，不可输出默认策略冒充正常读取；同boot再试仍78且不得增加块写/flush。

失败盘原样直接重启，核恢复选择及实际show，重写NEW成功；随后Clear手工配置，原netd加载文件并全新DORA/ARP，实际地址15、路由metric322、NSS/HTTP成功，最后manual tombstone及本次ACK租约匹配。文件读回、完整落盘、实际路由是三个不同证据层。既有NETD_POLICY每个服务代际只打印一次，手工HOLD提前Ready时会读到原默认值；它不是Clear后的通知。不得要求不存在的generation=0日志，也不得将旧诊断改写成新策略。实际生效见证是绑定原Ready代际、位于Clear窗口的唯一NETD_ROUTE metric322及真实ip读回；本块不声称逐字段动态行为、丢包重试/耗尽时长或长期运行均已验收。

## 存储及后端边界

- Journal顺序仍是72 payload扇区→flush→header→flush，SDK显式sync再flush；失败poison直到remount。init原service.epoch在CLI前精确73成功写/3成功flush，不得绕过启动代际。
- 正常及五故障CLI窗口成本（成功写、成功flush、失败写、失败flush）严格为none=(73,3,0,0)、payload=(0,0,1,0)、payload72=(71,0,1,0)、header=(72,1,1,0)、flush1=(72,0,0,1)、flush2=(73,1,0,1)。QMP事件operation可能同为write，flush须按failed_flush分账。
- 首payload恢复Committed OLD；末payload/header/首flush恢复Previous OLD并核实际discarded_bank；末flush恢复Committed NEW。末flush失败仍为**未确认提交**，不是保证未写入，不能因重启选NEW改判旧CLI成功。
- 仅自有复制盘显式启用 `raw → blkdebug → file`，原发行默认命令无变化。每boot保存真实UART、QMP原回复、完整有序peer、journal前后字节、kernel/full-disk/非journal区域身份。每故障从同一seed复制，故障到恢复不得再复制或清journal。
- TCG真实来宾虚拟块I/O错误不是物理硬盘故障、主机掉电或断电耐久。私网fixture不冒称公网；新增公网/HTTPS为0，不改Windows网卡、时钟、服务或注册表，不建定时任务。

## 冻结矩阵：22次启动

1. 冻结foundation.inputs完整输入闭包及本合同，47保护输入逐件重核；冻结不等于纳入本块提交。正式运行中不编辑冻结源码，结束重核全部字节。宿主共享测试沿用16MiB栈，不声称默认栈通过。
2. 1434唯一共享Rust、29+1定向、四no_std、fmt/strict Clippy；原生SDK I/O5286检查/5反例、reconcile77/7、request CLI2590/5、netd Apply1813/5；DHCP-only原daemon4793/37及5监督反例、DHCP SDK1545及3反例重新严格编译。宿主syscall边界是model，不抵充Ring3。保持16384字节ELF门和原eager pair。
3. 真实qemu-io后端三控制、失败采集生命周期两控制；实际两件QEMU工具版本及SHA留证。生命周期控制不是额外来宾启动。
4. 当前默认发行重新build/strict Clippy，seed一boot，none/payload/payload72/header/flush1/flush2各故障及同盘恢复两boot，共13boot。seed一次HTTP，每故障boot旧42一次HTTP，每恢复bootClear后15一次HTTP，共13私网HTTP/26次fixture.elara DNS。五失败保持原live与联网，原服务一次20tick退避后新代际在Ready前Failed105；全部原资源/DMA清退。
5. 实际seed原字节复制到compat-image，不清journal；原manual_config_apply_ring3默认无block_backend路径三boot，Apply/同盘恢复Clear/tombstone。原命令必须仍为-drive，无-blockdev/-qmp/-S；每boot完整身份及journal独立核验。
6. 原max/qemu64冷暖四boot及network-config冷暖两boot，实际构建/Clippy、全部原场景和源身份复审。正式合计22boot，不重复前块手工故障13boot，不加历史开发批。

## 独立出口与交付

正式入口[dhcp_policy_block_formal.py](../tools/network/dhcp_policy_block_formal.py)，独立入口[dhcp_policy_block_verify.py](../tools/network/dhcp_policy_block_verify.py)，来宾入口[dhcp_policy_block_ring3.py](../tools/network/dhcp_policy_block_ring3.py)。只接受新的输出目录，不覆盖旧批。

```powershell
python -X utf8 -B -u tools/network/dhcp_policy_block_formal.py --out-dir target/network-manual-apply/policy-block-formal-r1
python -X utf8 -B -u tools/network/dhcp_policy_block_verify.py --out-dir target/network-manual-apply/policy-block-formal-r1 --roundtrip target/network-manual-apply/policy-block-roundtrip-r1 --receipt docs/network-policy-block-acceptance-2026-12-30.json
```

正式回执必须在独立原件语义审计、15项指定门破坏拒绝、完整安全导出/重新导入后再次全语义复审成功后生成；不只信runner汇总。破坏scope、共享身份、kernel features/source、错误成本/提前错误/错误事件、graph、非journal身份、CLI状态/live路由/恢复show/实际生效route、同盘连续性和默认命令时，外层绑定保持并精确命中指定门。

一个中文提交→快进main→main身份核验及当前源码实际重建/定向/默认路径/策略恢复启动→分别push Gitee/GitHub→分别ls-remote核完整SHA→按归属列清单再清理。AGENTS.md已在b1d4463提交，核main仍含worktree清理规则，不重复空提交。当前仅主仓，无本块独占旧worktree；主仓target、必要正式/失败证据、共享cache和其他四worktree保留。

开发r1已7boot及独立raw审计通过，源码有单独冻结归档；只用于观察器校准，不能拼进正式矩阵。校准发现NETD_POLICY一次性诊断不能当Clear后全字段见证，已读原生产门并修观察器；未改生产阈值。物理断电、真实长期运行、IPv6 sibling及类别3.3其余配置仍按完整计划继续。

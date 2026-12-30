# 受管 netd 自动保存租约的真实块 I/O 冻结合同

基线main：02a013bfd348ba85480866155dcc5ab885fdc941，开发分支codex/network-lease-block-io。当前状态唯一看[网络账本](network.md)，接续看[当前入口](network-resume.md)，仍执行[完整网络计划](network-completion-plan.md)。冻结时尚无正式回执，不等于类别3.3、长期运行或整个网络完成。

## 范围及必须分开的确认

本块仅复用原/data/netd.lease、原netd保存状态机、原manual Clear、Journal、Runtime预算、文件授权和VirtIO。不改生产Rust/C/SDK、权限、服务策略或Windows配置，不建定时任务。此前手工/策略CLI故障不抵充netd自动保存路径。

seed实际冷启动取得15地址并保存160字节历史租约，随后手工42/24、DNS3、route metric321持有。下一boot先保持manual HOLD，再由原CLI Clear提交tombstone，原netd全新DORA/ARP、取得15/metric100并自动更新lease。在这次**自动租约事务**而不是epoch或Clear事务注入故障。

- CLI Clear的0只确认期望tombstone，不确认live已DHCP，更不确认随后lease保存耐久。故障时Clear仍0，后续manual状态读取78、ip/route/NSS/HTTP仍0；不得改成Clear失败或把正常联网外推为租约持久化成功。
- netd保存失败退出并由原服务管理器监督；一次20tick退避、新代际Ready前Failed105，无无限写重试。kernel NETD_LEASE是live观察，不是fsync确认，不伪造新的Saved日志。
- 旧租约的全部160字节含magic/长度、序号、接口、reconfirm版本、enabled、完整80字节历史配置、reserved、FNV分别核验。FNV不是认证，旧单调时钟不得直接恢复live。每恢复boot必须新DORA/ARP；DISCOVER仅将旧15作为option50偏好，新ACK前无历史IPv4发送。Clear之前仍获授权的手工42流量单独允许，不误判成历史租约复活。
- 任一故障盘原样直接重启，不复制回seed、不清journal；核DATA_RECOVERY实际类型/序号/discarded_bank、完整磁盘身份连续、新ACK全部字段及实际再保存。末flush失败仍为**未确认提交**，不是保证未写入；选中新lease不能事后给旧服务补造耐久确认。

## 真实块成本与恢复分支

Journal原72 payload→flush→header→flush，显式sync再flush。CLI前必须仅有init epoch的73成功写/3flush/0错；Clear自身已有73写/3flush，然后才是目标lease。失败锁存poison直到remount，不绕过原持久代际或预算。

| 场景 | Clear起至结束成功写 | 成功flush | 失败写 | 失败flush | 选中lease |
|---|---:|---:|---:|---:|---|
| none | 146 | 6 | 0 | 0 | NEW Committed |
| payload | 73 | 3 | 1 | 0 | OLD Committed |
| payload72 | 144 | 3 | 1 | 0 | OLD Previous |
| header | 145 | 4 | 1 | 0 | OLD Previous |
| flush1 | 145 | 3 | 0 | 1 | OLD Previous |
| flush2 | 146 | 4 | 0 | 1 | NEW Committed但未确认 |

目标bank在seed active的另一侧；原epoch及Clear各切换一次bank，注入状态必须跨过这两次完整事务。QMP原始计数/回复/错误事件与实际配置graph、原VirtIO身份绑定，不能只信规则存在。每场景从同一个seed完整盘复制；失败到恢复之间不可复制。

恢复保存成本用显式Rewritten / Unchanged分类，不以Option隐去：新ACK完整历史字段不同，lease sequence加1、journal加epoch及lease两次提交，CLI前146写/6flush；完整记录确实未变则原无磨损门不再写lease，journal仅epoch一次、73写/3flush。两种均要求最终160字节与本boot ACK/实际obtained匹配；同boot观察窗口不再增加I/O且无错误。开发r2三恢复实际均为Rewritten，不宣称真实Unchanged已观测。

## 正式矩阵及独立出口

1. 冻结foundation.inputs完整闭包及本合同，47外部保护输入逐件核对；冻结不代表本块提交这些外部文件。正式期间不改源码，结束再核全部字节。宿主栈仍16MiB，不声称默认栈。
2. 1434共享Rust唯一身份、30定向、四no_std、fmt/strict Clippy；SDK I/O5286/5反例、reconcile77/7、request CLI2590/5、netd Apply1813/5、DHCP-only daemon4793/37及5监督反例、DHCP SDK1545/3当前源码严格重跑。保持原16384 ELF门、eager pair和权限。native syscall是模型，不抵充来宾。
3. 三项真实qemu-io预检及两项采集生命周期控制，工具版本/SHA留证。当前默认发行实际重建及strict Clippy，seed一boot、上述六场景各故障/同盘恢复两boot，共13boot、13私网HTTP/26 fixture DNS。原资源/DMA清退全部保留。
4. 实际seed原字节复制、不清journal，原manual_config_apply_ring3无block_backend路径三boot；原-drive命令无-blockdev/-qmp/-S，完整身份连续。原max/qemu64冷暖四boot、network-config冷暖两boot完整回归。正式合计22boot，不拼开发批或重复前块故障批。
5. 独立复核完整UART/QMP原回复/有序逐帧peer/双bank原字节及完整disk/kernel/非journal身份，不只看runner汇总。15指定门破坏精确拒绝：scope/shared/kernel features/source、成本/提前错误/错误事件、graph、非journal身份、Clear状态/失败读取/live路由、恢复选择、同盘连续性、默认路径。外层绑定保持，不能只靠清册摘要拒绝。
6. 完整自包含证据安全导出、唯一普通成员重新导入后再次全语义复审；独立回执生成后，一个中文提交→main身份/当前源码实际重建30定向及8boot→分别双推/ls-remote完整SHA→归属清单及清理。AGENTS.md已在main含worktree清理条款，不重复空提交；本块仅主仓无独占旧worktree，主仓target/证据/共享cache及其他四worktree保留。

真实入口为[formal](../tools/network/lease_block_formal.py)、[verifier](../tools/network/lease_block_verify.py)、[Ring3 runner](../tools/network/lease_block_ring3.py)。以下要求全新目录/回执，批次名不等于已通过：

~~~powershell
python -X utf8 -B -u tools/network/lease_block_formal.py --out-dir target/network-manual-apply/lease-block-formal-r1
python -X utf8 -B -u tools/network/lease_block_verify.py --out-dir target/network-manual-apply/lease-block-formal-r1 --roundtrip target/network-manual-apply/lease-block-roundtrip-r1 --receipt docs/network-lease-block-acceptance-2026-12-30.json
~~~

开发r1三真实boot及raw行为通过，但runner末尾tuple→JSON list严格往返不等退出1，整批failed，原件/源码归档不改判。cost API根修为JSON list后全新r2七boot、独立raw review及新verifier叶审计校准均通过，7HTTP/14DNS；1202源输入改前逐件核并单独归档，只作开发来源，不拼正式。

本块TCG真实来宾虚拟块I/O错误，不是主机掉电、物理磁盘故障或断电耐久；新增公网/HTTPS0。接口规模、长期运行及完整计划的其他类别继续，不以22boot认领全部网络。

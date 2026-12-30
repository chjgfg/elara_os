# 手工IPv4期望文件应用增量验收合同

日期：2026-12-30（Asia/Shanghai）。本合同只定义类别3.4的真实CLI期望文件、受管netd协调、NSS/应用与重启恢复增量，不宣布类别3、类别3.4或完整网络计划全部完成。唯一能力状态仍在[network.md](network.md)，执行范围来自[完整计划](network-completion-plan.md)。

## 基线、归属和冻结

- 基线为已主线、双远端交付的b1d4463d830585b9ec88ff5507fb60c697e18e0f；AGENTS.md已在基线提交，本次内容不改。
- 冻结当前生产源码、构建/观察工具、依赖合同、实际测试身份及本合同；生成inputs.json及逐文件归档，不用旧开发回执拼批。
- 仅提交本增量的SDK request/io、request/reconcile、netcfg manual_request、netd manual_apply、默认发行接线、首次TCP附着与Clear退休根修、定向测试、验收工具和文档。保护其他会话的Shell/interactive/README/行尾文件，逐件摘要复核；git add逐件点名。
- 复用原Runtime/IoShaper/PhysicalMemory和服务管理器；本增量netcfg/netd主/手工配置eager库各不超过16384字节。已有TLS/init沿用前序交付large-exec的原容量合同，不把它们错误改称16KiB镜像。netd主/原eager库是同进程链接，不借新daemon/Runtime绕过预算。

## 必须通过的生产行为

1. CLI完整解析后，仅通过原受保护/data/netd.manual保存固定192字节期望记录；格式/长度/版本/损坏校验完整；Saved只表示sync/close完成，不冒称Applied。普通CLI不获op15。
2. netd每轮Read→完整期望→至多一次Apply/Clear。Missing/Corrupt不隐式Clear；WAIT不Ready/不走DHCP，终止错误交原监督清退。pending先完成原payload，再重读新期望，不把superseded当新Applied。
3. 无DHCP租约的已提交手工配置（包括无DNS）可首次附着原epoch0 TCP池；Waiting/Retiring不能。纯观察不授新权、不变时钟或池状态。
4. Clear完成后不得消费原IPv4已退休证明；直到全新DHCP真正提交地址才恢复绑定。不得暂停或重建整个池来绕过；已有IPv6双向连接和原buffer/epoch保留，旧IPv4对象仍stale。
5. 默认20M/smp2发行使用原内核feature、生产授权、原NSS/HTTP/TLS和控制台。op7实际地址/路由、DNS线包及真实应用结果必须一致；desired文本不充当实际状态。

## 新正式矩阵（开发确认后冻结运行）

- 共享Rust预期1434身份，全部通过；四个no_std、受影响Rust格式、严格Clippy和实际默认内核build/Clippy。沿用原16MiB宿主测试栈，不宣称解决默认栈上限。
- 归档实际链接的smoltcp rlib并核原native依赖摘要/编译参数和冻结Cargo.lock的0.14.0版本；重导入不依赖共享缓存中该rlib仍存在。
- 定向manual_config及initial_tcp_configuration测试全部通过；首次附着、Clear退休各正例严格编译0/测试0，单独摘门严格编译0/指定断言101。Clear正例用真实DORA/ARP与双栈TCP二进制往返，不只查字段。
- 默认离线清退策略3项独立Rust测试及4项摘门，正例严格编译/测试0、摘门严格编译0/指定101；实际接线由默认内核build/Clippy和拓扑拒绝零流量来宾验证。原probe流量/IRQ、control严格零值及所有引用/资源/DMA清退门保留。
- 当前I/O 5286/5拒绝、reconcile77/7、CLI2590/5、netd1813/5原生检查与freestanding实际ELF均重跑；同fixture累计检查不重复计数。原CLI1545/4、只读netd317/4与原DHCP-only netd4793/37+5对照兼容重跑。
- 同一镜像/磁盘3次私网启动：42/DNS3→42/DNS5→43/NoDNS→43/DNS5；第二boot恢复43再Clear回DHCP15；第三boot tombstone不复活手工。6正向NSS阶段、5次真实HTTP200/body，另NoDNS无DNS/TCP负例。各boot独立peer与UART按方向逐帧有序字节一致，保存74752字节双bank前后快照。时间名明确NXDOMAIN，不伪造认证时间，https=0。
- 同源默认发行镜像，另2次同盘公网启动：手工42后及重启恢复，各真实请求百度和Chinaz的/robots.txt。共4次HTTPS200，保留原SNI、生产根、固定公钥认证时间、证书/错误/清退门；线包源必须42/原443授权。私网HTTP不抵充公网HTTPS。
- 4次自有磁盘复制件故障启动：manual记录checksum、未知版本（内层校验有效）、长度191拒绝后正常DORA/NSS/HTTP15；codec有效但拓扑非法不得安装、不得DHCP，原监督一个实例在Ready前退出后Failed（Launch(Io)=105），无Ready/退避/自动重启，控制台仍可用并完整清退。只改/data双bank并重算外围校验，原镜像不变。不称硬件断电/真实磁盘I/O故障。
- 原默认max与SSE冷暖4boot、原network-config冷暖2boot，全部沿用原业务和资源门。总计至少15次真实启动（3+2+4+6），不计无效/失败批。

## 独立复验和对照

- 正式执行入口为[manual_config_apply_formal.py](../tools/network/manual_config_apply_formal.py)，独立审计及导出再导入入口为[manual_config_apply_verify.py](../tools/network/manual_config_apply_verify.py)；所有正式输出须新建target/network-manual-apply下独占目录，禁止覆盖失败批。
- 复验必须核逐件证据摘要、冻结归档、实际命令退出、共享测试身份、严格编译、ELF与默认启动卷/内核、原QEMU身份、真实串口/peer、期望记录和双bank状态。不能只读checked或development汇总认通过。
- UART帧提取允许完整kernel marker紧接无换行用户输出，但每个marker须完整hex/换行/长度并精确有序匹配peer；删帧、改帧、重帧、乱序、截断、奇数hex、超长、非法hex均拒绝。
- Shell echo对单个参数与换行分别写入，init日志可插在两者之间。所有本块MANUAL阶段统一用单参数完整@@MANUAL_NAME_BEGIN@@/@@MANUAL_NAME_END@@框定，不依赖行首或尾随换行；要求唯一、匹配、有序、不嵌套，缺失/截断/拆开token不得恢复猜测。执行观察器与独立状态机各自重放3正例/9拒绝，正式矩阵新增phase-controls，合计16顶层步骤。旧未框定失败日志不能据此回写通过。
- 同根因通道完整收口：共享capture_vm只能消费完整、唯一、行末shell>加换行，允许其前面有init半行，不接受缺失/截断/重复/非终结提示符。用真实capture_vm加纯内存transport模型验证3命令精确发送；摘回原独占行门后必须漏第三命令并报interactive commands not consumed，另4拒绝。新公网HTTPS边界同样用单参数@@DEFAULT_HTTPS_BEGIN host@@/@@DEFAULT_HTTPS_END host@@，执行和独立读取器各3正例/6拒绝，旧profile的精确换行日志仅保留原兼容入口、不混用两种格式。DEFAULT_CONSOLE响应按完整子串核验，内核status记录为单次写，Ethernet继续逐帧完整字节门；不得通过重写UART原件或丢日志过关。
- 语义拒绝至少覆盖抬高范围、删测试身份、摘门返回0、实际地址错、DNS旧值、HTTP正文丢失、内核Clippy/feature/source错、公网证书验证失败、启动失败却被标Ready/重启、丢journal与peer帧不符。
- 自包含导出→安全唯一普通文件再导入→逐件摘要和全部语义重新审核；禁止只给可读md/json而无可再导入证据。不能改写foundation封存合同或失败批。

## 已知失败与边界

- nss-r1/r2的error8权限解释撤回：8=IO，10=Permission；默认权限已有TCP80。首次TCP附着只等DHCP的根因必须修复并摘门验证。
- nss-r3行首观察器漏1个前缀粘接ARP，整批failed；新观察器控制不回写其通过。
- nss-r4第二boot揭露附着TCP后的Clear→DHCP卡住；独立复制盘追加1000tick仍未恢复。原Clear错误消费退休证明，不能通过加等待/缩短ARP探测或新建池过关。先原代码业务红，再根修与摘门。
- failure-guest-r1前三种坏记录已有真实DHCP/NSS/HTTP，但拓扑拒绝在默认发行退出阶段触发旧EXTERNAL_NETWORK_REAL_WIRE断言，整批failed。原Manager::released的Ready前失败门读源后确认不会走运行中服务的退避重启；原“四个实例/20,40,80”冷启动预期撤回，改为其真实有界启动失败语义，而非修改Manager。默认发行是允许离线控制台的生产profile，不应要求网络成功；后续须显式区分发行控制台、网络探针和零流量control，原探针流量/IRQ门及原资源/DMA清退门保持。
- 开发确认：nss-guest-r6完整3boot/5HTTP、failure-guest-r2完整4boot/3HTTP及零流量拓扑拒绝、native-r1的1434/四no_std/格式/Clippy均退出0。wire-controls-r1的3测试/4摘门通过。旧源码的public-guest-r1为2boot/4公网HTTPS通过，正式冻结必须用当前源码完整重跑，不用其成功片段抵充。
- formal-r1实际失败：9次本块来宾/4公网HTTPS及其余已执行步骤通过，但原DHCP-only监督摘门在尚未预处理的源码中错误把inactive Apply分支计入unique gate，notify-required定位失败，原6次回归未启动。三项notify摘门须只定位原generation&&result==0的DHCP授权Ready分支，仍逐项要求唯一门、严格编译与原指定业务断言；不改数量阈值或生产逻辑。独立小控制已实测3项严格编译0/原指定exit1；修后须全新正式批完整重跑，r1仍failed、不拼批。
- formal-r2实际失败：15步骤中14退出0，guest在第二boot的RESTORED阶段边界判定退出1。真实boot退出33，原始日志为reason=dnsMANUAL_RESTORED_BEGIN trust_valid=0 next=635再换行，实际恢复43与Clear回15、NSS/HTTP和清退均有原始证据，但不抵充整批通过；后续本块启动未运行。上述单参数框定修复覆盖smoke/NSS/公网/故障、线包窗口与Clear前DHCP检查，未改生产网络门或Shell实现；完整新冻结r3重跑，不拼接r2的14成功步骤。
- formal-r3实际失败：16步骤中15退出0，NSS第一boot通过；第二boot的shell>被拼到NETWORK_BOOT_TIME_RETRY reason=之后，共享UART独占行判断漏掉提示符，后续命令不再发送。实际411.39秒后只按精确disk/kernel命令行身份停止该批QEMU（退出4294967295），不是成功退出或自然超时。生产Shell/网络不改，修共享工具提示符门，并一并封住本块公网边界的同类风险；新冻结r4完整重跑，r3原状态和串口保留failed。
- 有限端口区间54000..54001未扩大；本块不承诺无限连接复用、长运行时长、所有SMP规模、实机NIC或通用可写VFS。
- 不修改Windows网络、时钟、证书、服务、注册表或系统任务。当前开发和正式验收分开表述。

## 交付顺序

正式结果及独立往返通过→一个中文客观提交→合main→核实际main blob与冻结（只允许声明的CRLF/LF等价）和保护文件→分别push Gitee/GitHub→分别ls-remote核完整SHA。失败不推送、不删证据。本增量只在主仓执行，没有对应旧worktree；主仓target/共享缓存和其他四个worktree不在清理范围，清理需据实记录0，不为凑清理删除他人目录。交付后继续完整计划，不把本合同通过当网络全模块完成。

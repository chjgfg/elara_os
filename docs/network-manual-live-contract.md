# 手工 IPv4 切换时真实持有旧句柄：冻结验收合同

本块基线 c0d61bd552345441885fa65dbf48a218f9028ef5，属于[完整计划](network-completion-plan.md)类别3.4的有界增量，不等于类别3.4或整个网络完成。[能力账本](network.md)是唯一状态权威，[接续入口](network-resume.md)同步本块入口。

## 范围与不变量

- 生产 Rust、SDK、端口授权、Runtime、16KiB 单 ELF 门均不改。新增 net_manual_live 只写原 /data/netd.manual，不取得 op15，由原受管 netd 协调。原默认 CLI TCP 授权为54000..54015；DHCP配置Shell另有54000..54001，不混同。传输层 lifetime 端口历史不回收：旧监听54001关闭后仍 Invalid，新流用54002，明确保留代价，不清位图。
- 三次真实同盘 QEMU 默认发行启动：same 为42/24保持地址且route7 metric321→322；address 为42→43且metric322；clear 为42清除后全新DHCP15、metric100。DNS均为10.0.2.3，gateway10.0.2.2。每boot以原netcfg/ip建立并实际读回PREPARE321，再实际读回LIVE地址与路由。
- 每boot同一Ring3进程在变更前完成DNS-bound UDP53000往返和TCP54000双向传输，持有旧TCP/dup、UDP和backlog1监听54001。HELD后提交期望；新op9身份Ready后独立旧ticket Stale，旧TCP原/dup四操作BadHandle，旧UDP收发Stale、首次撤销原因Unavailable/Disabled及Closed，旧listener accept BadHandle。关闭一个引用/创建新流不复活旧dup。新ticket DNS及TCP54002双向传输、双向FIN和quiescence后关闭全部句柄。
- 原绑定在PendingManual锁存首次Disabled原因，不强迫后来变为Stale。HELD是数据已收到且句柄仍持有的边界，不是网络纯ACK已flush；原延迟ACK可在HELD与REVOKED间出现，但旧握手/数据必须在HELD前，REVOKED后不得出现旧非reset报文。RST只允许已建立旧流、无payload，不混作继续使用旧句柄。
- 监听仅实际listen/backlog/Again并跨切换持有，没有真实入站及accepted stream证据；IPv6 sibling只保留既有共享测试，不冒称本块Ring3实测。私有loopback peer不是公网或TLS证据。本块公网请求0、Windows配置/时钟修改0。

## 正式门

1. 新批次冻结实际源码、工具、头文件、合同、配置与依赖，单独隔离47件保护输入；前块Apply的原formal-r4只复制七件selected-origin必要来源：inputs、frozen archive、inventory、image manifest、kernel build、kernel、disk。selection显式是子集，不冒充完整旧正式包；每件原摘要绑定，源原件不改；自包含导出复审不能回读旧目录。
2. 复用kernel需源逐件与原frozen archive语义相同，只允许记录CRLF/LF等价；原严格build/Clippy、features、kernel SHA均核验。只在新复制盘追加probe，原25启动文件及mode/内容不变，正好26件普通启动文件；原boot_trust要求的etc、etc/tls两个0555空目录精确保留，不把它们误认普通文件，也不放宽任意目录、链接或可写mode。/data重置也仅在复制盘。实际启动kernel、disk、QEMU、20M、smp2、cpu max及loopback后端绑定。
3. 当前1434共享Rust全部唯一身份、四no_std、格式、严格Clippy；30项定向（29 manual_config + 1 initial_tcp_configuration）使用既有16MiB宿主测试栈；原max/qemu64默认冷暖4boot、network-config冷暖2boot。三次本块boot另计，合计9boot。原场景/命令/资源及DMA门不能减少。
4. Probe严格freestanding编译、实际ELF≤16384、W^X、无依赖、无undefined；绑定全部实际C/S和SDK头文件，不只APP摘要。独立审计重新核ELF及执行启动卷中的相同字节。
5. 独立原始UART与peer按各方向精确逐帧相等，不丢帧、不重排、不放宽长度。独立IPv4/TCP/UDP校验和、TCP握手/seq/ACK/重复字节/无间隙数据/FIN，两个精确DNS txn5e01/5e02与完整问答、源地址/端口/阶段；旧stale标记永不出wire。PREPARE/LIVE/HELD/REVOKED/成功唯一有序，CLI退出序列、旧绑定typed原因、原服务资源和DMA终态均核验。双bank日志跨boot相接，最终期望Apply42/Apply43/Clear真实字节和最终磁盘一致。
6. Peer纯内存正例及同字节重传正例、10种拒绝；wire原始正例、13种拒绝（包括同时破坏UART与peer且重算校验和的seq/DNS破坏）。独立verifier另做语义破坏，不能仅靠inventory不匹配变红。所有负例必须真实改变拥有该语义的字段，不得误改status=0x41这类无关子串。开发控制失败不算通过。
7. 全部结果通过后才独立验收；完整普通文件归档、限制路径/类型/重复的安全重新导入、重新核全部来源/原始语义与回归；回执只报告本块9boot/6TCP/6DNS，无新增公网。META账本与接续文档不进冻结，正式回执生成于冻结完成之后。

## 交付与后续

单中文提交、快进main、实际主线源码/冻结输入/保护字节/原件及重导入复审，分别push Gitee/GitHub并分别ls-remote完整SHA；AGENTS.md已在基线，不重复制造提交。按归属清理：仅本增量旧worktree，删除前核已合main且干净；没有则0。主仓target、必要正式证据、共享缓存及其他四worktree不在清理范围。

本块后仍需真实入站/accepted stream及IPv6关联对象贯通、真实磁盘I/O故障/断电、真实长运行和计划其余类别；不能据短批次宣布长期服务或完整网络完成。

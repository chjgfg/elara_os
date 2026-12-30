# 手工 IPv4 切换中的真实入站与 accepted stream：冻结合同

基线013de74f447a93c558b368d4e3eef8b1a10fba5f。本块属于[完整计划](network-completion-plan.md)类别3.4的有界增量；[能力账本](network.md)唯一记状态，[接续入口](network-resume.md)同步执行入口，不等于类别3.4或全部网络完成。

## 不变量与真实行为

- 生产Rust、SDK、Runtime、授权及原16384字节ELF门不改；新探针只保存原/data/netd.manual期望，由原受管netd协调，无op15。默认CLI授权54000..54015，原每进程8句柄、发行镜像2对TCP缓冲、端口lifetime不回收等代价保留。复用旧live helper，旧ELF必须保持14848字节且SHA-256为bafdab9ecc19dd991b07e3f5f5567bdd417373cdca25b06249d261cd72f235b1。
- 三次同盘20M/smp2真实默认发行启动：same保持42/24而route7 metric321→322；address为42→43/322；clear为Clear后完整新DORA/ARP的15/100。每次使用原netcfg/ip实际读回前后配置，DNS10.0.2.3、gateway10.0.2.2。
- 每boot先旧DNS-bound UDP53000事务5e01、主动TCP54000双向。backlog1监听54001先accept Again；DNS事务5e03仅作为私有peer入站触发，peer实际从10.0.2.80:80发SYN、来宾原TCP SYN/ACK、peer ACK，然后Ring3实际accept并校验地址/端口/reserved。
- accepted原引用第一轮manual-accepted-before/peer-accepted-before。dup先精确TooManyFiles，不扩8句柄；关闭旧主动TCP原引用但保留其dup后，dup accepted并关闭accepted原引用，原引用四操作BadHandle；accepted dup第二轮manual-accepted-dup/peer-accepted-dup证明仍活着。它是1条被动TCP流、2轮payload，不能混计为2条连接。
- HELD后提交变更，新身份Ready后独立旧ticket Stale、旧主动TCP dup及accepted dup四操作BadHandle、旧listener accept BadHandle，旧UDP收发Stale且首次Unavailable/Disabled及Closed。HELD界定握手/数据完成而非纯ACK flush；纯延迟ACK可到REVOKED前，之后旧流只有已建立且空payload的reset可出现。
- REVOKED后两旧描述符仍各持原缓冲对，新54002必须TooManyFiles；关闭旧主动dup、始终保留accepted dup后，旧54001因原lifetime位图Invalid，新54002可恢复双向payload及双向FIN/quiescence，新DNS事务5e02完成；accepted dup直到新流结束仍BadHandle，再关闭全部句柄，原资源/DMA清退通过。

## 正式矩阵与证据

1. 冻结实际源、工具、合同、SDK头、依赖；精确隔离原47保护输入。前块Apply formal-r4仅复制原七件selected-origin，自包含复审，不冒充完整旧正式包；原kernel源逐件核，仅明确记录CRLF/LF等价，原features、严格build/Clippy、kernel SHA不变。
2. 仅在新复制盘追加一个probe，原25普通启动成员及mode/内容、etc和etc/tls两个0555空目录精确保留；/data重置仅在复制盘。actual_sources包括共享support.h。严格freestanding、ELF≤16384、W^X、无依赖和undefined；独立检查实际启动卷内同一ELF、kernel/disk/QEMU命令与20M/smp2/max和loopback后端。
3. 当前1434共享Rust唯一身份、30定向（manual_config29+initial_tcp_configuration1）、四no_std、格式、严格Clippy。宿主测试沿用16MiB栈，不认领默认栈。新accepted同盘3boot、helper提取后旧live同盘3boot、原max/qemu64冷暖4boot及network-config冷暖2boot，合计12正向boot。
4. 六个精确源码变体分别严格编译并实际Ring3启动：peer身份预期错误→234、省略主动原引用close→242、省略accepted原引用close→240、误用已关闭原引用而非dup传输→237、省略旧主动dup释放→231、把buffer容量误期望为Invalid→243。必须命中指定应用错误和status、无成功marker，并通过原资源/DMA清退；这些是观察器/操作必要性，不冒称内核权限摘除。
5. 上述省略close对照的retired_tcp会向仍活的流排入stale-must-not-send；进程退出与flush竞态使其可能未上wire，也可能被严格peer拒绝。仅负例专用RefusalFixture捕获原解析器该变体的精确tuple/payload拒绝，不ACK、不增加成功stage，单独记录原原因及实际事件序号后继续完整采集；其他异常仍失败。所有stale帧必须与拒绝记录一一对应，UART/peer逐帧相等不放宽。正向peer与审计绝不允许此串或任何错误。六个拒绝boot与12正向分开，总18boot。
6. 每个新正向boot独立核原始UART/peer各方向有序逐帧相等、IPv4/TCP/UDP校验和、入站握手、seq/ACK、无间隙精确payload与重复字节、旧流无FIN/新流双向FIN、三个完整DNS问答、配置/typed撤销/退出及双bank相接。accepted共9条TCP流/9 DNS、其中被动3流/6轮payload；旧live兼容另6TCP/6DNS，不把拒绝boot的部分流加入正向成功总数。
7. 被动peer内存正例及同字节重传正例、12拒绝；独立wire正例及21拒绝，含同步改UART/peer并重算校验和的accepted tuple/seq/ACK/payload/FIN和摘入站SYN。旧live peer10/wire13拒绝重跑。独立verifier还须破坏真实语义并核指定门，包括容量对照源码/错误码、kernel features、helper来源及信任目录mode，不靠inventory不匹配冒充业务拒绝。
8. 完整普通文件导出，路径/类型/重复限制下安全重导入，再独立复核完整来源、原始语义及全部回归，不依赖旧来源目录或宿主native缓存。META账本不进冻结，正式回执在完整复验后生成，历史失败不改判、不拼批。

控制变体须确定性选择语义对象：删除peer见证明确选TX，不按结束时随机的最后方向；摘旧主动SYN须同时从两份原始见证移除全部同连接重传SYN，不允许剩余合法重传使对照失去意义。新accepted与旧live均增加合法同字节SYN重传正例，并在该正例上重跑完整21/13拒绝且命中相同语义门；不改TCP容错或错误阈值。

## 交付与边界

单中文提交→快进main→核实际主线blob/冻结/保护字节及原件和重导入→main实际重建及新3boot→分别push Gitee/GitHub并分别ls-remote完整SHA。AGENTS.md已在b1d4463基线提交，须核本次main仍含用户清理规则，不重复制造无变化提交。

归属清理仅本块旧且已合main/干净的worktree；没有则0。主仓target、必要失败/正式证据、共享缓存与其他四worktree保留。本块无新增公网或HTTPS，无Ring3 IPv6 sibling、实盘I/O故障/断电、真实长运行证据；完整计划继续active，Windows配置及宿主时钟修改0。

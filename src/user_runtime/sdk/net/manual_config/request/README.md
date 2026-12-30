# 手工 IPv4 期望配置记录（基础已交付，真实读写开发中）

/data/netd.manual 是独立受保护数据文件，不是可执行文件、活动状态回执或新的网络授权。普通 /data 写权、DHCP 控制权、netd.policy 写权均不授予该文件写权。可信启动入口只向控制台显式授予独立写权，由原文件授权链传给其后代；退出清除，重新挂载不恢复权限。实际网络 Apply/Clear 仍只准精确受管 netd 根进程通过原 op15 执行。

## 字节合同

所有多字节整数为 LE64；总长必须恰为 192 字节，不接受截断和尾部数据。

| 字节 | 内容 |
|---|---|
| 0..7 | ASCII EMAN0001，格式/版本 |
| 8..15 | 192，精确长度 |
| 16..23 | 1=期望 Apply，2=期望 Clear；其余拒绝 |
| 24..183 | 原 160 字节 el_manual_config；Clear 必须全零 |
| 184..191 | 前 184 字节的 FNV-1a 64 校验 |

校验只检测损坏，不提供认证；写者身份由原 VFS 授权门保证。没有保存 PID、接口实例、租约、单调有效期、NSS 身份或当前应用结果。记录不设用户自增序号：并发写者没有 CAS，不能将可能重复的用户序号当成唯一请求身份；未来协调必须比较完整内容并核对活动配置。

编解码失败保持输出不变，支持输入/输出别名，Apply 必须通过原 SDK 编码校验；仍须内核拓扑、路由容量和 TCP 退休门，不能把 codec 验证当成完整预检。记录导出再导入保持完整配置及 Clear 语义。未来单次完整日志写入/同步的成功，只能表示期望配置已保存，不能宣称活动配置已生效；未提交、等待预算、损坏、I/O 失败和退休状态须分别处理。

基础格式与保护门已交付；[io/mod.h](io/mod.h)新增原真实文件SDK，显式READY/MISSING/CORRUPT/WAIT/ERROR与PREPARE/SYNC/SAVED/FAILED。Saved只确认期望保存，sync Again保持同fd/字节，不重新open/write。终态幂等，close不确定要求原进程退出清退；输出仅在完整验证且close成功后发布。

[reconcile/mod.h](reconcile/mod.h)将完整期望和原Read协调为APPLIED/DHCP/RETIRING/SUPERSEDED/WAIT/REJECTED/ERROR，每步至多一次原控制、不做DHCP、不新建Runtime。pending被替代只完成原payload/原Clear，下轮读新文件和Read；REJECTED不能用旧状态启动DHCP。CLI保存/netd读取应用和默认发行已进入开发验收，**尚无本增量正式持久化交付**；状态以[网络账本](../../../../../../docs/network.md)顶部为准。

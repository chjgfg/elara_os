# 有限受权 IPv4 socket 诊断

本目录从原 Service 的 live descriptions 生成只读表，当前处于开发验收阶段。唯一范围、
六次真实 Ring3 验收契约及后续改判入口是[网络账本](../../../../docs/network.md)；
历史与交付记录见[接续账本](../../../../docs/network-resume.md)。原生测试通过不等于正式交付。

`authorize_diagnostic` 分配独立的完整 `InterfaceId` 集合，保留原 socket/query/DHCP 权限。
诊断权限不授 socket/open、op7 查询或配置权限，其他权限也不隐含诊断。授权前验证完整
集合与原 Runtime/Pid，空、重复、超容量、foreign/stale 和 Busy 都不替换既有 grant。
继承沿原规则复制各独立授权；有 socket policies 的子进程仍可能重新 open，不能把
cloexec 关闭了原句柄写成子进程没有 socket 权限。

snapshot 全量重验 grant 身份后，先过滤接口范围，再读取原 UDP backend；未授权接口
的陈旧对象不影响结果。TCP 经原 transport lease、active channel、entry generation 和
IPv4 binding 验证后，读取原真实 tuple/state。Closed/Listen 用 typed exclusion 排除；
backend/身份错误使整表失败，不吞成空表。dup/fork 引用只输出一条原 description，
最后 close 后消失；本地清退不证明 TCP FIN 已获确认。

查询不 poll、不消费 payload，不触发 DNS revalidate 或撤权退休协调。锁存 Revoked 的
UDP 排除；其他 UDP 仅证明原 backend 存在，不能据此声称当前 DNS 发布或发送可用。

原 syscall49 op13 的 uaccess/pin、inner ServiceKey、IoShaper 1024B 准入和单次 copyout
位于[Runtime 入口](../../../user_runtime/sockets/diagnostic/mod.rs)。响应为全零初始化的
1024B 表，最多16条40B记录；仅 connected UDP4 与 active TCP4，不暴露 PID、TaskKey、
原始对象号、句柄、队列长度、IPv6 或 listener。显示序号不代替内部完整接口身份。

独立应用[net_ss](../../../user_runtime/apps/net_ss/mod.c) 只接受 `ss -tun`，经
[SDK](../../../user_runtime/sdk/net/diagnostic/mod.c) 验完整表后输出数值地址；未知参数
在诊断查询 syscall 前输出 usage 并 exit2，输出失败 exit23，每行一次原写入，禁止部分写后续传。
正式六次来宾必须独立证明 allow、query-only 与 diag-only 权限分离及 wire/输出一致；
只用 QEMU 私有 fixture，Windows 网络配置修改和公网验收连接均为0。
